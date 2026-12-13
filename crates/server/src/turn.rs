//! Credentials for TURN relays used in calls.
//!
//! When two devices in a call cannot reach each other directly, they relay
//! the call through a TURN server. This server does not run one itself. It
//! hands out short-lived credentials for a TURN server that shares a secret
//! with it, as coturn does with its `use-auth-secret` option: the username is
//! the expiry time and a random value, and the password is an HMAC-SHA1 of the
//! username with the shared secret.

use crate::limits::duration;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::time::Duration;

/// Default lifetime of TURN credentials.
const DEFAULT_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Where clients find the TURN server and how to make credentials for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnConfig {
    /// Secret shared with the TURN server, its `static-auth-secret`.
    pub secret: String,
    /// TURN server URLs, such as `turn:turn.example.com:3478`.
    pub urls: Vec<String>,
    /// TURN server URLs with IP addresses instead of a hostname, such as
    /// `turn:[2001:db8::1]:3478`, for clients whose DNS lookups fail.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub urls_with_ips: Vec<String>,
    /// Hostname of the TURN server, which clients use to check its TLS
    /// certificate when connecting through `urls_with_ips`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// How long credentials stay valid.
    #[serde(default = "default_ttl", with = "duration")]
    pub ttl: Duration,
}

fn default_ttl() -> Duration {
    DEFAULT_TTL
}

/// Credentials for one client, in the form the calling relays route returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnCredentials {
    pub username: String,
    pub password: String,
    /// Lifetime in seconds.
    pub ttl: u64,
    pub urls: Vec<String>,
    pub urls_with_ips: Vec<String>,
    pub hostname: Option<String>,
}

impl TurnConfig {
    /// Checks that the configuration can produce usable credentials.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(!self.secret.is_empty(), "turn.secret must not be empty");
        anyhow::ensure!(!self.urls.is_empty(), "turn.urls must not be empty");
        let scheme_valid = |url: &String| {
            ["turn:", "turns:", "stun:", "stuns:"]
                .iter()
                .any(|scheme| url.starts_with(scheme))
        };
        if let Some(url) = self
            .urls
            .iter()
            .chain(&self.urls_with_ips)
            .find(|url| !scheme_valid(url))
        {
            anyhow::bail!("turn URL {url:?} must start with turn:, turns:, stun: or stuns:");
        }
        anyhow::ensure!(self.ttl.as_secs() > 0, "turn.ttl must be at least a second");
        Ok(())
    }

    /// Makes credentials that expire `ttl` after `now`, in seconds since the
    /// epoch. `nonce` keeps usernames of different clients apart without
    /// telling the TURN server who they are.
    pub fn credentials(&self, now: u64, nonce: u64) -> TurnCredentials {
        let ttl = self.ttl.as_secs();
        let username = format!("{}:{nonce:016x}", now + ttl);
        let mut mac = Hmac::<Sha1>::new_from_slice(self.secret.as_bytes())
            .expect("HMAC accepts keys of any length");
        mac.update(username.as_bytes());
        let password = crate::base64::encode(mac.finalize().into_bytes());
        TurnCredentials {
            username,
            password,
            ttl,
            urls: self.urls.clone(),
            urls_with_ips: self.urls_with_ips.clone(),
            hostname: self.hostname.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> TurnConfig {
        TurnConfig {
            secret: "secret".into(),
            urls: vec!["turn:turn.example.com:3478".into()],
            urls_with_ips: vec!["turn:192.0.2.1:3478".into()],
            hostname: Some("turn.example.com".into()),
            ttl: Duration::from_secs(3600),
        }
    }

    #[test]
    fn credentials_follow_turn_rest_scheme() {
        let credentials = config().credentials(1_000_000, 0xabc);
        assert_eq!(credentials.username, "1003600:0000000000000abc");
        // Computed with `openssl dgst -sha1 -hmac secret -binary | base64`.
        assert_eq!(credentials.password, "UetcCr0xooIadpp3qEfvqhXlQPE=");
        assert_eq!(credentials.ttl, 3600);
        assert_eq!(credentials.urls, config().urls);
        assert_eq!(credentials.urls_with_ips, config().urls_with_ips);
        assert_eq!(credentials.hostname.as_deref(), Some("turn.example.com"));
    }

    #[test]
    fn validates_config() {
        assert!(config().validate().is_ok());
        let invalid = [
            TurnConfig {
                secret: String::new(),
                ..config()
            },
            TurnConfig {
                urls: Vec::new(),
                ..config()
            },
            TurnConfig {
                urls: vec!["https://turn.example.com".into()],
                ..config()
            },
            TurnConfig {
                urls_with_ips: vec!["192.0.2.1:3478".into()],
                ..config()
            },
            TurnConfig {
                ttl: Duration::from_millis(500),
                ..config()
            },
        ];
        for config in invalid {
            assert!(config.validate().is_err(), "{config:?}");
        }
    }
}
