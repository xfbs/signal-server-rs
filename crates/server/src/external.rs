//! Credentials for services that run separately in the reference
//! implementation, such as the storage service.
//!
//! An authenticated device asks the server for credentials, and then presents
//! them to the other service, which checks them without a database lookup. The
//! password names the user and the time it was issued, followed by a truncated
//! HMAC of both. The services here run in the same process, but keep this scheme
//! because clients expect it.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// How long credentials are accepted after they were issued, in seconds.
pub const CREDENTIAL_LIFETIME: u64 = 24 * 60 * 60;

/// Number of HMAC bytes kept in a password.
const SIGNATURE_LENGTH: usize = 10;

/// A username and password for an external service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExternalCredentials {
    /// The user's identifier.
    pub username: String,
    /// Proof that the server issued credentials for the user.
    pub password: String,
}

/// Issues and checks credentials for one service.
#[derive(Clone)]
pub struct CredentialIssuer {
    key: [u8; 32],
}

impl std::fmt::Debug for CredentialIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialIssuer").finish_non_exhaustive()
    }
}

impl CredentialIssuer {
    /// Creates an issuer whose key is derived from `secret`. Each service uses
    /// its own `info`, so that credentials for one are not valid for another.
    pub fn derive(secret: &[u8], info: &[u8]) -> Self {
        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(None, secret)
            .expand(info, &mut key)
            .expect("32 bytes is a valid HKDF output length");
        Self { key }
    }

    fn signature(&self, data: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC accepts any key size");
        mac.update(data.as_bytes());
        hex::encode(&mac.finalize().into_bytes()[..SIGNATURE_LENGTH])
    }

    /// Issues credentials for `username` at `now_seconds`.
    pub fn issue(&self, username: &str, now_seconds: u64) -> ExternalCredentials {
        let data = format!("{username}:{now_seconds}");
        let signature = self.signature(&data);
        ExternalCredentials {
            username: username.to_owned(),
            password: format!("{data}:{signature}"),
        }
    }

    /// Checks that `password` was issued for `username` within the last
    /// [`CREDENTIAL_LIFETIME`] before `now_seconds`.
    pub fn verify(&self, username: &str, password: &str, now_seconds: u64) -> bool {
        let mut parts = password.split(':');
        let (Some(name), Some(time), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let Ok(issued) = time.parse::<u64>() else {
            return false;
        };
        let expected = self.signature(&format!("{name}:{time}"));
        name == username
            && issued <= now_seconds
            && now_seconds - issued <= CREDENTIAL_LIFETIME
            && bool::from(expected.as_bytes().ct_eq(signature.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const NOW: u64 = 1_700_000_000;

    fn issuer() -> CredentialIssuer {
        CredentialIssuer::derive(b"secret", b"test")
    }

    #[test]
    fn issued_credentials_verify() {
        let credentials = issuer().issue("user", NOW);
        assert_eq!(credentials.username, "user");
        let parts: Vec<&str> = credentials.password.split(':').collect();
        assert_eq!(parts[..2], ["user", "1700000000"]);
        assert_eq!(parts[2].len(), 2 * SIGNATURE_LENGTH);
        assert!(issuer().verify("user", &credentials.password, NOW));
        assert!(issuer().verify("user", &credentials.password, NOW + CREDENTIAL_LIFETIME));
    }

    #[test]
    fn rejects_other_users_times_and_keys() {
        let password = issuer().issue("user", NOW).password;
        assert!(!issuer().verify("other", &password, NOW));
        assert!(!issuer().verify("user", &password, NOW + CREDENTIAL_LIFETIME + 1));
        assert!(!issuer().verify("user", &password, NOW - 1));
        let other = CredentialIssuer::derive(b"secret", b"other service");
        assert!(!other.verify("user", &password, NOW));
        let forged = password.replace("1700000000", "1700000001");
        assert!(!issuer().verify("user", &forged, NOW + 1));
    }

    proptest! {
        #[test]
        fn malformed_passwords_fail(password in "\\PC*") {
            prop_assert!(!issuer().verify("user", &password, NOW));
        }
    }
}
