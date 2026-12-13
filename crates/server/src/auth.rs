//! Device credentials.
//!
//! Devices authenticate with HTTP Basic auth. The username names the account and
//! device, and the password is a random token chosen by the device when it is
//! registered or linked. The server only stores a salted hash of the token, in
//! the same format as the reference server, so the two can share credentials.

use crate::identifiers::DeviceId;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hkdf::Hkdf;
use rand::{CryptoRng, Rng};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use uuid::Uuid;

/// Prefix of the current hash format.
const HASH_PREFIX: &str = "2.";

/// HKDF info string for deriving the hash.
const HKDF_INFO: &[u8] = b"authtoken";

/// Length of the random salt, in bytes.
const SALT_LEN: usize = 16;

/// A salted hash of a device's password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaltedTokenHash {
    /// The hash, prefixed with its format version.
    pub hash: String,
    /// The hex-encoded salt.
    pub salt: String,
}

impl SaltedTokenHash {
    /// Hashes `token` with a fresh random salt.
    pub fn generate<R: Rng + CryptoRng>(token: &str, rng: &mut R) -> Self {
        let mut salt = [0u8; SALT_LEN];
        rng.fill_bytes(&mut salt);
        let salt = hex::encode(salt);
        let hash = Self::calculate(&salt, token);
        Self { hash, salt }
    }

    /// Checks `token` against the stored hash in constant time.
    pub fn verify(&self, token: &str) -> bool {
        let expected = Self::calculate(&self.salt, token);
        expected.as_bytes().ct_eq(self.hash.as_bytes()).into()
    }

    fn calculate(salt: &str, token: &str) -> String {
        let hkdf = Hkdf::<Sha256>::new(Some(salt.as_bytes()), token.as_bytes());
        let mut secret = [0u8; 32];
        hkdf.expand(HKDF_INFO, &mut secret)
            .expect("32 bytes is a valid HKDF output length");
        format!("{HASH_PREFIX}{}", hex::encode(secret))
    }
}

/// Credentials from an HTTP Basic `Authorization` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicCredentials {
    /// The username, without the device ID suffix.
    pub username: String,
    /// The device ID, which defaults to the primary device.
    pub device_id: DeviceId,
    /// The password.
    pub password: String,
}

impl BasicCredentials {
    /// Parses the value of an `Authorization` header.
    ///
    /// The username has the form `{identifier}.{deviceId}`, or just `{identifier}`
    /// for the primary device.
    pub fn parse(header: &str) -> Option<Self> {
        let encoded = header.strip_prefix("Basic ")?;
        let decoded = String::from_utf8(BASE64.decode(encoded.trim()).ok()?).ok()?;
        let (user, password) = decoded.split_once(':')?;
        let (username, device_id) = match user.split_once('.') {
            Some((username, device_id)) => (username, device_id.parse().ok()?),
            None => (user, DeviceId::PRIMARY),
        };
        if username.trim().is_empty() || password.trim().is_empty() {
            return None;
        }
        Some(Self {
            username: username.to_owned(),
            device_id,
            password: password.to_owned(),
        })
    }

    /// Returns the username as an account identifier, if it is a UUID.
    pub fn account(&self) -> Option<Uuid> {
        Uuid::parse_str(&self.username).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    fn header(credentials: &str) -> String {
        format!("Basic {}", BASE64.encode(credentials))
    }

    #[test]
    fn hash_matches_reference_algorithm() {
        // HKDF-SHA256 with the salt string as salt and the token as key, computed
        // independently with Python's hmac module.
        let hash = SaltedTokenHash::calculate("0123456789abcdef0123456789abcdef", "password");
        assert_eq!(
            hash,
            "2.5d59b3beefffe84691fda67c94ef2559eedf42b1bb3ecf239e8f773b42a9ac9f"
        );
    }

    #[test]
    fn hash_is_deterministic_for_salt() {
        let a = SaltedTokenHash::calculate("salt", "token");
        let b = SaltedTokenHash::calculate("salt", "token");
        assert_eq!(a, b);
        assert_ne!(a, SaltedTokenHash::calculate("pepper", "token"));
    }

    #[test]
    fn verify_rejects_wrong_token() {
        let hash = SaltedTokenHash::generate("right", &mut StdRng::seed_from_u64(0));
        assert!(hash.verify("right"));
        assert!(!hash.verify("wrong"));
        assert!(!hash.verify(""));
    }

    #[test]
    fn generate_uses_random_salt() {
        let mut rng = StdRng::seed_from_u64(0);
        let a = SaltedTokenHash::generate("token", &mut rng);
        let b = SaltedTokenHash::generate("token", &mut rng);
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.hash, b.hash);
        assert_eq!(a.salt.len(), SALT_LEN * 2);
    }

    proptest! {
        #[test]
        fn generated_hash_verifies(token in ".*") {
            let hash = SaltedTokenHash::generate(&token, &mut StdRng::seed_from_u64(0));
            prop_assert!(hash.verify(&token));
        }
    }

    #[test]
    fn parses_primary_device() {
        let aci = "9d0652a3-dcc3-4d11-975f-74d61598733f";
        let credentials = BasicCredentials::parse(&header(&format!("{aci}:secret"))).unwrap();
        assert_eq!(credentials.username, aci);
        assert_eq!(credentials.device_id, DeviceId::PRIMARY);
        assert_eq!(credentials.password, "secret");
        assert_eq!(credentials.account(), Some(Uuid::parse_str(aci).unwrap()));
    }

    #[test]
    fn parses_device_suffix() {
        let credentials = BasicCredentials::parse(&header("abc.3:pass:word")).unwrap();
        assert_eq!(credentials.username, "abc");
        assert_eq!(credentials.device_id, DeviceId::new(3).unwrap());
        assert_eq!(credentials.password, "pass:word");
        assert_eq!(credentials.account(), None);
    }

    #[test]
    fn parses_phone_number_username() {
        let credentials = BasicCredentials::parse(&header("+14155550100:secret")).unwrap();
        assert_eq!(credentials.username, "+14155550100");
    }

    #[test]
    fn rejects_malformed_headers() {
        for value in [
            "".to_owned(),
            "Bearer abc".to_owned(),
            "Basic !!!".to_owned(),
            header("no-colon"),
            header(":password"),
            header("user:"),
            header("user.0:password"),
            header("user.128:password"),
            header("user.x:password"),
        ] {
            assert_eq!(BasicCredentials::parse(&value), None, "{value}");
        }
    }
}
