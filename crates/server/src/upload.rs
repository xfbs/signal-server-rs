//! Signed upload forms.
//!
//! Clients upload some files, such as avatars, with a form that the server
//! hands out beforehand, like a pre-signed form for S3. The form names the
//! object to write and the largest allowed size. The server signs it with a key
//! derived from its secrets, so a form only works on the server that issued
//! it, and only until it expires.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// How long an upload form can be used, in seconds.
const FORM_LIFETIME: i64 = 30 * 60;

/// Algorithm name reported in upload forms.
pub const ALGORITHM: &str = "HMAC-SHA256";

/// What an upload form allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    /// Object name to write.
    pub key: String,
    /// Unix time in seconds after which the form is no longer accepted.
    pub expiration: i64,
    /// Largest accepted file size in bytes.
    pub max_size: usize,
}

/// A policy with its encoding and signature, as handed to clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPolicy {
    /// Base64 encoded policy.
    pub policy: String,
    /// Hex encoded signature of the encoded policy.
    pub signature: String,
}

/// Signs and checks upload policies.
#[derive(Clone)]
pub struct UploadSigner {
    key: [u8; 32],
}

/// HKDF info for deriving the signing key from a server secret.
const KEY_INFO: &[u8] = b"signal-server-rs upload signing key";

impl UploadSigner {
    /// Creates a signer whose key is derived from `secret`, so that forms stay
    /// valid when the server restarts.
    pub fn derive(secret: &[u8]) -> Self {
        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(None, secret)
            .expand(KEY_INFO, &mut key)
            .expect("32 bytes is a valid HKDF output length");
        Self { key }
    }

    /// Creates a signer with a fresh random key.
    #[cfg(test)]
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut key = [0u8; 32];
        rand::rng().fill_bytes(&mut key);
        Self { key }
    }

    fn mac(&self, policy: &str) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("any key length works");
        mac.update(policy.as_bytes());
        mac
    }

    /// Creates a signed policy for writing `key` with at most `max_size`
    /// bytes, starting at `now`, a Unix time in seconds.
    pub fn sign(&self, key: &str, max_size: usize, now: i64) -> SignedPolicy {
        self.sign_until(key, max_size, now + FORM_LIFETIME)
    }

    /// Creates a bearer token that allows writing `key` with at most
    /// `max_size` bytes until `expiration`, a Unix time in seconds.
    ///
    /// The token holds the encoded policy and its signature, separated by a
    /// dot.
    pub fn sign_token(&self, key: &str, max_size: usize, expiration: i64) -> String {
        let signed = self.sign_until(key, max_size, expiration);
        format!("{}.{}", signed.policy, signed.signature)
    }

    /// Checks a token from [`Self::sign_token`] and returns its policy if it
    /// has not expired at `now`.
    pub fn verify_token(&self, token: &str, now: i64) -> Option<Policy> {
        let (policy, signature) = token.split_once('.')?;
        self.verify(policy, signature, now)
    }

    fn sign_until(&self, key: &str, max_size: usize, expiration: i64) -> SignedPolicy {
        let policy = Policy {
            key: key.to_owned(),
            expiration,
            max_size,
        };
        let policy = crate::base64::encode(serde_json::to_vec(&policy).expect("serializable"));
        let signature = hex::encode(self.mac(&policy).finalize().into_bytes());
        SignedPolicy { policy, signature }
    }

    /// Checks the signature of an encoded policy and returns the policy if it
    /// has not expired at `now`.
    pub fn verify(&self, policy: &str, signature: &str, now: i64) -> Option<Policy> {
        let signature = hex::decode(signature).ok()?;
        self.mac(policy).verify_slice(&signature).ok()?;
        let policy: Policy = serde_json::from_slice(&crate::base64::decode(policy).ok()?).ok()?;
        (now <= policy.expiration).then_some(policy)
    }
}

impl std::fmt::Debug for UploadSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadSigner").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    #[test]
    fn signed_policy_verifies() {
        let signer = UploadSigner::generate();
        let signed = signer.sign("profiles/a", 100, NOW);
        let policy = signer
            .verify(&signed.policy, &signed.signature, NOW)
            .unwrap();
        assert_eq!(
            policy,
            Policy {
                key: "profiles/a".into(),
                expiration: NOW + FORM_LIFETIME,
                max_size: 100
            }
        );
    }

    #[test]
    fn tokens() {
        let signer = UploadSigner::generate();
        let token = signer.sign_token("attachments/a", 5, NOW + 10);
        let policy = signer.verify_token(&token, NOW).unwrap();
        assert_eq!(policy.key, "attachments/a");
        assert_eq!(policy.max_size, 5);
        assert_eq!(signer.verify_token(&token, NOW + 11), None);
        assert_eq!(signer.verify_token("nodot", NOW), None);
        let (policy, _) = token.split_once('.').unwrap();
        assert_eq!(signer.verify_token(&format!("{policy}.00"), NOW), None);
    }

    #[test]
    fn derived_signers_agree() {
        let signed = UploadSigner::derive(b"secret").sign("profiles/a", 100, NOW);
        let again = UploadSigner::derive(b"secret");
        assert!(
            again
                .verify(&signed.policy, &signed.signature, NOW)
                .is_some()
        );
        let other = UploadSigner::derive(b"other");
        assert!(
            other
                .verify(&signed.policy, &signed.signature, NOW)
                .is_none()
        );
    }

    #[test]
    fn rejects_expired_forged_and_foreign_policies() {
        let signer = UploadSigner::generate();
        let signed = signer.sign("profiles/a", 100, NOW);
        let later = NOW + FORM_LIFETIME + 1;
        assert_eq!(
            signer.verify(&signed.policy, &signed.signature, later),
            None
        );

        let other = signer.sign("profiles/b", 100, NOW);
        assert_eq!(signer.verify(&other.policy, &signed.signature, NOW), None);
        assert_eq!(signer.verify(&signed.policy, "zz", NOW), None);

        let foreign = UploadSigner::generate();
        assert_eq!(foreign.verify(&signed.policy, &signed.signature, NOW), None);
    }
}
