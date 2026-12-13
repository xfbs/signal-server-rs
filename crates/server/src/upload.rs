//! Signed upload forms.
//!
//! Clients upload some files, such as avatars, with a form that the server
//! hands out beforehand, like a pre-signed form for S3. The form names the
//! object to write and the largest allowed size. The server signs it with a key
//! that only lives as long as the process, so a form only works on the server
//! that issued it, and only until it expires.

use hmac::{Hmac, KeyInit, Mac};
use rand::RngCore;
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

impl UploadSigner {
    /// Creates a signer with a fresh random key.
    pub fn generate() -> Self {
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
        let policy = Policy {
            key: key.to_owned(),
            expiration: now + FORM_LIFETIME,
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
