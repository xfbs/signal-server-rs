//! Tokens for linking new devices to an account.
//!
//! A primary device asks for a link token and passes it to the new device inside
//! the encrypted provisioning message. The new device presents the token when it
//! links itself. Meanwhile, the primary device waits for the link to complete,
//! naming the token by its identifier, a hash of the token. The server only
//! stores identifiers, so a database leak does not reveal usable tokens.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::{CryptoRng, Rng};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::Notify;

/// How long a link token can be used after it was issued, in milliseconds.
pub const TOKEN_LIFETIME_MS: i64 = 10 * 60 * 1000;

/// How long a used token is remembered for waiting devices, in milliseconds.
pub const LINKED_RETENTION_MS: i64 = 60 * 60 * 1000;

/// Number of random bytes in a link token.
const TOKEN_LEN: usize = 32;

/// Generates a new link token.
pub fn generate_token<R: Rng + CryptoRng>(rng: &mut R) -> String {
    let mut bytes = [0; TOKEN_LEN];
    rng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Returns the identifier of a token: its SHA-256 hash in unpadded URL-safe
/// base64, as the reference server computes it.
pub fn token_identifier(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}

/// Returns true if `identifier` has the shape of a token identifier.
pub fn is_valid_identifier(identifier: &str) -> bool {
    URL_SAFE_NO_PAD
        .decode(identifier)
        .is_ok_and(|hash| hash.len() == Sha256::output_size())
}

/// Wakes devices waiting for a new device to be linked.
#[derive(Debug, Clone, Default)]
pub struct LinkNotifier {
    notify: Arc<Notify>,
}

impl LinkNotifier {
    /// Wakes every waiting device, which then checks whether its token was used.
    pub fn notify(&self) {
        self.notify.notify_waiters();
    }

    /// Returns a future that resolves on the next notification. Register it
    /// before checking the database, so that a link in between is not missed.
    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn identifier_matches_reference_algorithm() {
        // SHA-256 of "abc", in unpadded URL-safe base64.
        assert_eq!(
            token_identifier("abc"),
            "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
        );
    }

    #[test]
    fn tokens_are_random() {
        let mut rng = rand::rng();
        let token = generate_token(&mut rng);
        assert_eq!(token.len(), 43);
        assert_ne!(token, generate_token(&mut rng));
    }

    #[test]
    fn identifier_shape() {
        assert!(!is_valid_identifier(""));
        assert!(!is_valid_identifier("abc"));
        assert!(!is_valid_identifier(&"A".repeat(44)));
    }

    proptest! {
        #[test]
        fn identifiers_are_valid(token in ".*") {
            prop_assert!(is_valid_identifier(&token_identifier(&token)));
        }
    }

    #[tokio::test]
    async fn notifier_wakes_registered_waiters() {
        let notifier = LinkNotifier::default();
        let notified = notifier.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        notifier.notify();
        notified.await;
    }
}
