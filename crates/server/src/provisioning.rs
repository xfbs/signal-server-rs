//! In-process relay of provisioning messages to new devices.
//!
//! A device that is not yet part of an account opens a provisioning socket and
//! receives a random address. The primary device learns the address from a QR
//! code and sends an encrypted provisioning message to it, which the server
//! passes on to the socket. Addresses only live as long as their socket, so
//! they are kept in memory.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE;
use rand::{CryptoRng, Rng};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::oneshot;

/// Number of random bytes in a provisioning address.
const ADDRESS_LEN: usize = 16;

type Listeners = HashMap<String, oneshot::Sender<Vec<u8>>>;

/// Registry of open provisioning sockets by address.
#[derive(Debug, Clone, Default)]
pub struct ProvisioningHub {
    listeners: Arc<Mutex<Listeners>>,
}

/// A provisioning address with an open socket, removed when dropped.
#[derive(Debug)]
pub struct Listener {
    hub: ProvisioningHub,
    /// The address, in padded URL-safe base64 as the reference server encodes it.
    pub address: String,
    /// Receives the provisioning message sent to the address.
    pub message: oneshot::Receiver<Vec<u8>>,
}

impl ProvisioningHub {
    /// Registers a new random address.
    pub fn listen<R: Rng + CryptoRng>(&self, rng: &mut R) -> Listener {
        let mut bytes = [0; ADDRESS_LEN];
        rng.fill_bytes(&mut bytes);
        let address = URL_SAFE.encode(bytes);
        let (sender, message) = oneshot::channel();
        self.listeners().insert(address.clone(), sender);
        Listener {
            hub: self.clone(),
            address,
            message,
        }
    }

    /// Sends a message to an address. Returns false if no socket listens on it.
    ///
    /// Each address receives at most one message.
    pub fn send(&self, address: &str, message: Vec<u8>) -> bool {
        self.listeners()
            .remove(address)
            .is_some_and(|sender| sender.send(message).is_ok())
    }

    fn listeners(&self) -> MutexGuard<'_, Listeners> {
        // A panic while holding the lock cannot leave the map inconsistent.
        self.listeners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.hub.listeners().remove(&self.address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivers_one_message() {
        let hub = ProvisioningHub::default();
        let mut listener = hub.listen(&mut rand::rng());
        assert_eq!(listener.address.len(), 24);
        assert!(hub.send(&listener.address, vec![1, 2]));
        assert_eq!(listener.message.try_recv(), Ok(vec![1, 2]));
        assert!(!hub.send(&listener.address, vec![3]));
    }

    #[test]
    fn unknown_and_closed_addresses() {
        let hub = ProvisioningHub::default();
        assert!(!hub.send("nobody", vec![]));
        let listener = hub.listen(&mut rand::rng());
        let address = listener.address.clone();
        drop(listener);
        assert!(!hub.send(&address, vec![]));
    }

    #[test]
    fn addresses_are_distinct() {
        let hub = ProvisioningHub::default();
        let first = hub.listen(&mut rand::rng());
        let second = hub.listen(&mut rand::rng());
        assert_ne!(first.address, second.address);
    }
}
