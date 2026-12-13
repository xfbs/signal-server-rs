//! In-process notification of connected devices.
//!
//! Messages are always written to the database first. The delivery hub then
//! tells the destination device's open connection, if there is one, to look for
//! new messages. This replaces the publish and subscribe system that the
//! reference server runs on Redis, which a single process does not need.

use crate::identifiers::DeviceId;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use uuid::Uuid;

/// An event for a connected device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// New messages were stored for the device.
    NewMessages,
    /// Another connection for the same device replaced this one.
    Displaced,
    /// The device was removed from its account, or its account was deleted
    /// or registered again.
    Removed,
}

type Key = (Uuid, DeviceId);

#[derive(Debug, Default)]
struct Inner {
    connections: Mutex<HashMap<Key, (u64, mpsc::UnboundedSender<Event>)>>,
    next_id: AtomicU64,
}

/// Registry of devices with an open connection.
#[derive(Debug, Clone, Default)]
pub struct DeliveryHub {
    inner: Arc<Inner>,
}

/// Registration of a connected device, removed when dropped.
#[derive(Debug)]
pub struct Presence {
    hub: DeliveryHub,
    key: Key,
    id: u64,
    /// Events for this connection.
    pub events: mpsc::UnboundedReceiver<Event>,
}

impl DeliveryHub {
    /// Registers a connection for a device. An existing connection for the same
    /// device receives [`Event::Displaced`].
    pub fn connect(&self, aci: Uuid, device_id: DeviceId) -> Presence {
        let (sender, events) = mpsc::unbounded_channel();
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let key = (aci, device_id);
        let previous = self.connections().insert(key, (id, sender));
        if let Some((_, previous)) = previous {
            let _ = previous.send(Event::Displaced);
        }
        Presence {
            hub: self.clone(),
            key,
            id,
            events,
        }
    }

    /// Returns true if the device has an open connection.
    pub fn is_connected(&self, aci: Uuid, device_id: DeviceId) -> bool {
        self.connections().contains_key(&(aci, device_id))
    }

    /// Tells the device's connection, if any, that new messages were stored.
    pub fn notify(&self, aci: Uuid, device_id: DeviceId) {
        if let Some((_, sender)) = self.connections().get(&(aci, device_id)) {
            let _ = sender.send(Event::NewMessages);
        }
    }

    /// Tells the device's connection, if any, that the device was removed.
    pub fn disconnect(&self, aci: Uuid, device_id: DeviceId) {
        if let Some((_, sender)) = self.connections().get(&(aci, device_id)) {
            let _ = sender.send(Event::Removed);
        }
    }

    /// Tells the connections of all devices of an account that they were
    /// removed.
    pub fn disconnect_account(&self, aci: Uuid) {
        for ((account, _), (_, sender)) in self.connections().iter() {
            if *account == aci {
                let _ = sender.send(Event::Removed);
            }
        }
    }

    fn connections(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<Key, (u64, mpsc::UnboundedSender<Event>)>> {
        // A panic while holding the lock cannot leave the map inconsistent.
        self.inner
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Drop for Presence {
    fn drop(&mut self) {
        let mut connections = self.hub.connections();
        if connections
            .get(&self.key)
            .is_some_and(|(id, _)| *id == self.id)
        {
            connections.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disconnects_all_devices_of_account() {
        let hub = DeliveryHub::default();
        let aci = Uuid::new_v4();
        let mut primary = hub.connect(aci, DEVICE);
        let mut linked = hub.connect(aci, DeviceId::new(2).unwrap());
        let mut other = hub.connect(Uuid::new_v4(), DEVICE);
        hub.disconnect_account(aci);
        assert_eq!(primary.events.try_recv(), Ok(Event::Removed));
        assert_eq!(linked.events.try_recv(), Ok(Event::Removed));
        assert!(other.events.try_recv().is_err());
    }

    const DEVICE: DeviceId = DeviceId::PRIMARY;

    #[test]
    fn notifies_connected_device() {
        let hub = DeliveryHub::default();
        let aci = Uuid::new_v4();
        assert!(!hub.is_connected(aci, DEVICE));
        hub.notify(aci, DEVICE);

        let mut presence = hub.connect(aci, DEVICE);
        assert!(hub.is_connected(aci, DEVICE));
        hub.notify(aci, DEVICE);
        assert_eq!(presence.events.try_recv(), Ok(Event::NewMessages));
        assert!(presence.events.try_recv().is_err());

        drop(presence);
        assert!(!hub.is_connected(aci, DEVICE));
    }

    #[test]
    fn new_connection_displaces_old_one() {
        let hub = DeliveryHub::default();
        let aci = Uuid::new_v4();
        let mut first = hub.connect(aci, DEVICE);
        let mut second = hub.connect(aci, DEVICE);
        assert_eq!(first.events.try_recv(), Ok(Event::Displaced));

        // Dropping the displaced connection keeps the new one registered.
        drop(first);
        assert!(hub.is_connected(aci, DEVICE));
        hub.notify(aci, DEVICE);
        assert_eq!(second.events.try_recv(), Ok(Event::NewMessages));
    }

    #[test]
    fn disconnect_removed_device() {
        let hub = DeliveryHub::default();
        let aci = Uuid::new_v4();
        let mut presence = hub.connect(aci, DEVICE);
        hub.disconnect(aci, DEVICE);
        assert_eq!(presence.events.try_recv(), Ok(Event::Removed));
    }

    #[test]
    fn devices_are_separate() {
        let hub = DeliveryHub::default();
        let aci = Uuid::new_v4();
        let mut primary = hub.connect(aci, DEVICE);
        let other = DeviceId::new(2).unwrap();
        hub.notify(aci, other);
        hub.notify(Uuid::new_v4(), DEVICE);
        assert!(primary.events.try_recv().is_err());
        assert!(!hub.is_connected(aci, other));
    }
}
