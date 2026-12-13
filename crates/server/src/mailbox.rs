//! Short-lived values that clients wait for.
//!
//! Some exchanges between two devices only need the server to pass a small
//! value from one to the other, such as where an uploaded transfer archive is.
//! One device leaves the value under a key and the other waits for it. Values
//! expire after a while and live in memory, since they are only useful while
//! both devices are in the middle of the exchange. This replaces the expiring
//! keys and notifications that the reference server keeps in Redis.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// Values by key, each kept until it expires, and the clients waiting for them.
#[derive(Debug)]
pub struct Mailbox<K, V> {
    lifetime: Duration,
    inner: Arc<Mutex<Inner<K, V>>>,
}

impl<K, V> Clone for Mailbox<K, V> {
    fn clone(&self) -> Self {
        Self {
            lifetime: self.lifetime,
            inner: self.inner.clone(),
        }
    }
}

#[derive(Debug)]
struct Inner<K, V> {
    values: HashMap<K, (V, Instant)>,
    waiters: HashMap<K, (u64, oneshot::Sender<Option<V>>)>,
    next_waiter: u64,
}

impl<K: Eq + Hash + Clone, V: Clone> Mailbox<K, V> {
    /// Creates a mailbox whose values expire `lifetime` after they are put.
    pub fn new(lifetime: Duration) -> Self {
        Self {
            lifetime,
            inner: Arc::new(Mutex::new(Inner {
                values: HashMap::new(),
                waiters: HashMap::new(),
                next_waiter: 0,
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner<K, V>> {
        // A panic while holding the lock cannot leave the maps inconsistent.
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Stores `value` under `key`, replacing an earlier one, and hands it to
    /// the client waiting for it.
    pub fn put(&self, key: K, value: V) {
        let mut inner = self.lock();
        if let Some((_, waiter)) = inner.waiters.remove(&key) {
            let _ = waiter.send(Some(value.clone()));
        }
        let expires = Instant::now() + self.lifetime;
        inner.values.insert(key, (value, expires));
    }

    /// Returns the value under `key` once there is one, or `None` after
    /// `timeout`.
    ///
    /// Only one client waits for a key at a time. A new waiter ends the wait
    /// of the previous one, which gets `None`.
    pub async fn wait(&self, key: K, timeout: Duration) -> Option<V> {
        let (id, receiver) = {
            let mut inner = self.lock();
            if let Some((value, expires)) = inner.values.get(&key)
                && *expires > Instant::now()
            {
                return Some(value.clone());
            }
            let (sender, receiver) = oneshot::channel();
            let id = inner.next_waiter;
            inner.next_waiter += 1;
            if let Some((_, previous)) = inner.waiters.insert(key.clone(), (id, sender)) {
                let _ = previous.send(None);
            }
            (id, receiver)
        };
        let result = tokio::time::timeout(timeout, receiver).await;
        let mut inner = self.lock();
        if inner
            .waiters
            .get(&key)
            .is_some_and(|(waiter, _)| *waiter == id)
        {
            inner.waiters.remove(&key);
        }
        result.ok().and_then(Result::ok).flatten()
    }

    /// Forgets expired values.
    pub fn prune(&self) {
        let now = Instant::now();
        self.lock().values.retain(|_, (_, expires)| *expires > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHORT: Duration = Duration::from_millis(50);
    const LONG: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn returns_stored_value_at_once() {
        let mailbox = Mailbox::new(LONG);
        mailbox.put("a", 1);
        assert_eq!(mailbox.wait("a", SHORT).await, Some(1));
        // Values stay until they expire.
        assert_eq!(mailbox.wait("a", SHORT).await, Some(1));
        assert_eq!(mailbox.wait("b", SHORT).await, None);
    }

    #[tokio::test]
    async fn wakes_waiter() {
        let mailbox = Mailbox::new(LONG);
        let waiting = tokio::spawn({
            let mailbox = mailbox.clone();
            async move { mailbox.wait("a", LONG).await }
        });
        while mailbox.lock().waiters.is_empty() {
            tokio::task::yield_now().await;
        }
        mailbox.put("a", 2);
        assert_eq!(waiting.await.unwrap(), Some(2));
        assert!(mailbox.lock().waiters.is_empty());
    }

    #[tokio::test]
    async fn new_waiter_displaces_old_one() {
        let mailbox: Mailbox<&str, i32> = Mailbox::new(LONG);
        let first = tokio::spawn({
            let mailbox = mailbox.clone();
            async move { mailbox.wait("a", LONG).await }
        });
        while mailbox.lock().waiters.is_empty() {
            tokio::task::yield_now().await;
        }
        let second = tokio::spawn({
            let mailbox = mailbox.clone();
            async move { mailbox.wait("a", LONG).await }
        });
        assert_eq!(first.await.unwrap(), None);
        mailbox.put("a", 3);
        assert_eq!(second.await.unwrap(), Some(3));
    }

    #[tokio::test]
    async fn values_expire() {
        let mailbox = Mailbox::new(Duration::ZERO);
        mailbox.put("a", 1);
        assert_eq!(mailbox.wait("a", SHORT).await, None);
        mailbox.prune();
        assert!(mailbox.lock().values.is_empty());
        assert!(mailbox.lock().waiters.is_empty());
    }
}
