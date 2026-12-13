//! Storage of messages waiting for delivery.

use super::Database;
use crate::identifiers::DeviceId;
use uuid::Uuid;
use uuid::fmt::Hyphenated;

/// A message to store for one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewMessage {
    /// Destination account.
    pub aci: Uuid,
    /// Destination device.
    pub device_id: DeviceId,
    /// Server-assigned GUID.
    pub guid: Uuid,
    /// Time the server received the message, in milliseconds since the epoch.
    pub server_timestamp: i64,
    /// Serialized envelope.
    pub envelope: Vec<u8>,
}

/// A stored message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    /// Row ID, increasing in delivery order.
    pub id: i64,
    /// Server-assigned GUID.
    pub guid: Uuid,
    /// Serialized envelope.
    pub envelope: Vec<u8>,
}

impl Database {
    /// Stores messages in a single transaction.
    pub async fn insert_messages(&self, messages: &[NewMessage]) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        for message in messages {
            sqlx::query(
                "INSERT INTO messages (guid, aci, device_id, server_timestamp, envelope)
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(message.guid.hyphenated())
            .bind(message.aci.hyphenated())
            .bind(message.device_id.get())
            .bind(message.server_timestamp)
            .bind(&message.envelope)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Lists up to `limit` messages for a device with an ID above `after_id`, in
    /// delivery order.
    pub async fn pending_messages(
        &self,
        aci: Uuid,
        device_id: DeviceId,
        after_id: i64,
        limit: u32,
    ) -> anyhow::Result<Vec<StoredMessage>> {
        let rows: Vec<(i64, Hyphenated, Vec<u8>)> = sqlx::query_as(
            "SELECT id, guid, envelope FROM messages
             WHERE aci = ? AND device_id = ? AND id > ?
             ORDER BY id LIMIT ?",
        )
        .bind(aci.hyphenated())
        .bind(device_id.get())
        .bind(after_id)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, guid, envelope)| StoredMessage {
                id,
                guid: guid.into_uuid(),
                envelope,
            })
            .collect())
    }

    /// Deletes a delivered message. Returns false if it did not exist.
    pub async fn delete_message(
        &self,
        aci: Uuid,
        device_id: DeviceId,
        id: i64,
    ) -> anyhow::Result<bool> {
        let result = sqlx::query("DELETE FROM messages WHERE id = ? AND aci = ? AND device_id = ?")
            .bind(id)
            .bind(aci.hyphenated())
            .bind(device_id.get())
            .execute(self.pool())
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Returns the server timestamp of the oldest message waiting for a device.
    pub async fn oldest_pending_timestamp(
        &self,
        aci: Uuid,
        device_id: DeviceId,
    ) -> anyhow::Result<Option<i64>> {
        Ok(sqlx::query_scalar(
            "SELECT min(server_timestamp) FROM messages WHERE aci = ? AND device_id = ?",
        )
        .bind(aci.hyphenated())
        .bind(device_id.get())
        .fetch_one(self.pool())
        .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::accounts::tests::registration;

    fn message(aci: Uuid, content: u8) -> NewMessage {
        NewMessage {
            aci,
            device_id: DeviceId::PRIMARY,
            guid: Uuid::new_v4(),
            server_timestamp: 1,
            envelope: vec![content],
        }
    }

    async fn registered() -> (tempfile::TempDir, Database, Uuid) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        let (account, _) = db
            .register(&registration("+14155550100", "pw"), 0)
            .await
            .unwrap();
        (dir, db, account.aci)
    }

    #[tokio::test]
    async fn insert_list_and_delete() {
        let (_dir, db, aci) = registered().await;
        let messages = [message(aci, 1), message(aci, 2), message(aci, 3)];
        db.insert_messages(&messages).await.unwrap();

        let stored = db
            .pending_messages(aci, DeviceId::PRIMARY, 0, 10)
            .await
            .unwrap();
        let contents: Vec<u8> = stored.iter().map(|m| m.envelope[0]).collect();
        assert_eq!(contents, vec![1, 2, 3]);
        assert_eq!(stored[0].guid, messages[0].guid);

        let page = db
            .pending_messages(aci, DeviceId::PRIMARY, stored[0].id, 1)
            .await
            .unwrap();
        assert_eq!(page, vec![stored[1].clone()]);

        assert!(
            db.delete_message(aci, DeviceId::PRIMARY, stored[1].id)
                .await
                .unwrap()
        );
        assert!(
            !db.delete_message(aci, DeviceId::PRIMARY, stored[1].id)
                .await
                .unwrap()
        );
        let remaining = db
            .pending_messages(aci, DeviceId::PRIMARY, 0, 10)
            .await
            .unwrap();
        assert_eq!(remaining.len(), 2);
    }

    #[tokio::test]
    async fn oldest_pending_timestamp() {
        let (_dir, db, aci) = registered().await;
        let device = DeviceId::PRIMARY;
        assert_eq!(
            db.oldest_pending_timestamp(aci, device).await.unwrap(),
            None
        );
        let mut later = message(aci, 1);
        later.server_timestamp = 20;
        let mut earlier = message(aci, 2);
        earlier.server_timestamp = 10;
        db.insert_messages(&[later, earlier]).await.unwrap();
        assert_eq!(
            db.oldest_pending_timestamp(aci, device).await.unwrap(),
            Some(10)
        );
    }

    #[tokio::test]
    async fn messages_are_per_device() {
        let (_dir, db, aci) = registered().await;
        db.insert_messages(&[message(aci, 1)]).await.unwrap();
        let other = DeviceId::new(2).unwrap();
        assert!(
            db.pending_messages(aci, other, 0, 10)
                .await
                .unwrap()
                .is_empty()
        );
        let stored = db
            .pending_messages(aci, DeviceId::PRIMARY, 0, 10)
            .await
            .unwrap();
        assert!(!db.delete_message(aci, other, stored[0].id).await.unwrap());
    }

    #[tokio::test]
    async fn insert_for_unknown_device_fails_atomically() {
        let (_dir, db, aci) = registered().await;
        let mut bad = message(aci, 2);
        bad.device_id = DeviceId::new(5).unwrap();
        assert!(db.insert_messages(&[message(aci, 1), bad]).await.is_err());
        assert!(
            db.pending_messages(aci, DeviceId::PRIMARY, 0, 10)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn messages_are_deleted_with_devices() {
        let (_dir, db, aci) = registered().await;
        db.insert_messages(&[message(aci, 1)]).await.unwrap();
        // Re-registration replaces the devices, which drops their messages.
        db.register(&registration("+14155550100", "new"), 0)
            .await
            .unwrap();
        assert!(
            db.pending_messages(aci, DeviceId::PRIMARY, 0, 10)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
