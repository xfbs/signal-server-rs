//! Storage of linked devices and the tokens that let them join an account.

use super::Database;
use super::accounts::{insert_device, insert_device_keys};
use crate::auth::SaltedTokenHash;
use crate::db::{DeviceKeys, DeviceSettings};
use crate::identifiers::DeviceId;
use sqlx::Row;
use uuid::Uuid;
use uuid::fmt::Hyphenated;

/// Most devices an account can have, including the primary device.
pub const MAX_DEVICES: usize = 6;

/// A stored link token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkToken {
    /// Account the token was issued for.
    pub aci: Uuid,
    /// Time the token was issued, in milliseconds since the epoch.
    pub created_at: i64,
    /// Device linked with the token and the time it was linked, once used.
    pub linked: Option<(DeviceId, i64)>,
}

/// A new device to add to an account.
#[derive(Debug, Clone)]
pub struct NewDevice {
    /// Hash of the device's password.
    pub auth_token: SaltedTokenHash,
    /// Device attributes.
    pub settings: DeviceSettings,
    /// Signed pre-keys for both identities.
    pub keys: DeviceKeys,
}

/// Why a device could not be linked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkError {
    /// The token is unknown, was issued before the cutoff, or was used.
    InvalidToken,
    /// The account already has [`MAX_DEVICES`] devices.
    TooManyDevices,
}

impl Database {
    /// Stores a link token for an account, and forgets tokens issued before
    /// `forget_before`.
    pub async fn create_link_token(
        &self,
        identifier: &str,
        aci: Uuid,
        now: i64,
        forget_before: i64,
    ) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query("DELETE FROM link_tokens WHERE created_at < ?")
            .bind(forget_before)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO link_tokens (identifier, aci, created_at) VALUES (?, ?, ?)")
            .bind(identifier)
            .bind(aci.hyphenated())
            .bind(now)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Looks up a link token by its identifier.
    pub async fn link_token(&self, identifier: &str) -> anyhow::Result<Option<LinkToken>> {
        let row = sqlx::query(
            "SELECT aci, created_at, device_id, linked_at FROM link_tokens WHERE identifier = ?",
        )
        .bind(identifier)
        .fetch_optional(self.pool())
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let device_id: Option<u8> = row.try_get("device_id")?;
        let linked_at: Option<i64> = row.try_get("linked_at")?;
        Ok(Some(LinkToken {
            aci: row.try_get::<Hyphenated, _>("aci")?.into_uuid(),
            created_at: row.try_get("created_at")?,
            linked: device_id.and_then(DeviceId::new).zip(linked_at),
        }))
    }

    /// Adds a device to the account of an unused link token issued at or after
    /// `issued_after`, and marks the token as used.
    ///
    /// The new device gets the lowest free device ID. Leftover messages and keys
    /// of a removed device with the same ID were deleted along with it.
    pub async fn link_device(
        &self,
        identifier: &str,
        device: &NewDevice,
        issued_after: i64,
        now: i64,
    ) -> anyhow::Result<Result<(Uuid, DeviceId), LinkError>> {
        let mut tx = self.begin_write().await?;
        let token: Option<(Hyphenated, Option<u8>)> = sqlx::query_as(
            "SELECT aci, device_id FROM link_tokens WHERE identifier = ? AND created_at >= ?",
        )
        .bind(identifier)
        .bind(issued_after)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((aci, None)) = token else {
            return Ok(Err(LinkError::InvalidToken));
        };
        let aci = aci.into_uuid();

        let used: Vec<u8> =
            sqlx::query_scalar("SELECT device_id FROM devices WHERE aci = ? ORDER BY device_id")
                .bind(aci.hyphenated())
                .fetch_all(&mut *tx)
                .await?;
        if used.len() >= MAX_DEVICES {
            return Ok(Err(LinkError::TooManyDevices));
        }
        let device_id =
            next_device_id(&used).ok_or_else(|| anyhow::anyhow!("no free device ID"))?;

        insert_device(
            &mut tx,
            aci,
            device_id,
            &device.auth_token,
            &device.settings,
            now,
        )
        .await?;
        insert_device_keys(&mut tx, aci, device_id, &device.keys).await?;
        sqlx::query("UPDATE link_tokens SET device_id = ?, linked_at = ? WHERE identifier = ?")
            .bind(device_id.get())
            .bind(now)
            .bind(identifier)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Ok((aci, device_id)))
    }

    /// Removes a device along with its keys and messages. Returns false if the
    /// device did not exist.
    pub async fn remove_device(&self, aci: Uuid, device_id: DeviceId) -> anyhow::Result<bool> {
        let result = sqlx::query("DELETE FROM devices WHERE aci = ? AND device_id = ?")
            .bind(aci.hyphenated())
            .bind(device_id.get())
            .execute(self.pool())
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Replaces the capabilities of a device.
    pub async fn set_capabilities(
        &self,
        aci: Uuid,
        device_id: DeviceId,
        capabilities: &[String],
    ) -> anyhow::Result<()> {
        sqlx::query("UPDATE devices SET capabilities = ? WHERE aci = ? AND device_id = ?")
            .bind(serde_json::to_string(capabilities)?)
            .bind(aci.hyphenated())
            .bind(device_id.get())
            .execute(self.pool())
            .await?;
        Ok(())
    }
}

/// Returns the lowest device ID above the primary device's that is not in
/// `used`, which must be sorted.
fn next_device_id(used: &[u8]) -> Option<DeviceId> {
    let mut candidate = DeviceId::PRIMARY.get() + 1;
    for &id in used {
        if id == candidate {
            candidate += 1;
        } else if id > candidate {
            break;
        }
    }
    DeviceId::new(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::accounts::tests::registration;
    use crate::db::{NewMessage, SignedKey};
    use crate::identifiers::IdentityType;
    use proptest::prelude::*;

    fn new_device(password: &str) -> NewDevice {
        let key = |key_id| SignedKey {
            key_id,
            public_key: vec![9; 33],
            signature: vec![0; 64],
        };
        NewDevice {
            auth_token: SaltedTokenHash::generate(password, &mut rand::rng()),
            settings: DeviceSettings {
                name: Some(b"laptop".to_vec()),
                registration_id: 7,
                pni_registration_id: 8,
                capabilities: vec![],
                fetches_messages: true,
                user_agent: Some("OWD".into()),
            },
            keys: DeviceKeys {
                aci_signed_pre_key: key(11),
                pni_signed_pre_key: key(12),
                aci_kem_last_resort_key: key(13),
                pni_kem_last_resort_key: key(14),
            },
        }
    }

    async fn database() -> (tempfile::TempDir, Database, Uuid) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        let (account, _) = db
            .register(&registration("+14155550100", "pw"), 0)
            .await
            .unwrap();
        (dir, db, account.aci)
    }

    #[test]
    fn next_device_id_fills_gaps() {
        assert_eq!(next_device_id(&[1]), DeviceId::new(2));
        assert_eq!(next_device_id(&[1, 2, 3]), DeviceId::new(4));
        assert_eq!(next_device_id(&[1, 3, 4]), DeviceId::new(2));
        assert_eq!(next_device_id(&[1, 2, 4]), DeviceId::new(3));
    }

    proptest! {
        #[test]
        fn next_device_id_is_free_and_lowest(mut used in proptest::collection::btree_set(1u8..20, 0..10)) {
            used.insert(1);
            let used: Vec<u8> = used.into_iter().collect();
            let next = next_device_id(&used).unwrap().get();
            prop_assert!(next > 1);
            prop_assert!(!used.contains(&next));
            prop_assert!((2..next).all(|id| used.contains(&id)));
        }
    }

    #[tokio::test]
    async fn link_token_is_used_once() {
        let (_dir, db, aci) = database().await;
        db.create_link_token("token", aci, 100, 0).await.unwrap();
        assert_eq!(
            db.link_token("token").await.unwrap(),
            Some(LinkToken {
                aci,
                created_at: 100,
                linked: None
            })
        );

        let device = new_device("secret");
        let linked = db.link_device("token", &device, 50, 200).await.unwrap();
        let device_id = DeviceId::new(2).unwrap();
        assert_eq!(linked, Ok((aci, device_id)));
        assert_eq!(
            db.link_token("token").await.unwrap().unwrap().linked,
            Some((device_id, 200))
        );

        let stored = db.device(aci, device_id).await.unwrap().unwrap();
        assert!(stored.auth_token.verify("secret"));
        assert_eq!(stored.settings, device.settings);
        assert_eq!(stored.created_at, 200);
        let key = db
            .kem_last_resort_key(aci, device_id, IdentityType::Pni)
            .await
            .unwrap();
        assert_eq!(key, Some(device.keys.pni_kem_last_resort_key.clone()));

        assert_eq!(
            db.link_device("token", &device, 50, 300).await.unwrap(),
            Err(LinkError::InvalidToken)
        );
    }

    #[tokio::test]
    async fn link_rejects_unknown_and_expired_tokens() {
        let (_dir, db, aci) = database().await;
        let device = new_device("secret");
        assert_eq!(
            db.link_device("missing", &device, 0, 0).await.unwrap(),
            Err(LinkError::InvalidToken)
        );
        db.create_link_token("old", aci, 100, 0).await.unwrap();
        assert_eq!(
            db.link_device("old", &device, 101, 200).await.unwrap(),
            Err(LinkError::InvalidToken)
        );
    }

    #[tokio::test]
    async fn old_tokens_are_forgotten() {
        let (_dir, db, aci) = database().await;
        db.create_link_token("old", aci, 100, 0).await.unwrap();
        db.create_link_token("new", aci, 200, 150).await.unwrap();
        assert_eq!(db.link_token("old").await.unwrap(), None);
        assert!(db.link_token("new").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn device_limit() {
        let (_dir, db, aci) = database().await;
        for i in 1..MAX_DEVICES {
            let token = format!("token{i}");
            db.create_link_token(&token, aci, 0, 0).await.unwrap();
            assert!(
                db.link_device(&token, &new_device("pw"), 0, 0)
                    .await
                    .unwrap()
                    .is_ok()
            );
        }
        db.create_link_token("last", aci, 0, 0).await.unwrap();
        assert_eq!(
            db.link_device("last", &new_device("pw"), 0, 0)
                .await
                .unwrap(),
            Err(LinkError::TooManyDevices)
        );

        // Removing a device frees its ID for the next one.
        let three = DeviceId::new(3).unwrap();
        assert!(db.remove_device(aci, three).await.unwrap());
        assert!(!db.remove_device(aci, three).await.unwrap());
        assert_eq!(
            db.link_device("last", &new_device("pw"), 0, 0)
                .await
                .unwrap(),
            Ok((aci, three))
        );
    }

    #[tokio::test]
    async fn removing_device_deletes_its_messages() {
        let (_dir, db, aci) = database().await;
        db.create_link_token("token", aci, 0, 0).await.unwrap();
        let (_, device_id) = db
            .link_device("token", &new_device("pw"), 0, 0)
            .await
            .unwrap()
            .unwrap();
        let message = NewMessage {
            aci,
            device_id,
            guid: Uuid::new_v4(),
            server_timestamp: 1,
            envelope: vec![1],
        };
        db.insert_messages(&[message]).await.unwrap();
        db.remove_device(aci, device_id).await.unwrap();
        assert!(
            db.pending_messages(aci, device_id, 0, 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(db.device(aci, device_id).await.unwrap(), None);
    }

    #[tokio::test]
    async fn set_capabilities_replaces_list() {
        let (_dir, db, aci) = database().await;
        let capabilities = vec!["transfer".to_owned()];
        db.set_capabilities(aci, DeviceId::PRIMARY, &capabilities)
            .await
            .unwrap();
        let device = db.device(aci, DeviceId::PRIMARY).await.unwrap().unwrap();
        assert_eq!(device.settings.capabilities, capabilities);
    }

    #[tokio::test]
    async fn takeover_deletes_link_tokens() {
        let (_dir, db, aci) = database().await;
        db.create_link_token("token", aci, 0, 0).await.unwrap();
        db.register(&registration("+14155550100", "new"), 1)
            .await
            .unwrap();
        assert_eq!(db.link_token("token").await.unwrap(), None);
    }
}
