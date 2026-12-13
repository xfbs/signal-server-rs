//! Storage of pre-keys that other clients fetch to start sessions.
//!
//! Each device has, per identity, one signed EC pre-key and one Kyber last
//! resort key that are handed out repeatedly, plus batches of one-time EC and
//! Kyber pre-keys that are deleted when handed out.

use super::Database;
use super::accounts::{SignedKeyTable, select_signed_key, upsert_signed_key};
use crate::db::SignedKey;
use crate::identifiers::{DeviceId, IdentityType};
use sqlx::SqliteConnection;
use uuid::Uuid;

/// An unsigned one-time EC pre-key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcPreKey {
    /// Key ID chosen by the client.
    pub key_id: u32,
    /// Serialized public key.
    pub public_key: Vec<u8>,
}

/// Keys uploaded by a device. Absent or empty fields leave stored keys unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyUpload {
    /// One-time EC pre-keys. If not empty, they replace all stored ones.
    pub ec_one_time: Vec<EcPreKey>,
    /// New signed EC pre-key.
    pub ec_signed: Option<SignedKey>,
    /// One-time Kyber pre-keys. If not empty, they replace all stored ones.
    pub kem_one_time: Vec<SignedKey>,
    /// New Kyber last resort key.
    pub kem_last_resort: Option<SignedKey>,
}

/// The keys handed out for one device, to start a session with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePreKeys {
    /// The signed EC pre-key.
    pub ec_signed: SignedKey,
    /// A one-time EC pre-key, if any were left.
    pub ec_one_time: Option<EcPreKey>,
    /// A one-time Kyber pre-key, or the last resort key if none were left.
    pub kem: SignedKey,
}

impl Database {
    /// Counts the stored one-time EC and Kyber pre-keys of a device.
    pub async fn one_time_pre_key_counts(
        &self,
        aci: Uuid,
        device_id: DeviceId,
        identity: IdentityType,
    ) -> anyhow::Result<(u32, u32)> {
        let (ec, kem): (u32, u32) = sqlx::query_as(
            "SELECT
                (SELECT count(*) FROM ec_one_time_pre_keys
                 WHERE aci = ?1 AND device_id = ?2 AND identity = ?3),
                (SELECT count(*) FROM kem_one_time_pre_keys
                 WHERE aci = ?1 AND device_id = ?2 AND identity = ?3)",
        )
        .bind(aci.hyphenated())
        .bind(device_id.get())
        .bind(identity.as_str())
        .fetch_one(self.pool())
        .await?;
        Ok((ec, kem))
    }

    /// Stores keys uploaded by a device.
    pub async fn upload_keys(
        &self,
        aci: Uuid,
        device_id: DeviceId,
        identity: IdentityType,
        upload: &KeyUpload,
    ) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        if !upload.ec_one_time.is_empty() {
            replace_ec_one_time(&mut tx, aci, device_id, identity, &upload.ec_one_time).await?;
        }
        if !upload.kem_one_time.is_empty() {
            replace_kem_one_time(&mut tx, aci, device_id, identity, &upload.kem_one_time).await?;
        }
        if let Some(key) = &upload.ec_signed {
            let table = SignedKeyTable::EcSignedPreKeys;
            upsert_signed_key(&mut tx, table, aci, device_id, identity, key).await?;
        }
        if let Some(key) = &upload.kem_last_resort {
            let table = SignedKeyTable::KemLastResortKeys;
            upsert_signed_key(&mut tx, table, aci, device_id, identity, key).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Takes the pre-keys for starting a session with a device.
    ///
    /// The one-time keys with the lowest IDs are removed from storage. Returns
    /// nothing if the device lacks a signed pre-key or a last resort key.
    pub async fn take_pre_keys(
        &self,
        aci: Uuid,
        device_id: DeviceId,
        identity: IdentityType,
    ) -> anyhow::Result<Option<DevicePreKeys>> {
        let mut tx = self.begin_write().await?;
        let ec_signed = select_signed_key(
            &mut tx,
            SignedKeyTable::EcSignedPreKeys,
            aci,
            device_id,
            identity,
        )
        .await?;
        let last_resort = select_signed_key(
            &mut tx,
            SignedKeyTable::KemLastResortKeys,
            aci,
            device_id,
            identity,
        )
        .await?;
        let (Some(ec_signed), Some(last_resort)) = (ec_signed, last_resort) else {
            return Ok(None);
        };

        let ec_one_time: Option<(u32, Vec<u8>)> = sqlx::query_as(
            "DELETE FROM ec_one_time_pre_keys WHERE rowid = (
                SELECT rowid FROM ec_one_time_pre_keys
                WHERE aci = ?1 AND device_id = ?2 AND identity = ?3
                ORDER BY key_id LIMIT 1
             ) RETURNING key_id, public_key",
        )
        .bind(aci.hyphenated())
        .bind(device_id.get())
        .bind(identity.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        let kem_one_time: Option<(u32, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "DELETE FROM kem_one_time_pre_keys WHERE rowid = (
                SELECT rowid FROM kem_one_time_pre_keys
                WHERE aci = ?1 AND device_id = ?2 AND identity = ?3
                ORDER BY key_id LIMIT 1
             ) RETURNING key_id, public_key, signature",
        )
        .bind(aci.hyphenated())
        .bind(device_id.get())
        .bind(identity.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(Some(DevicePreKeys {
            ec_signed,
            ec_one_time: ec_one_time.map(|(key_id, public_key)| EcPreKey { key_id, public_key }),
            kem: kem_one_time
                .map(|(key_id, public_key, signature)| SignedKey {
                    key_id,
                    public_key,
                    signature,
                })
                .unwrap_or(last_resort),
        }))
    }
}

async fn replace_ec_one_time(
    conn: &mut SqliteConnection,
    aci: Uuid,
    device_id: DeviceId,
    identity: IdentityType,
    keys: &[EcPreKey],
) -> anyhow::Result<()> {
    sqlx::query(
        "DELETE FROM ec_one_time_pre_keys WHERE aci = ? AND device_id = ? AND identity = ?",
    )
    .bind(aci.hyphenated())
    .bind(device_id.get())
    .bind(identity.as_str())
    .execute(&mut *conn)
    .await?;
    for key in keys {
        sqlx::query(
            "INSERT OR REPLACE INTO ec_one_time_pre_keys (aci, device_id, identity, key_id, public_key)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(aci.hyphenated())
        .bind(device_id.get())
        .bind(identity.as_str())
        .bind(key.key_id)
        .bind(&key.public_key)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

async fn replace_kem_one_time(
    conn: &mut SqliteConnection,
    aci: Uuid,
    device_id: DeviceId,
    identity: IdentityType,
    keys: &[SignedKey],
) -> anyhow::Result<()> {
    sqlx::query(
        "DELETE FROM kem_one_time_pre_keys WHERE aci = ? AND device_id = ? AND identity = ?",
    )
    .bind(aci.hyphenated())
    .bind(device_id.get())
    .bind(identity.as_str())
    .execute(&mut *conn)
    .await?;
    for key in keys {
        sqlx::query(
            "INSERT OR REPLACE INTO kem_one_time_pre_keys
                (aci, device_id, identity, key_id, public_key, signature)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(aci.hyphenated())
        .bind(device_id.get())
        .bind(identity.as_str())
        .bind(key.key_id)
        .bind(&key.public_key)
        .bind(&key.signature)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::accounts::tests::registration;

    fn ec(key_id: u32) -> EcPreKey {
        EcPreKey {
            key_id,
            public_key: vec![key_id as u8; 33],
        }
    }

    fn kem(key_id: u32) -> SignedKey {
        SignedKey {
            key_id,
            public_key: vec![key_id as u8; 10],
            signature: vec![1; 64],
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

    const PRIMARY: DeviceId = DeviceId::PRIMARY;

    #[tokio::test]
    async fn upload_and_count() {
        let (_dir, db, aci) = registered().await;
        assert_eq!(
            db.one_time_pre_key_counts(aci, PRIMARY, IdentityType::Aci)
                .await
                .unwrap(),
            (0, 0)
        );
        let upload = KeyUpload {
            ec_one_time: vec![ec(1), ec(2), ec(3)],
            kem_one_time: vec![kem(10)],
            ..Default::default()
        };
        db.upload_keys(aci, PRIMARY, IdentityType::Aci, &upload)
            .await
            .unwrap();
        assert_eq!(
            db.one_time_pre_key_counts(aci, PRIMARY, IdentityType::Aci)
                .await
                .unwrap(),
            (3, 1)
        );
        assert_eq!(
            db.one_time_pre_key_counts(aci, PRIMARY, IdentityType::Pni)
                .await
                .unwrap(),
            (0, 0)
        );
    }

    #[tokio::test]
    async fn upload_replaces_only_nonempty_batches() {
        let (_dir, db, aci) = registered().await;
        let first = KeyUpload {
            ec_one_time: vec![ec(1), ec(2)],
            kem_one_time: vec![kem(10), kem(11)],
            ..Default::default()
        };
        db.upload_keys(aci, PRIMARY, IdentityType::Aci, &first)
            .await
            .unwrap();
        let second = KeyUpload {
            ec_one_time: vec![ec(5)],
            ..Default::default()
        };
        db.upload_keys(aci, PRIMARY, IdentityType::Aci, &second)
            .await
            .unwrap();
        assert_eq!(
            db.one_time_pre_key_counts(aci, PRIMARY, IdentityType::Aci)
                .await
                .unwrap(),
            (1, 2)
        );
    }

    #[tokio::test]
    async fn take_hands_out_lowest_ids_then_last_resort() {
        let (_dir, db, aci) = registered().await;
        let upload = KeyUpload {
            ec_one_time: vec![ec(7), ec(3)],
            kem_one_time: vec![kem(20)],
            ..Default::default()
        };
        db.upload_keys(aci, PRIMARY, IdentityType::Aci, &upload)
            .await
            .unwrap();
        let signed = db
            .ec_signed_pre_key(aci, PRIMARY, IdentityType::Aci)
            .await
            .unwrap()
            .unwrap();
        let last_resort = db
            .kem_last_resort_key(aci, PRIMARY, IdentityType::Aci)
            .await
            .unwrap()
            .unwrap();

        let first = db
            .take_pre_keys(aci, PRIMARY, IdentityType::Aci)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.ec_signed, signed);
        assert_eq!(first.ec_one_time, Some(ec(3)));
        assert_eq!(first.kem, kem(20));

        let second = db
            .take_pre_keys(aci, PRIMARY, IdentityType::Aci)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(second.ec_one_time, Some(ec(7)));
        assert_eq!(second.kem, last_resort);

        let third = db
            .take_pre_keys(aci, PRIMARY, IdentityType::Aci)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(third.ec_one_time, None);
        assert_eq!(third.kem, last_resort, "last resort key is reused");
    }

    #[tokio::test]
    async fn upload_replaces_signed_keys() {
        let (_dir, db, aci) = registered().await;
        let upload = KeyUpload {
            ec_signed: Some(kem(30)),
            kem_last_resort: Some(kem(31)),
            ..Default::default()
        };
        db.upload_keys(aci, PRIMARY, IdentityType::Pni, &upload)
            .await
            .unwrap();
        let keys = db
            .take_pre_keys(aci, PRIMARY, IdentityType::Pni)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(keys.ec_signed, kem(30));
        assert_eq!(keys.kem, kem(31));
    }

    #[tokio::test]
    async fn take_from_unknown_device() {
        let (_dir, db, aci) = registered().await;
        let device = DeviceId::new(2).unwrap();
        assert_eq!(
            db.take_pre_keys(aci, device, IdentityType::Aci)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn keys_are_deleted_with_account() {
        let (_dir, db, aci) = registered().await;
        let upload = KeyUpload {
            ec_one_time: vec![ec(1)],
            ..Default::default()
        };
        db.upload_keys(aci, PRIMARY, IdentityType::Aci, &upload)
            .await
            .unwrap();
        db.delete_account(aci).await.unwrap();
        let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM ec_one_time_pre_keys")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(count, 0);
    }
}
