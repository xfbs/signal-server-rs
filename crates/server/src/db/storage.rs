//! Storage of an account's encrypted manifest and records.
//!
//! A write replaces the manifest and changes records in one transaction, and
//! only applies if it is based on the stored manifest. Devices that lose a race
//! get the current manifest back and retry on top of it.

use super::Database;
use signal_proto::signal::{StorageItem, StorageManifest};
use uuid::Uuid;

/// Changes that one write makes.
#[derive(Debug, Clone, Copy)]
pub struct StorageWrite<'a> {
    /// The new manifest. Its version must be one more than the stored
    /// manifest's, unless there is none.
    pub manifest: &'a StorageManifest,
    /// Records to add or replace.
    pub inserts: &'a [StorageItem],
    /// Keys of records to delete.
    pub deletes: &'a [Vec<u8>],
    /// Whether to delete all records before applying the changes.
    pub clear_all: bool,
}

impl Database {
    /// Loads the manifest of an account.
    pub async fn storage_manifest(&self, aci: Uuid) -> anyhow::Result<Option<StorageManifest>> {
        let row: Option<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT version, value FROM storage_manifests WHERE aci = ?")
                .bind(aci.hyphenated())
                .fetch_optional(self.pool())
                .await?;
        row.map(|(version, value)| {
            Ok(StorageManifest {
                version: u64::try_from(version)?,
                value,
            })
        })
        .transpose()
    }

    /// Applies a write. Returns the stored manifest instead if the write is not
    /// based on it.
    pub async fn write_storage(
        &self,
        aci: Uuid,
        write: StorageWrite<'_>,
    ) -> anyhow::Result<Result<(), StorageManifest>> {
        let aci = aci.hyphenated();
        let version = i64::try_from(write.manifest.version)?;
        let mut tx = self.begin_write().await?;
        let stored: Option<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT version, value FROM storage_manifests WHERE aci = ?")
                .bind(aci)
                .fetch_optional(&mut *tx)
                .await?;
        if let Some((stored_version, value)) = stored
            && stored_version.checked_add(1) != Some(version)
        {
            return Ok(Err(StorageManifest {
                version: u64::try_from(stored_version)?,
                value,
            }));
        }
        sqlx::query(
            "INSERT OR REPLACE INTO storage_manifests (aci, version, value) VALUES (?, ?, ?)",
        )
        .bind(aci)
        .bind(version)
        .bind(&write.manifest.value)
        .execute(&mut *tx)
        .await?;
        if write.clear_all {
            sqlx::query("DELETE FROM storage_items WHERE aci = ?")
                .bind(aci)
                .execute(&mut *tx)
                .await?;
        }
        for key in write.deletes {
            sqlx::query("DELETE FROM storage_items WHERE aci = ? AND key = ?")
                .bind(aci)
                .bind(key)
                .execute(&mut *tx)
                .await?;
        }
        for item in write.inserts {
            sqlx::query("INSERT OR REPLACE INTO storage_items (aci, key, value) VALUES (?, ?, ?)")
                .bind(aci)
                .bind(&item.key)
                .bind(&item.value)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(Ok(()))
    }

    /// Loads the records with the given keys. Keys without a record are
    /// skipped.
    pub async fn storage_items(
        &self,
        aci: Uuid,
        keys: &[Vec<u8>],
    ) -> anyhow::Result<Vec<StorageItem>> {
        let mut connection = self.pool().acquire().await?;
        let mut items = Vec::new();
        for key in keys {
            let value: Option<Vec<u8>> =
                sqlx::query_scalar("SELECT value FROM storage_items WHERE aci = ? AND key = ?")
                    .bind(aci.hyphenated())
                    .bind(key)
                    .fetch_optional(&mut *connection)
                    .await?;
            if let Some(value) = value {
                items.push(StorageItem {
                    key: key.clone(),
                    value,
                });
            }
        }
        Ok(items)
    }

    /// Deletes the manifest and all records of an account.
    pub async fn delete_storage(&self, aci: Uuid) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        for sql in [
            "DELETE FROM storage_manifests WHERE aci = ?",
            "DELETE FROM storage_items WHERE aci = ?",
        ] {
            sqlx::query(sql)
                .bind(aci.hyphenated())
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::accounts::tests::registration;

    fn manifest(version: u64) -> StorageManifest {
        StorageManifest {
            version,
            value: vec![version as u8],
        }
    }

    fn item(key: u8, value: u8) -> StorageItem {
        StorageItem {
            key: vec![key],
            value: vec![value],
        }
    }

    fn write<'a>(
        manifest: &'a StorageManifest,
        inserts: &'a [StorageItem],
        deletes: &'a [Vec<u8>],
    ) -> StorageWrite<'a> {
        StorageWrite {
            manifest,
            inserts,
            deletes,
            clear_all: false,
        }
    }

    #[tokio::test]
    async fn writes_apply_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        let (account, _) = db
            .register(&registration("+14155550100", "pw"), 0)
            .await
            .unwrap();
        let aci = account.aci;
        let keys = [vec![1], vec![2], vec![3]];
        assert_eq!(db.storage_manifest(aci).await.unwrap(), None);

        // The first manifest may have any version.
        let first = manifest(5);
        let inserts = [item(1, 10), item(2, 20)];
        db.write_storage(aci, write(&first, &inserts, &[]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(db.storage_manifest(aci).await.unwrap(), Some(first.clone()));
        assert_eq!(
            db.storage_items(aci, &keys).await.unwrap(),
            [item(1, 10), item(2, 20)]
        );

        // Writes that skip or repeat a version get the stored manifest.
        for version in [5, 7] {
            let conflict = db
                .write_storage(aci, write(&manifest(version), &[item(3, 30)], &[]))
                .await
                .unwrap();
            assert_eq!(conflict, Err(first.clone()));
        }

        let next = manifest(6);
        db.write_storage(aci, write(&next, &[item(3, 30)], &[vec![1]]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            db.storage_items(aci, &keys).await.unwrap(),
            [item(2, 20), item(3, 30)]
        );

        let cleared = manifest(7);
        let inserts = [item(1, 11)];
        let write = StorageWrite {
            clear_all: true,
            ..write(&cleared, &inserts, &[])
        };
        db.write_storage(aci, write).await.unwrap().unwrap();
        assert_eq!(db.storage_items(aci, &keys).await.unwrap(), [item(1, 11)]);

        db.delete_storage(aci).await.unwrap();
        assert_eq!(db.storage_manifest(aci).await.unwrap(), None);
        assert!(db.storage_items(aci, &keys).await.unwrap().is_empty());
    }
}
