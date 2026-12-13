//! Storage of resumable uploads in progress.

use super::Database;

/// A resumable upload in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Upload {
    /// Total length in bytes, if the client has declared it.
    pub length: Option<u64>,
    /// Time the upload started, in milliseconds since the epoch.
    pub created_at: i64,
}

impl Database {
    /// Starts an upload of the object `name`. Returns false if an upload of
    /// that object already exists.
    pub async fn create_upload(
        &self,
        name: &str,
        length: Option<u64>,
        now: i64,
    ) -> anyhow::Result<bool> {
        let length = length.map(i64::try_from).transpose()?;
        let result = sqlx::query(
            "INSERT OR IGNORE INTO uploads (name, length, created_at) VALUES (?, ?, ?)",
        )
        .bind(name)
        .bind(length)
        .bind(now)
        .execute(self.pool())
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Looks up an upload in progress.
    pub async fn upload(&self, name: &str) -> anyhow::Result<Option<Upload>> {
        let row: Option<(Option<i64>, i64)> =
            sqlx::query_as("SELECT length, created_at FROM uploads WHERE name = ?")
                .bind(name)
                .fetch_optional(self.pool())
                .await?;
        row.map(|(length, created_at)| {
            Ok(Upload {
                length: length.map(u64::try_from).transpose()?,
                created_at,
            })
        })
        .transpose()
    }

    /// Sets the length of an upload whose length was deferred.
    pub async fn set_upload_length(&self, name: &str, length: u64) -> anyhow::Result<()> {
        sqlx::query("UPDATE uploads SET length = ? WHERE name = ? AND length IS NULL")
            .bind(i64::try_from(length)?)
            .bind(name)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// Forgets an upload, once it is complete or abandoned.
    pub async fn delete_upload(&self, name: &str) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM uploads WHERE name = ?")
            .bind(name)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// Lists the names of uploads started before `before`.
    pub async fn uploads_started_before(&self, before: i64) -> anyhow::Result<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT name FROM uploads WHERE created_at < ?")
                .bind(before)
                .fetch_all(self.pool())
                .await?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn upload_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        assert_eq!(db.upload("attachments/a").await.unwrap(), None);
        assert!(db.create_upload("attachments/a", None, 10).await.unwrap());
        assert!(
            !db.create_upload("attachments/a", Some(1), 20)
                .await
                .unwrap()
        );
        assert_eq!(
            db.upload("attachments/a").await.unwrap(),
            Some(Upload {
                length: None,
                created_at: 10
            })
        );

        db.set_upload_length("attachments/a", 5).await.unwrap();
        db.set_upload_length("attachments/a", 6).await.unwrap();
        assert_eq!(
            db.upload("attachments/a").await.unwrap().unwrap().length,
            Some(5)
        );

        assert!(
            db.create_upload("attachments/b", Some(1), 30)
                .await
                .unwrap()
        );
        assert_eq!(
            db.uploads_started_before(20).await.unwrap(),
            vec!["attachments/a".to_owned()]
        );
        db.delete_upload("attachments/a").await.unwrap();
        assert_eq!(db.upload("attachments/a").await.unwrap(), None);
    }
}
