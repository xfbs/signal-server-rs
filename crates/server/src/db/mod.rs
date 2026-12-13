//! SQLite database access.
//!
//! The database lives in a single file inside the data directory. It runs in WAL
//! mode, so readers do not block the writer, and the schema is migrated to the
//! latest version when the database is opened.

mod accounts;
mod devices;
mod groups;
mod keys;
mod messages;
mod numbers;
mod profiles;
mod storage;
mod uploads;
mod usernames;
mod verification;

#[cfg(test)]
pub(crate) use accounts::tests::registration as test_registration;
pub use accounts::{
    Account, AccountSettings, Device, DeviceKeys, DeviceSettings, Registration, SignedKey,
    start_of_day,
};
pub use devices::{LinkError, LinkToken, MAX_DEVICES, NewDevice};
pub use groups::GroupChangeRecord;
pub use keys::{DevicePreKeys, EcPreKey, KeyUpload};
pub use messages::{NewMessage, StoredMessage};
pub use numbers::{MismatchedDeviceIds, NumberChange, NumberChanged, PniDeviceKeys};
pub use profiles::Profile;
pub use storage::StorageWrite;
pub use uploads::Upload;
pub use usernames::{ConfirmError, ConfirmedUsername};
pub use verification::VerificationSession;

use sqlx::Transaction;
use sqlx::sqlite::{
    Sqlite, SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqliteSynchronous,
};
use std::path::Path;
use std::time::Duration;

/// File name of the database inside the data directory.
pub const DATABASE_FILE: &str = "db.sqlite";

/// Handle to the server database.
#[derive(Debug, Clone)]
pub struct Database {
    pool: SqlitePool,
}

impl Database {
    /// Opens the database in `data_dir`, creating it if needed, and applies migrations.
    pub async fn open(data_dir: &Path) -> anyhow::Result<Self> {
        tokio::fs::create_dir_all(data_dir).await?;
        let options = SqliteConnectOptions::new()
            .filename(data_dir.join(DATABASE_FILE))
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePool::connect_with(options).await?;
        sqlx::migrate!().run(&pool).await?;
        let db = Self { pool };
        db.hash_plain_registration_locks().await?;
        Ok(db)
    }

    /// Returns the underlying connection pool.
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Starts a write transaction.
    ///
    /// The transaction takes the write lock immediately. A deferred transaction
    /// that reads first and then writes can fail with a busy error when another
    /// connection wrote in between, which the busy timeout cannot prevent.
    pub async fn begin_write(&self) -> anyhow::Result<Transaction<'static, Sqlite>> {
        Ok(self.pool.begin_with("BEGIN IMMEDIATE").await?)
    }

    /// Checks that the database answers queries.
    pub async fn ping(&self) -> anyhow::Result<()> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    /// Closes all connections, waiting for running queries to finish.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn query_text(db: &Database, sql: &'static str) -> String {
        let (value,): (String,) = sqlx::query_as(sql).fetch_one(db.pool()).await.unwrap();
        value
    }

    #[tokio::test]
    async fn open_creates_database_file() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("nested").join("data");
        let db = Database::open(&data_dir).await.unwrap();
        db.ping().await.unwrap();
        assert!(data_dir.join(DATABASE_FILE).exists());
    }

    #[tokio::test]
    async fn open_sets_pragmas() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        let journal_mode = query_text(&db, "SELECT journal_mode FROM pragma_journal_mode").await;
        let foreign_keys = query_text(
            &db,
            "SELECT CAST(foreign_keys AS TEXT) FROM pragma_foreign_keys",
        )
        .await;
        assert_eq!(journal_mode, "wal");
        assert_eq!(foreign_keys, "1");
    }

    #[tokio::test]
    async fn open_applies_migrations() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        let (count,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM sqlite_master WHERE name = '_sqlx_migrations'")
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn reopen_existing_database() {
        let dir = tempfile::tempdir().unwrap();
        Database::open(dir.path()).await.unwrap().close().await;
        Database::open(dir.path())
            .await
            .unwrap()
            .ping()
            .await
            .unwrap();
    }
}
