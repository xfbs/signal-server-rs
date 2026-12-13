//! Storage of phone number verification sessions.

use super::Database;
use crate::identifiers::PhoneNumber;
use sqlx::FromRow;

/// A stored verification session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationSession {
    /// Session ID, URL-safe base64 encoded.
    pub id: String,
    /// Phone number being verified.
    pub number: PhoneNumber,
    /// Code issued for this session, if any.
    pub code: Option<String>,
    /// When a code was last requested, in milliseconds since the epoch.
    pub code_requested_at: Option<i64>,
    /// Number of wrong codes submitted.
    pub failed_attempts: u32,
    /// Whether the phone number has been verified.
    pub verified: bool,
    /// Creation time, in milliseconds since the epoch.
    pub created_at: i64,
    /// Expiry time, in milliseconds since the epoch.
    pub expires_at: i64,
}

#[derive(FromRow)]
struct Row {
    id: String,
    number: String,
    code: Option<String>,
    code_requested_at: Option<i64>,
    failed_attempts: i64,
    verified: bool,
    created_at: i64,
    expires_at: i64,
}

impl TryFrom<Row> for VerificationSession {
    type Error = anyhow::Error;

    fn try_from(row: Row) -> anyhow::Result<Self> {
        Ok(Self {
            id: row.id,
            number: row.number.parse()?,
            code: row.code,
            code_requested_at: row.code_requested_at,
            failed_attempts: row.failed_attempts.try_into()?,
            verified: row.verified,
            created_at: row.created_at,
            expires_at: row.expires_at,
        })
    }
}

impl Database {
    /// Stores a new verification session, removing expired ones.
    pub async fn insert_verification_session(
        &self,
        session: &VerificationSession,
    ) -> anyhow::Result<()> {
        let mut tx = self.pool().begin().await?;
        sqlx::query("DELETE FROM verification_sessions WHERE expires_at <= ?")
            .bind(session.created_at)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO verification_sessions
                (id, number, code, code_requested_at, failed_attempts, verified, created_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&session.id)
        .bind(session.number.as_str())
        .bind(&session.code)
        .bind(session.code_requested_at)
        .bind(i64::from(session.failed_attempts))
        .bind(session.verified)
        .bind(session.created_at)
        .bind(session.expires_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Looks up a verification session that has not expired at `now`.
    pub async fn verification_session(
        &self,
        id: &str,
        now: i64,
    ) -> anyhow::Result<Option<VerificationSession>> {
        let row: Option<Row> =
            sqlx::query_as("SELECT * FROM verification_sessions WHERE id = ? AND expires_at > ?")
                .bind(id)
                .bind(now)
                .fetch_optional(self.pool())
                .await?;
        row.map(TryInto::try_into).transpose()
    }

    /// Writes back the mutable fields of a verification session.
    pub async fn update_verification_session(
        &self,
        session: &VerificationSession,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE verification_sessions
             SET code = ?, code_requested_at = ?, failed_attempts = ?, verified = ?
             WHERE id = ?",
        )
        .bind(&session.code)
        .bind(session.code_requested_at)
        .bind(i64::from(session.failed_attempts))
        .bind(session.verified)
        .bind(&session.id)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Deletes a verification session.
    pub async fn delete_verification_session(&self, id: &str) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM verification_sessions WHERE id = ?")
            .bind(id)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// Lists unverified sessions with an issued code that have not expired at `now`.
    pub async fn pending_verification_codes(
        &self,
        now: i64,
    ) -> anyhow::Result<Vec<VerificationSession>> {
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT * FROM verification_sessions
             WHERE code IS NOT NULL AND verified = 0 AND expires_at > ?
             ORDER BY code_requested_at",
        )
        .bind(now)
        .fetch_all(self.pool())
        .await?;
        rows.into_iter().map(TryInto::try_into).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(id: &str, created_at: i64) -> VerificationSession {
        VerificationSession {
            id: id.into(),
            number: "+14155550100".parse().unwrap(),
            code: None,
            code_requested_at: None,
            failed_attempts: 0,
            verified: false,
            created_at,
            expires_at: created_at + 1000,
        }
    }

    async fn database() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        (dir, db)
    }

    #[tokio::test]
    async fn insert_and_get() {
        let (_dir, db) = database().await;
        let session = session("a", 0);
        db.insert_verification_session(&session).await.unwrap();
        assert_eq!(
            db.verification_session("a", 10).await.unwrap(),
            Some(session)
        );
        assert_eq!(db.verification_session("b", 10).await.unwrap(), None);
    }

    #[tokio::test]
    async fn expired_sessions_are_hidden_and_cleaned_up() {
        let (_dir, db) = database().await;
        db.insert_verification_session(&session("a", 0))
            .await
            .unwrap();
        assert_eq!(db.verification_session("a", 1000).await.unwrap(), None);

        db.insert_verification_session(&session("b", 2000))
            .await
            .unwrap();
        let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM verification_sessions")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn update_and_delete() {
        let (_dir, db) = database().await;
        let mut session = session("a", 0);
        db.insert_verification_session(&session).await.unwrap();
        session.code = Some("123456".into());
        session.code_requested_at = Some(5);
        session.failed_attempts = 2;
        session.verified = true;
        db.update_verification_session(&session).await.unwrap();
        assert_eq!(
            db.verification_session("a", 10).await.unwrap(),
            Some(session)
        );

        db.delete_verification_session("a").await.unwrap();
        assert_eq!(db.verification_session("a", 10).await.unwrap(), None);
    }

    #[tokio::test]
    async fn lists_pending_codes() {
        let (_dir, db) = database().await;
        let mut with_code = session("a", 0);
        with_code.code = Some("1".into());
        let mut verified = session("b", 0);
        verified.code = Some("2".into());
        verified.verified = true;
        for session in [&with_code, &verified, &session("c", 0)] {
            db.insert_verification_session(session).await.unwrap();
        }
        let pending = db.pending_verification_codes(10).await.unwrap();
        assert_eq!(pending, vec![with_code]);
        assert!(
            db.pending_verification_codes(1000)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
