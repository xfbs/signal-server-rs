//! Storage of encrypted profiles.

use super::Database;
use sqlx::sqlite::SqliteRow;
use sqlx::{FromRow, Row};
use uuid::Uuid;

/// One version of an account's profile. The server cannot read any of the
/// encrypted fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Hex encoded version, derived from the profile key.
    pub version: String,
    /// Encrypted name.
    pub name: Option<Vec<u8>>,
    /// Encrypted emoji shown next to the about text.
    pub about_emoji: Option<Vec<u8>>,
    /// Encrypted about text.
    pub about: Option<Vec<u8>>,
    /// Encrypted payment address.
    pub payment_address: Option<Vec<u8>>,
    /// Encrypted phone number sharing setting.
    pub phone_number_sharing: Option<Vec<u8>>,
    /// Object name of the avatar.
    pub avatar: Option<String>,
    /// Serialized zkgroup profile key commitment.
    pub commitment: Vec<u8>,
}

impl FromRow<'_, SqliteRow> for Profile {
    fn from_row(row: &SqliteRow) -> sqlx::Result<Self> {
        Ok(Self {
            version: row.try_get("version")?,
            name: row.try_get("name")?,
            about_emoji: row.try_get("about_emoji")?,
            about: row.try_get("about")?,
            payment_address: row.try_get("payment_address")?,
            phone_number_sharing: row.try_get("phone_number_sharing")?,
            avatar: row.try_get("avatar")?,
            commitment: row.try_get("commitment")?,
        })
    }
}

impl Database {
    /// Stores a profile version, replacing any stored profile with the same
    /// version, and makes it the account's current version.
    pub async fn set_profile(&self, aci: Uuid, profile: &Profile) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT OR REPLACE INTO profiles (
                aci, version, name, about_emoji, about, payment_address,
                phone_number_sharing, avatar, commitment
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(aci.hyphenated())
        .bind(&profile.version)
        .bind(&profile.name)
        .bind(&profile.about_emoji)
        .bind(&profile.about)
        .bind(&profile.payment_address)
        .bind(&profile.phone_number_sharing)
        .bind(&profile.avatar)
        .bind(&profile.commitment)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE accounts SET current_profile_version = ? WHERE aci = ?")
            .bind(&profile.version)
            .bind(aci.hyphenated())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Looks up a profile version of an account.
    pub async fn profile(&self, aci: Uuid, version: &str) -> anyhow::Result<Option<Profile>> {
        Ok(
            sqlx::query_as("SELECT * FROM profiles WHERE aci = ? AND version = ?")
                .bind(aci.hyphenated())
                .bind(version)
                .fetch_optional(self.pool())
                .await?,
        )
    }

    /// Lists the avatars of all profile versions of an account.
    pub async fn profile_avatars(&self, aci: Uuid) -> anyhow::Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT avatar FROM profiles WHERE aci = ? AND avatar IS NOT NULL ORDER BY version",
        )
        .bind(aci.hyphenated())
        .fetch_all(self.pool())
        .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::accounts::tests::registration;

    fn profile(version: &str) -> Profile {
        Profile {
            version: version.to_owned(),
            name: Some(vec![1; 81]),
            about_emoji: None,
            about: Some(vec![2; 156]),
            payment_address: None,
            phone_number_sharing: Some(vec![3; 29]),
            avatar: Some("profiles/abc".to_owned()),
            commitment: vec![4; 97],
        }
    }

    async fn registered(dir: &tempfile::TempDir) -> (Database, Uuid) {
        let db = Database::open(dir.path()).await.unwrap();
        let (account, _) = db
            .register(&registration("+14155550100", "pw"), 0)
            .await
            .unwrap();
        (db, account.aci)
    }

    #[tokio::test]
    async fn set_and_get_versions() {
        let dir = tempfile::tempdir().unwrap();
        let (db, aci) = registered(&dir).await;
        assert_eq!(db.profile(aci, "aa").await.unwrap(), None);

        db.set_profile(aci, &profile("aa")).await.unwrap();
        let mut second = profile("bb");
        second.avatar = None;
        db.set_profile(aci, &second).await.unwrap();

        assert_eq!(db.profile(aci, "aa").await.unwrap(), Some(profile("aa")));
        assert_eq!(db.profile(aci, "bb").await.unwrap(), Some(second));
        let account = db.account(aci).await.unwrap().unwrap();
        assert_eq!(account.current_profile_version.as_deref(), Some("bb"));
        assert_eq!(db.profile_avatars(aci).await.unwrap(), vec!["profiles/abc"]);

        let mut replaced = profile("aa");
        replaced.name = None;
        db.set_profile(aci, &replaced).await.unwrap();
        assert_eq!(db.profile(aci, "aa").await.unwrap(), Some(replaced));
    }

    #[tokio::test]
    async fn new_owner_of_number_starts_without_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let (db, aci) = registered(&dir).await;
        db.set_profile(aci, &profile("aa")).await.unwrap();
        db.register(&registration("+14155550100", "new"), 0)
            .await
            .unwrap();
        assert_eq!(db.profile(aci, "aa").await.unwrap(), None);
        let account = db.account(aci).await.unwrap().unwrap();
        assert_eq!(account.current_profile_version, None);
    }

    #[tokio::test]
    async fn profiles_are_deleted_with_account() {
        let dir = tempfile::tempdir().unwrap();
        let (db, aci) = registered(&dir).await;
        db.set_profile(aci, &profile("aa")).await.unwrap();
        db.delete_account(aci).await.unwrap();
        assert_eq!(db.profile(aci, "aa").await.unwrap(), None);
    }
}
