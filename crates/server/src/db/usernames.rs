//! Storage of username hashes and username links.
//!
//! Setting a username takes two steps. The account first reserves one of
//! several candidate hashes for a few minutes, and then confirms the reserved
//! hash with a proof that it is the hash of a valid username. A username the
//! account stops using stays held for it for a while, so that nobody else can
//! take it right away. A username link lets others find the account's encrypted
//! username by a random handle.

use super::Database;
use sqlx::{Sqlite, Transaction};
use uuid::Uuid;
use uuid::fmt::Hyphenated;

/// How long a reservation lasts, in milliseconds.
pub const RESERVATION_TTL_MS: i64 = 5 * 60 * 1000;

/// How long a username stays held after the account stops using it, in
/// milliseconds.
pub const HOLD_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// Most usernames an account holds at once.
pub const MAX_HOLDS: i64 = 3;

/// How long a re-registered account may confirm its old username, in
/// milliseconds.
pub const RECLAIM_TTL_MS: i64 = 3 * 24 * 60 * 60 * 1000;

/// Why a reserved username hash could not be confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmError {
    /// The account has not reserved this hash.
    NotReserved,
    /// The reservation expired and someone else took the hash.
    Taken,
}

/// An account's confirmed username hash and username link handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedUsername {
    /// Hash of the username.
    pub hash: Vec<u8>,
    /// Handle of the username link, if the account has one.
    pub link_handle: Option<Uuid>,
}

/// Who may use a username hash, as stored.
struct Claim {
    aci: Uuid,
    expires_at: Option<i64>,
    reclaimable: bool,
}

impl Claim {
    /// Returns whether `aci` may take the hash at `now`.
    fn available_to(&self, aci: Uuid, now: i64) -> bool {
        self.aci == aci || self.expires_at.is_some_and(|expires| expires < now)
    }
}

async fn claim(
    tx: &mut Transaction<'static, Sqlite>,
    hash: &[u8],
) -> anyhow::Result<Option<Claim>> {
    let row: Option<(Hyphenated, Option<i64>, bool)> =
        sqlx::query_as("SELECT aci, expires_at, reclaimable FROM usernames WHERE hash = ?")
            .bind(hash)
            .fetch_optional(&mut **tx)
            .await?;
    Ok(row.map(|(aci, expires_at, reclaimable)| Claim {
        aci: aci.into_uuid(),
        expires_at,
        reclaimable,
    }))
}

async fn confirmed_hash(
    tx: &mut Transaction<'static, Sqlite>,
    aci: Uuid,
) -> anyhow::Result<Option<Vec<u8>>> {
    Ok(
        sqlx::query_scalar("SELECT hash FROM usernames WHERE aci = ? AND expires_at IS NULL")
            .bind(aci.hyphenated())
            .fetch_optional(&mut **tx)
            .await?,
    )
}

async fn link_handle(
    tx: &mut Transaction<'static, Sqlite>,
    aci: Uuid,
) -> anyhow::Result<Option<Uuid>> {
    let handle: Option<Option<Hyphenated>> =
        sqlx::query_scalar("SELECT username_link_handle FROM accounts WHERE aci = ?")
            .bind(aci.hyphenated())
            .fetch_optional(&mut **tx)
            .await?;
    Ok(handle.flatten().map(Hyphenated::into_uuid))
}

/// Turns the account's confirmed username into a hold, and releases the oldest
/// hold if the account now has too many.
async fn hold_confirmed(
    tx: &mut Transaction<'static, Sqlite>,
    aci: Uuid,
    now: i64,
) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE usernames SET expires_at = ?, hold = 1, reclaimable = 0
         WHERE aci = ? AND expires_at IS NULL",
    )
    .bind(now + HOLD_TTL_MS)
    .bind(aci.hyphenated())
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM usernames WHERE aci = ? AND hold = 1 AND expires_at < ?")
        .bind(aci.hyphenated())
        .bind(now)
        .execute(&mut **tx)
        .await?;
    // The reserved hash stays, even if it is held.
    sqlx::query(
        "DELETE FROM usernames WHERE hash IN (
             SELECT hash FROM usernames
             WHERE aci = ? AND hold = 1 AND hash IS NOT (
                 SELECT reserved_username_hash FROM accounts WHERE aci = ?)
             ORDER BY expires_at DESC LIMIT -1 OFFSET ?)",
    )
    .bind(aci.hyphenated())
    .bind(aci.hyphenated())
    .bind(MAX_HOLDS)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Lets a re-registered account confirm its old username again for a while,
/// keeping its username link handle. The encrypted username is dropped, since
/// the new owner has to upload it again.
pub(super) async fn make_username_reclaimable(
    tx: &mut Transaction<'static, Sqlite>,
    aci: Uuid,
    now: i64,
) -> anyhow::Result<()> {
    let Some(hash) = confirmed_hash(tx, aci).await? else {
        return Ok(());
    };
    sqlx::query("UPDATE usernames SET expires_at = ?, reclaimable = 1 WHERE hash = ?")
        .bind(now + RECLAIM_TTL_MS)
        .bind(&hash)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "UPDATE accounts SET reserved_username_hash = ?, encrypted_username = NULL WHERE aci = ?",
    )
    .bind(&hash)
    .bind(aci.hyphenated())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

impl Database {
    /// Returns the account's confirmed username hash and link handle.
    pub async fn username(&self, aci: Uuid) -> anyhow::Result<Option<ConfirmedUsername>> {
        let mut tx = self.pool().begin().await?;
        let Some(hash) = confirmed_hash(&mut tx, aci).await? else {
            return Ok(None);
        };
        let link_handle = link_handle(&mut tx, aci).await?;
        Ok(Some(ConfirmedUsername { hash, link_handle }))
    }

    /// Reserves the first of `hashes` that is available to the account.
    ///
    /// If the account's confirmed username is among them, it is returned
    /// without a new reservation. Returns `None` if all hashes are taken.
    pub async fn reserve_username_hash(
        &self,
        aci: Uuid,
        hashes: &[Vec<u8>],
        now: i64,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let mut tx = self.begin_write().await?;
        if let Some(confirmed) = confirmed_hash(&mut tx, aci).await?
            && hashes.contains(&confirmed)
        {
            return Ok(Some(confirmed));
        }
        for hash in hashes {
            let existing = claim(&mut tx, hash).await?;
            match existing {
                Some(claim) if !claim.available_to(aci, now) => continue,
                // A hold or reclaimable username keeps its longer expiry.
                Some(claim) if claim.aci == aci => {
                    sqlx::query(
                        "UPDATE usernames SET expires_at = max(expires_at, ?) WHERE hash = ?",
                    )
                    .bind(now + RESERVATION_TTL_MS)
                    .bind(hash)
                    .execute(&mut *tx)
                    .await?;
                }
                _ => {
                    sqlx::query(
                        "INSERT OR REPLACE INTO usernames (hash, aci, expires_at) VALUES (?, ?, ?)",
                    )
                    .bind(hash)
                    .bind(aci.hyphenated())
                    .bind(now + RESERVATION_TTL_MS)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            sqlx::query("UPDATE accounts SET reserved_username_hash = ? WHERE aci = ?")
                .bind(hash)
                .bind(aci.hyphenated())
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(Some(hash.clone()));
        }
        Ok(None)
    }

    /// Confirms the reserved `hash` as the account's username, holding the
    /// previous one.
    ///
    /// With `encrypted_username`, the account gets a username link: a fresh
    /// handle, or its old one when it reclaims its username after
    /// re-registering. Confirming the current username again changes nothing.
    pub async fn confirm_username_hash(
        &self,
        aci: Uuid,
        hash: &[u8],
        encrypted_username: Option<&[u8]>,
        now: i64,
    ) -> anyhow::Result<Result<ConfirmedUsername, ConfirmError>> {
        let mut tx = self.begin_write().await?;
        let current_handle = link_handle(&mut tx, aci).await?;
        if confirmed_hash(&mut tx, aci).await?.as_deref() == Some(hash) {
            return Ok(Ok(ConfirmedUsername {
                hash: hash.to_vec(),
                link_handle: current_handle,
            }));
        }
        let reserved: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT reserved_username_hash FROM accounts WHERE aci = ?")
                .bind(aci.hyphenated())
                .fetch_optional(&mut *tx)
                .await?
                .flatten();
        if reserved.as_deref() != Some(hash) {
            return Ok(Err(ConfirmError::NotReserved));
        }
        let existing = claim(&mut tx, hash).await?;
        if existing
            .as_ref()
            .is_some_and(|claim| !claim.available_to(aci, now))
        {
            return Ok(Err(ConfirmError::Taken));
        }
        let reclaiming = existing.is_some_and(|claim| claim.aci == aci && claim.reclaimable);
        let link_handle = encrypted_username.map(|_| match current_handle {
            Some(handle) if reclaiming => handle,
            _ => Uuid::new_v4(),
        });

        hold_confirmed(&mut tx, aci, now).await?;
        sqlx::query("INSERT OR REPLACE INTO usernames (hash, aci, expires_at) VALUES (?, ?, NULL)")
            .bind(hash)
            .bind(aci.hyphenated())
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE accounts SET reserved_username_hash = NULL, username_link_handle = ?,
                 encrypted_username = ?
             WHERE aci = ?",
        )
        .bind(link_handle.map(|handle| handle.hyphenated()))
        .bind(encrypted_username)
        .bind(aci.hyphenated())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Ok(ConfirmedUsername {
            hash: hash.to_vec(),
            link_handle,
        }))
    }

    /// Removes the account's username, holding it for a while, and its
    /// username link.
    pub async fn clear_username_hash(&self, aci: Uuid, now: i64) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        if confirmed_hash(&mut tx, aci).await?.is_none() {
            return Ok(());
        }
        hold_confirmed(&mut tx, aci, now).await?;
        sqlx::query(
            "UPDATE accounts SET username_link_handle = NULL, encrypted_username = NULL
             WHERE aci = ?",
        )
        .bind(aci.hyphenated())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Returns the account whose confirmed username has `hash`.
    pub async fn account_by_username_hash(&self, hash: &[u8]) -> anyhow::Result<Option<Uuid>> {
        let aci: Option<Hyphenated> =
            sqlx::query_scalar("SELECT aci FROM usernames WHERE hash = ? AND expires_at IS NULL")
                .bind(hash)
                .fetch_optional(self.pool())
                .await?;
        Ok(aci.map(Hyphenated::into_uuid))
    }

    /// Stores the encrypted username behind the account's username link, and
    /// returns the link handle. A new handle replaces the old one unless
    /// `keep_handle` is set and there is one.
    ///
    /// Returns `None` if the account has no username.
    pub async fn set_username_link(
        &self,
        aci: Uuid,
        encrypted_username: &[u8],
        keep_handle: bool,
    ) -> anyhow::Result<Option<Uuid>> {
        let mut tx = self.begin_write().await?;
        if confirmed_hash(&mut tx, aci).await?.is_none() {
            return Ok(None);
        }
        let handle = match link_handle(&mut tx, aci).await? {
            Some(handle) if keep_handle => handle,
            _ => Uuid::new_v4(),
        };
        sqlx::query(
            "UPDATE accounts SET username_link_handle = ?, encrypted_username = ? WHERE aci = ?",
        )
        .bind(handle.hyphenated())
        .bind(encrypted_username)
        .bind(aci.hyphenated())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(handle))
    }

    /// Removes the account's username link.
    pub async fn clear_username_link(&self, aci: Uuid) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE accounts SET username_link_handle = NULL, encrypted_username = NULL
             WHERE aci = ?",
        )
        .bind(aci.hyphenated())
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Returns the encrypted username behind a username link handle.
    pub async fn encrypted_username(&self, handle: Uuid) -> anyhow::Result<Option<Vec<u8>>> {
        let value: Option<Option<Vec<u8>>> = sqlx::query_scalar(
            "SELECT encrypted_username FROM accounts WHERE username_link_handle = ?",
        )
        .bind(handle.hyphenated())
        .fetch_optional(self.pool())
        .await?;
        Ok(value.flatten())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::accounts::tests::registration;

    const NOW: i64 = 1_700_000_000_000;

    async fn setup() -> (tempfile::TempDir, Database, Uuid, Uuid) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        let (alice, _) = db
            .register(&registration("+14155550100", "pw"), 0)
            .await
            .unwrap();
        let (bob, _) = db
            .register(&registration("+14155550101", "pw"), 0)
            .await
            .unwrap();
        (dir, db, alice.aci, bob.aci)
    }

    fn hash(n: u8) -> Vec<u8> {
        vec![n; 32]
    }

    async fn set(db: &Database, aci: Uuid, n: u8, now: i64) -> ConfirmedUsername {
        let reserved = db
            .reserve_username_hash(aci, &[hash(n)], now)
            .await
            .unwrap();
        assert_eq!(reserved, Some(hash(n)));
        db.confirm_username_hash(aci, &hash(n), Some(b"encrypted"), now)
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn reserve_and_confirm() {
        let (_dir, db, alice, bob) = setup().await;
        let reserved = db
            .reserve_username_hash(alice, &[hash(1), hash(2)], NOW)
            .await
            .unwrap();
        assert_eq!(reserved, Some(hash(1)));
        // Bob gets the next candidate while Alice's reservation lasts.
        let reserved = db
            .reserve_username_hash(bob, &[hash(1), hash(2)], NOW)
            .await
            .unwrap();
        assert_eq!(reserved, Some(hash(2)));
        assert_eq!(
            db.reserve_username_hash(bob, &[hash(1)], NOW)
                .await
                .unwrap(),
            None
        );

        assert_eq!(
            db.confirm_username_hash(alice, &hash(2), None, NOW)
                .await
                .unwrap(),
            Err(ConfirmError::NotReserved)
        );
        let confirmed = db
            .confirm_username_hash(alice, &hash(1), Some(b"encrypted"), NOW)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(confirmed.hash, hash(1));
        let handle = confirmed.link_handle.unwrap();
        assert_eq!(db.username(alice).await.unwrap(), Some(confirmed.clone()));
        assert_eq!(
            db.account_by_username_hash(&hash(1)).await.unwrap(),
            Some(alice)
        );
        assert_eq!(db.account_by_username_hash(&hash(2)).await.unwrap(), None);
        assert_eq!(
            db.encrypted_username(handle).await.unwrap(),
            Some(b"encrypted".to_vec())
        );

        // Confirming again and reserving the current username are no-ops.
        let again = db
            .confirm_username_hash(alice, &hash(1), Some(b"other"), NOW)
            .await
            .unwrap();
        assert_eq!(again, Ok(confirmed));
        assert_eq!(
            db.reserve_username_hash(alice, &[hash(3), hash(1)], NOW)
                .await
                .unwrap(),
            Some(hash(1))
        );
    }

    #[tokio::test]
    async fn expired_reservations_are_free() {
        let (_dir, db, alice, bob) = setup().await;
        db.reserve_username_hash(alice, &[hash(1)], NOW)
            .await
            .unwrap();
        let later = NOW + RESERVATION_TTL_MS + 1;
        assert_eq!(
            db.reserve_username_hash(bob, &[hash(1)], later)
                .await
                .unwrap(),
            Some(hash(1))
        );
        assert_eq!(
            db.confirm_username_hash(alice, &hash(1), None, later)
                .await
                .unwrap(),
            Err(ConfirmError::Taken)
        );
        // Without an encrypted username there is no link.
        let confirmed = db
            .confirm_username_hash(bob, &hash(1), None, later)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(confirmed.link_handle, None);
    }

    #[tokio::test]
    async fn old_usernames_are_held() {
        let (_dir, db, alice, bob) = setup().await;
        set(&db, alice, 1, NOW).await;
        set(&db, alice, 2, NOW).await;
        assert_eq!(db.account_by_username_hash(&hash(1)).await.unwrap(), None);
        // Bob cannot take Alice's old username during the hold.
        assert_eq!(
            db.reserve_username_hash(bob, &[hash(1)], NOW)
                .await
                .unwrap(),
            None
        );
        let later = NOW + HOLD_TTL_MS + 1;
        assert_eq!(
            db.reserve_username_hash(bob, &[hash(1)], later)
                .await
                .unwrap(),
            Some(hash(1))
        );

        // Only the newest holds remain.
        for n in 3..=6 {
            set(&db, alice, n, NOW + i64::from(n)).await;
        }
        let held: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT hash FROM usernames WHERE aci = ? AND hold = 1 ORDER BY hash",
        )
        .bind(alice.hyphenated())
        .fetch_all(db.pool())
        .await
        .unwrap();
        assert_eq!(held, [hash(3), hash(4), hash(5)]);

        // Alice can take a held username back.
        assert_eq!(
            db.reserve_username_hash(alice, &[hash(4)], NOW)
                .await
                .unwrap(),
            Some(hash(4))
        );
    }

    #[tokio::test]
    async fn clear_username_and_link() {
        let (_dir, db, alice, bob) = setup().await;
        assert_eq!(
            db.set_username_link(alice, b"x", false).await.unwrap(),
            None
        );
        let confirmed = set(&db, alice, 1, NOW).await;
        let handle = confirmed.link_handle.unwrap();
        let kept = db.set_username_link(alice, b"new", true).await.unwrap();
        assert_eq!(kept, Some(handle));
        assert_eq!(
            db.encrypted_username(handle).await.unwrap(),
            Some(b"new".to_vec())
        );
        let rotated = db
            .set_username_link(alice, b"new", false)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(rotated, handle);
        assert_eq!(db.encrypted_username(handle).await.unwrap(), None);
        db.clear_username_link(alice).await.unwrap();
        assert_eq!(db.encrypted_username(rotated).await.unwrap(), None);

        db.clear_username_hash(alice, NOW).await.unwrap();
        assert_eq!(db.username(alice).await.unwrap(), None);
        assert_eq!(
            db.reserve_username_hash(bob, &[hash(1)], NOW)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn reregistered_account_reclaims_username() {
        let (_dir, db, alice, bob) = setup().await;
        let handle = set(&db, alice, 1, NOW).await.link_handle.unwrap();
        db.register(&registration("+14155550100", "new"), NOW)
            .await
            .unwrap();
        assert_eq!(db.username(alice).await.unwrap(), None);
        assert_eq!(db.encrypted_username(handle).await.unwrap(), None);
        assert_eq!(
            db.reserve_username_hash(bob, &[hash(1)], NOW)
                .await
                .unwrap(),
            None
        );
        let reclaimed = db
            .confirm_username_hash(alice, &hash(1), Some(b"again"), NOW + 1000)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reclaimed.link_handle, Some(handle));
    }
}
