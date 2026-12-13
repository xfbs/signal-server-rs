//! Storage of accounts, devices and their signed pre-keys.

use super::Database;
use crate::auth::SaltedTokenHash;
use crate::identifiers::{DeviceId, IdentityType, PhoneNumber, ServiceId};
use sqlx::sqlite::SqliteRow;
use sqlx::{FromRow, Row, SqliteConnection};
use uuid::Uuid;
use uuid::fmt::Hyphenated;

/// Account-level fields set by the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSettings {
    /// Key used to authorize sealed sender messages to this account.
    pub unidentified_access_key: Option<Vec<u8>>,
    /// Whether anyone may send sealed sender messages to this account.
    pub unrestricted_unidentified_access: bool,
    /// Whether the account can be found by its phone number.
    pub discoverable_by_phone_number: bool,
    /// Hash of the registration lock token, if the account has one.
    pub registration_lock: Option<SaltedTokenHash>,
}

impl AccountSettings {
    fn lock_hash(&self) -> Option<&str> {
        self.registration_lock
            .as_ref()
            .map(|lock| lock.hash.as_str())
    }

    fn lock_salt(&self) -> Option<&str> {
        self.registration_lock
            .as_ref()
            .map(|lock| lock.salt.as_str())
    }
}

/// A stored account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Account identifier.
    pub aci: Uuid,
    /// Phone number identifier.
    pub pni: Uuid,
    /// Phone number.
    pub number: PhoneNumber,
    /// Serialized ACI identity key.
    pub aci_identity_key: Vec<u8>,
    /// Serialized PNI identity key.
    pub pni_identity_key: Vec<u8>,
    /// Client-controlled settings.
    pub settings: AccountSettings,
    /// Profile version that the account last set, hex encoded.
    pub current_profile_version: Option<String>,
    /// Creation time, in milliseconds since the epoch.
    pub created_at: i64,
}

/// Device fields set by the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSettings {
    /// Encrypted device name.
    pub name: Option<Vec<u8>>,
    /// Registration ID for the ACI identity.
    pub registration_id: u32,
    /// Registration ID for the PNI identity.
    pub pni_registration_id: u32,
    /// Names of the capabilities the device supports.
    pub capabilities: Vec<String>,
    /// Whether the device fetches messages over a WebSocket instead of using push.
    pub fetches_messages: bool,
    /// User agent reported by the client.
    pub user_agent: Option<String>,
}

/// A stored device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Account the device belongs to.
    pub aci: Uuid,
    /// Device ID within the account.
    pub device_id: DeviceId,
    /// Hash of the device password.
    pub auth_token: SaltedTokenHash,
    /// Client-controlled settings.
    pub settings: DeviceSettings,
    /// Creation time, in milliseconds since the epoch.
    pub created_at: i64,
    /// Start of the day the device was last seen, in milliseconds since the epoch.
    pub last_seen: i64,
}

/// A signed pre-key, either elliptic curve or Kyber.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedKey {
    /// Key ID chosen by the client.
    pub key_id: u32,
    /// Serialized public key.
    pub public_key: Vec<u8>,
    /// Signature of the public key by the identity key.
    pub signature: Vec<u8>,
}

/// The signed pre-keys a device uploads when it is created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceKeys {
    /// Signed EC pre-key for the ACI identity.
    pub aci_signed_pre_key: SignedKey,
    /// Signed EC pre-key for the PNI identity.
    pub pni_signed_pre_key: SignedKey,
    /// Kyber last resort key for the ACI identity.
    pub aci_kem_last_resort_key: SignedKey,
    /// Kyber last resort key for the PNI identity.
    pub pni_kem_last_resort_key: SignedKey,
}

/// Everything needed to register an account with its primary device.
#[derive(Debug, Clone)]
pub struct Registration {
    /// Verified phone number.
    pub number: PhoneNumber,
    /// Serialized ACI identity key.
    pub aci_identity_key: Vec<u8>,
    /// Serialized PNI identity key.
    pub pni_identity_key: Vec<u8>,
    /// Account settings.
    pub settings: AccountSettings,
    /// Hash of the primary device's password.
    pub auth_token: SaltedTokenHash,
    /// Primary device settings.
    pub device: DeviceSettings,
    /// Primary device signed pre-keys.
    pub keys: DeviceKeys,
}

/// Milliseconds in a day.
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// Rounds a timestamp down to the start of its day, to limit how precisely the
/// server records device activity.
pub fn start_of_day(millis: i64) -> i64 {
    millis - millis.rem_euclid(DAY_MS)
}

impl FromRow<'_, SqliteRow> for Account {
    fn from_row(row: &SqliteRow) -> sqlx::Result<Self> {
        let number: String = row.try_get("number")?;
        Ok(Self {
            aci: row.try_get::<Hyphenated, _>("aci")?.into_uuid(),
            pni: row.try_get::<Hyphenated, _>("pni")?.into_uuid(),
            number: number
                .parse()
                .map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
            aci_identity_key: row.try_get("aci_identity_key")?,
            pni_identity_key: row.try_get("pni_identity_key")?,
            settings: AccountSettings {
                unidentified_access_key: row.try_get("unidentified_access_key")?,
                unrestricted_unidentified_access: row
                    .try_get("unrestricted_unidentified_access")?,
                discoverable_by_phone_number: row.try_get("discoverable_by_phone_number")?,
                registration_lock: match (
                    row.try_get("registration_lock")?,
                    row.try_get("registration_lock_salt")?,
                ) {
                    (Some(hash), Some(salt)) => Some(SaltedTokenHash { hash, salt }),
                    _ => None,
                },
            },
            current_profile_version: row.try_get("current_profile_version")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

impl FromRow<'_, SqliteRow> for Device {
    fn from_row(row: &SqliteRow) -> sqlx::Result<Self> {
        let device_id: u8 = row.try_get("device_id")?;
        let capabilities: String = row.try_get("capabilities")?;
        Ok(Self {
            aci: row.try_get::<Hyphenated, _>("aci")?.into_uuid(),
            device_id: DeviceId::new(device_id)
                .ok_or_else(|| sqlx::Error::Decode("device ID out of range".into()))?,
            auth_token: SaltedTokenHash {
                hash: row.try_get("auth_token_hash")?,
                salt: row.try_get("auth_token_salt")?,
            },
            settings: DeviceSettings {
                name: row.try_get("name")?,
                registration_id: row.try_get("registration_id")?,
                pni_registration_id: row.try_get("pni_registration_id")?,
                capabilities: serde_json::from_str(&capabilities)
                    .map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
                fetches_messages: row.try_get("fetches_messages")?,
                user_agent: row.try_get("user_agent")?,
            },
            created_at: row.try_get("created_at")?,
            last_seen: row.try_get("last_seen")?,
        })
    }
}

impl Database {
    /// Registers an account with a primary device, at time `now`.
    ///
    /// If an account with the same phone number exists, it is taken over: it keeps
    /// its ACI and PNI, but all its devices and their keys are replaced. Returns the
    /// account and whether an existing account was taken over.
    pub async fn register(
        &self,
        registration: &Registration,
        now: i64,
    ) -> anyhow::Result<(Account, bool)> {
        let mut tx = self.begin_write().await?;
        let number = registration.number.as_str();

        let pni = match sqlx::query_scalar::<_, Hyphenated>(
            "SELECT pni FROM phone_number_identifiers WHERE number = ?",
        )
        .bind(number)
        .fetch_optional(&mut *tx)
        .await?
        {
            Some(pni) => pni.into_uuid(),
            None => {
                let pni = Uuid::new_v4();
                sqlx::query("INSERT INTO phone_number_identifiers (number, pni) VALUES (?, ?)")
                    .bind(number)
                    .bind(pni.hyphenated())
                    .execute(&mut *tx)
                    .await?;
                pni
            }
        };

        let existing =
            sqlx::query_scalar::<_, Hyphenated>("SELECT aci FROM accounts WHERE number = ?")
                .bind(number)
                .fetch_optional(&mut *tx)
                .await?
                .map(Hyphenated::into_uuid);

        let settings = &registration.settings;
        let aci = match existing {
            Some(aci) => {
                // The new owner of the number starts without the old devices
                // and profiles.
                for statement in [
                    "DELETE FROM devices WHERE aci = ?",
                    "DELETE FROM profiles WHERE aci = ?",
                    "DELETE FROM link_tokens WHERE aci = ?",
                ] {
                    sqlx::query(statement)
                        .bind(aci.hyphenated())
                        .execute(&mut *tx)
                        .await?;
                }
                super::usernames::make_username_reclaimable(&mut tx, aci, now).await?;
                sqlx::query(
                    "UPDATE accounts SET
                        aci_identity_key = ?, pni_identity_key = ?, unidentified_access_key = ?,
                        unrestricted_unidentified_access = ?, discoverable_by_phone_number = ?,
                        registration_lock = ?, registration_lock_salt = ?,
                        current_profile_version = NULL
                     WHERE aci = ?",
                )
                .bind(&registration.aci_identity_key)
                .bind(&registration.pni_identity_key)
                .bind(&settings.unidentified_access_key)
                .bind(settings.unrestricted_unidentified_access)
                .bind(settings.discoverable_by_phone_number)
                .bind(settings.lock_hash())
                .bind(settings.lock_salt())
                .bind(aci.hyphenated())
                .execute(&mut *tx)
                .await?;
                aci
            }
            None => {
                let aci = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO accounts (
                        aci, pni, number, aci_identity_key, pni_identity_key,
                        unidentified_access_key, unrestricted_unidentified_access,
                        discoverable_by_phone_number, registration_lock, registration_lock_salt,
                        created_at
                     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(aci.hyphenated())
                .bind(pni.hyphenated())
                .bind(number)
                .bind(&registration.aci_identity_key)
                .bind(&registration.pni_identity_key)
                .bind(&settings.unidentified_access_key)
                .bind(settings.unrestricted_unidentified_access)
                .bind(settings.discoverable_by_phone_number)
                .bind(settings.lock_hash())
                .bind(settings.lock_salt())
                .bind(now)
                .execute(&mut *tx)
                .await?;
                aci
            }
        };

        insert_device(
            &mut tx,
            aci,
            DeviceId::PRIMARY,
            &registration.auth_token,
            &registration.device,
            now,
        )
        .await?;
        insert_device_keys(&mut tx, aci, DeviceId::PRIMARY, &registration.keys).await?;

        let account = sqlx::query_as("SELECT * FROM accounts WHERE aci = ?")
            .bind(aci.hyphenated())
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok((account, existing.is_some()))
    }

    /// Looks up an account by its ACI.
    pub async fn account(&self, aci: Uuid) -> anyhow::Result<Option<Account>> {
        Ok(sqlx::query_as("SELECT * FROM accounts WHERE aci = ?")
            .bind(aci.hyphenated())
            .fetch_optional(self.pool())
            .await?)
    }

    /// Hashes registration locks that were stored as plain tokens, before
    /// locks were stored as hashes.
    pub(super) async fn hash_plain_registration_locks(&self) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        let plain: Vec<(Hyphenated, String)> = sqlx::query_as(
            "SELECT aci, registration_lock FROM accounts
             WHERE registration_lock IS NOT NULL AND registration_lock_salt IS NULL",
        )
        .fetch_all(&mut *tx)
        .await?;
        for (aci, token) in plain {
            let lock = SaltedTokenHash::generate(&token, &mut rand::rng());
            sqlx::query(
                "UPDATE accounts SET registration_lock = ?, registration_lock_salt = ?
                 WHERE aci = ?",
            )
            .bind(&lock.hash)
            .bind(&lock.salt)
            .bind(aci)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Sets or removes the account's registration lock.
    pub async fn set_registration_lock(
        &self,
        aci: Uuid,
        lock: Option<&SaltedTokenHash>,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE accounts SET registration_lock = ?, registration_lock_salt = ? WHERE aci = ?",
        )
        .bind(lock.map(|lock| lock.hash.as_str()))
        .bind(lock.map(|lock| lock.salt.as_str()))
        .bind(aci.hyphenated())
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Lists all accounts, oldest first.
    pub async fn accounts(&self) -> anyhow::Result<Vec<Account>> {
        Ok(
            sqlx::query_as("SELECT * FROM accounts ORDER BY created_at, aci")
                .fetch_all(self.pool())
                .await?,
        )
    }

    /// Looks up an account by its phone number.
    pub async fn account_by_number(&self, number: &PhoneNumber) -> anyhow::Result<Option<Account>> {
        Ok(sqlx::query_as("SELECT * FROM accounts WHERE number = ?")
            .bind(number.as_str())
            .fetch_optional(self.pool())
            .await?)
    }

    /// Looks up an account by an ACI or PNI.
    pub async fn account_by_service_id(&self, id: ServiceId) -> anyhow::Result<Option<Account>> {
        match id.kind {
            IdentityType::Aci => self.account(id.uuid).await,
            IdentityType::Pni => Ok(sqlx::query_as("SELECT * FROM accounts WHERE pni = ?")
                .bind(id.uuid.hyphenated())
                .fetch_optional(self.pool())
                .await?),
        }
    }

    /// Looks up a device.
    pub async fn device(&self, aci: Uuid, device_id: DeviceId) -> anyhow::Result<Option<Device>> {
        Ok(
            sqlx::query_as("SELECT * FROM devices WHERE aci = ? AND device_id = ?")
                .bind(aci.hyphenated())
                .bind(device_id.get())
                .fetch_optional(self.pool())
                .await?,
        )
    }

    /// Sets the encrypted name of a device. Returns false if the device does
    /// not exist.
    pub async fn set_device_name(
        &self,
        aci: Uuid,
        device_id: DeviceId,
        name: &[u8],
    ) -> anyhow::Result<bool> {
        let result = sqlx::query("UPDATE devices SET name = ? WHERE aci = ? AND device_id = ?")
            .bind(name)
            .bind(aci.hyphenated())
            .bind(device_id.get())
            .execute(self.pool())
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Lists the devices of an account, ordered by device ID.
    pub async fn devices(&self, aci: Uuid) -> anyhow::Result<Vec<Device>> {
        Ok(
            sqlx::query_as("SELECT * FROM devices WHERE aci = ? ORDER BY device_id")
                .bind(aci.hyphenated())
                .fetch_all(self.pool())
                .await?,
        )
    }

    /// Records that a device was seen on the day of `now`, if not already recorded.
    pub async fn touch_device(
        &self,
        aci: Uuid,
        device_id: DeviceId,
        now: i64,
    ) -> anyhow::Result<()> {
        let today = start_of_day(now);
        sqlx::query(
            "UPDATE devices SET last_seen = ? WHERE aci = ? AND device_id = ? AND last_seen < ?",
        )
        .bind(today)
        .bind(aci.hyphenated())
        .bind(device_id.get())
        .bind(today)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Updates account settings and the attributes of one of its devices.
    ///
    /// Registration IDs are not changed. The user agent is only replaced if a new
    /// one is given.
    pub async fn update_attributes(
        &self,
        aci: Uuid,
        device_id: DeviceId,
        account: &AccountSettings,
        device: &DeviceSettings,
        now: i64,
    ) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "UPDATE accounts SET
                unidentified_access_key = ?, unrestricted_unidentified_access = ?,
                discoverable_by_phone_number = ?, registration_lock = ?,
                registration_lock_salt = ?
             WHERE aci = ?",
        )
        .bind(&account.unidentified_access_key)
        .bind(account.unrestricted_unidentified_access)
        .bind(account.discoverable_by_phone_number)
        .bind(account.lock_hash())
        .bind(account.lock_salt())
        .bind(aci.hyphenated())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE devices SET
                name = ?, capabilities = ?, fetches_messages = ?,
                user_agent = coalesce(?, user_agent), last_seen = max(last_seen, ?)
             WHERE aci = ? AND device_id = ?",
        )
        .bind(&device.name)
        .bind(serde_json::to_string(&device.capabilities)?)
        .bind(device.fetches_messages)
        .bind(&device.user_agent)
        .bind(start_of_day(now))
        .bind(aci.hyphenated())
        .bind(device_id.get())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Deletes an account with its devices and keys. The PNI stays reserved for
    /// the phone number.
    pub async fn delete_account(&self, aci: Uuid) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM accounts WHERE aci = ?")
            .bind(aci.hyphenated())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// Looks up a signed EC pre-key of a device.
    pub async fn ec_signed_pre_key(
        &self,
        aci: Uuid,
        device_id: DeviceId,
        identity: IdentityType,
    ) -> anyhow::Result<Option<SignedKey>> {
        let mut conn = self.pool().acquire().await?;
        select_signed_key(
            &mut conn,
            SignedKeyTable::EcSignedPreKeys,
            aci,
            device_id,
            identity,
        )
        .await
    }

    /// Looks up the Kyber last resort key of a device.
    pub async fn kem_last_resort_key(
        &self,
        aci: Uuid,
        device_id: DeviceId,
        identity: IdentityType,
    ) -> anyhow::Result<Option<SignedKey>> {
        let mut conn = self.pool().acquire().await?;
        select_signed_key(
            &mut conn,
            SignedKeyTable::KemLastResortKeys,
            aci,
            device_id,
            identity,
        )
        .await
    }
}

/// The tables holding signed pre-keys that are used repeatedly.
#[derive(Debug, Clone, Copy)]
pub(super) enum SignedKeyTable {
    EcSignedPreKeys,
    KemLastResortKeys,
}

impl SignedKeyTable {
    fn select_sql(self) -> &'static str {
        match self {
            Self::EcSignedPreKeys => {
                "SELECT key_id, public_key, signature FROM ec_signed_pre_keys
                 WHERE aci = ? AND device_id = ? AND identity = ?"
            }
            Self::KemLastResortKeys => {
                "SELECT key_id, public_key, signature FROM kem_last_resort_keys
                 WHERE aci = ? AND device_id = ? AND identity = ?"
            }
        }
    }

    fn upsert_sql(self) -> &'static str {
        match self {
            Self::EcSignedPreKeys => {
                "INSERT OR REPLACE INTO ec_signed_pre_keys
                    (aci, device_id, identity, key_id, public_key, signature)
                 VALUES (?, ?, ?, ?, ?, ?)"
            }
            Self::KemLastResortKeys => {
                "INSERT OR REPLACE INTO kem_last_resort_keys
                    (aci, device_id, identity, key_id, public_key, signature)
                 VALUES (?, ?, ?, ?, ?, ?)"
            }
        }
    }
}

/// Looks up a signed pre-key of a device.
pub(super) async fn select_signed_key(
    conn: &mut SqliteConnection,
    table: SignedKeyTable,
    aci: Uuid,
    device_id: DeviceId,
    identity: IdentityType,
) -> anyhow::Result<Option<SignedKey>> {
    let row: Option<(u32, Vec<u8>, Vec<u8>)> = sqlx::query_as(table.select_sql())
        .bind(aci.hyphenated())
        .bind(device_id.get())
        .bind(identity.as_str())
        .fetch_optional(conn)
        .await?;
    Ok(row.map(|(key_id, public_key, signature)| SignedKey {
        key_id,
        public_key,
        signature,
    }))
}

pub(super) async fn insert_device(
    conn: &mut SqliteConnection,
    aci: Uuid,
    device_id: DeviceId,
    auth_token: &SaltedTokenHash,
    settings: &DeviceSettings,
    now: i64,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO devices (
            aci, device_id, name, auth_token_hash, auth_token_salt, registration_id,
            pni_registration_id, capabilities, fetches_messages, user_agent, created_at, last_seen
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(aci.hyphenated())
    .bind(device_id.get())
    .bind(&settings.name)
    .bind(&auth_token.hash)
    .bind(&auth_token.salt)
    .bind(settings.registration_id)
    .bind(settings.pni_registration_id)
    .bind(serde_json::to_string(&settings.capabilities)?)
    .bind(settings.fetches_messages)
    .bind(&settings.user_agent)
    .bind(now)
    .bind(start_of_day(now))
    .execute(conn)
    .await?;
    Ok(())
}

/// Stores a signed pre-key, replacing the previous one for the device and identity.
pub(super) async fn upsert_signed_key(
    conn: &mut SqliteConnection,
    table: SignedKeyTable,
    aci: Uuid,
    device_id: DeviceId,
    identity: IdentityType,
    key: &SignedKey,
) -> anyhow::Result<()> {
    sqlx::query(table.upsert_sql())
        .bind(aci.hyphenated())
        .bind(device_id.get())
        .bind(identity.as_str())
        .bind(key.key_id)
        .bind(&key.public_key)
        .bind(&key.signature)
        .execute(conn)
        .await?;
    Ok(())
}

pub(super) async fn insert_device_keys(
    conn: &mut SqliteConnection,
    aci: Uuid,
    device_id: DeviceId,
    keys: &DeviceKeys,
) -> anyhow::Result<()> {
    use SignedKeyTable::{EcSignedPreKeys, KemLastResortKeys};
    let rows = [
        (EcSignedPreKeys, IdentityType::Aci, &keys.aci_signed_pre_key),
        (EcSignedPreKeys, IdentityType::Pni, &keys.pni_signed_pre_key),
        (
            KemLastResortKeys,
            IdentityType::Aci,
            &keys.aci_kem_last_resort_key,
        ),
        (
            KemLastResortKeys,
            IdentityType::Pni,
            &keys.pni_kem_last_resort_key,
        ),
    ];
    for (table, identity, key) in rows {
        upsert_signed_key(conn, table, aci, device_id, identity, key).await?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    fn key(key_id: u32) -> SignedKey {
        SignedKey {
            key_id,
            public_key: vec![key_id as u8; 33],
            signature: vec![0; 64],
        }
    }

    /// Builds a registration with placeholder keys for storage tests.
    pub(crate) fn registration(number: &str, password: &str) -> Registration {
        Registration {
            number: number.parse().unwrap(),
            aci_identity_key: vec![1; 33],
            pni_identity_key: vec![2; 33],
            settings: AccountSettings {
                unidentified_access_key: Some(vec![3; 16]),
                unrestricted_unidentified_access: false,
                discoverable_by_phone_number: true,
                registration_lock: None,
            },
            auth_token: SaltedTokenHash::generate(password, &mut StdRng::seed_from_u64(0)),
            device: DeviceSettings {
                name: None,
                registration_id: 1,
                pni_registration_id: 2,
                capabilities: vec!["storage".into()],
                fetches_messages: true,
                user_agent: Some("test".into()),
            },
            keys: DeviceKeys {
                aci_signed_pre_key: key(1),
                pni_signed_pre_key: key(2),
                aci_kem_last_resort_key: key(3),
                pni_kem_last_resort_key: key(4),
            },
        }
    }

    async fn database() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        (dir, db)
    }

    #[test]
    fn start_of_day_rounds_down() {
        assert_eq!(start_of_day(0), 0);
        assert_eq!(start_of_day(DAY_MS - 1), 0);
        assert_eq!(start_of_day(DAY_MS + 5), DAY_MS);
    }

    #[tokio::test]
    async fn register_new_account() {
        let (_dir, db) = database().await;
        let registration = registration("+14155550100", "pw");
        let (account, reregistered) = db.register(&registration, DAY_MS + 7).await.unwrap();
        assert!(!reregistered);
        assert_ne!(account.aci, account.pni);
        assert_eq!(account.number, registration.number);
        assert_eq!(account.settings, registration.settings);
        assert_eq!(account.created_at, DAY_MS + 7);

        assert_eq!(
            db.account(account.aci).await.unwrap(),
            Some(account.clone())
        );
        assert_eq!(
            db.account_by_number(&registration.number).await.unwrap(),
            Some(account.clone())
        );

        let device = db
            .device(account.aci, DeviceId::PRIMARY)
            .await
            .unwrap()
            .unwrap();
        assert!(device.auth_token.verify("pw"));
        assert_eq!(device.settings, registration.device);
        assert_eq!(device.last_seen, DAY_MS);
        assert_eq!(db.devices(account.aci).await.unwrap(), vec![device]);

        let ec = db
            .ec_signed_pre_key(account.aci, DeviceId::PRIMARY, IdentityType::Pni)
            .await
            .unwrap();
        assert_eq!(ec, Some(key(2)));
        let kem = db
            .kem_last_resort_key(account.aci, DeviceId::PRIMARY, IdentityType::Aci)
            .await
            .unwrap();
        assert_eq!(kem, Some(key(3)));
    }

    #[tokio::test]
    async fn reregister_keeps_identifiers_and_replaces_device() {
        let (_dir, db) = database().await;
        let (first, _) = db
            .register(&registration("+14155550100", "old"), 0)
            .await
            .unwrap();

        let mut second = registration("+14155550100", "new");
        second.aci_identity_key = vec![9; 33];
        second.keys.aci_signed_pre_key = key(10);
        let (account, reregistered) = db.register(&second, 5).await.unwrap();
        assert!(reregistered);
        assert_eq!(account.aci, first.aci);
        assert_eq!(account.pni, first.pni);
        assert_eq!(account.aci_identity_key, vec![9; 33]);
        assert_eq!(account.created_at, 0);

        let device = db
            .device(account.aci, DeviceId::PRIMARY)
            .await
            .unwrap()
            .unwrap();
        assert!(device.auth_token.verify("new"));
        assert!(!device.auth_token.verify("old"));
        let ec = db
            .ec_signed_pre_key(account.aci, DeviceId::PRIMARY, IdentityType::Aci)
            .await
            .unwrap();
        assert_eq!(ec, Some(key(10)));
    }

    #[tokio::test]
    async fn different_numbers_get_different_identifiers() {
        let (_dir, db) = database().await;
        let (a, _) = db
            .register(&registration("+14155550100", "a"), 0)
            .await
            .unwrap();
        let (b, _) = db
            .register(&registration("+14155550101", "b"), 0)
            .await
            .unwrap();
        assert_ne!(a.aci, b.aci);
        assert_ne!(a.pni, b.pni);
    }

    #[tokio::test]
    async fn touch_device_updates_once_per_day() {
        let (_dir, db) = database().await;
        let (account, _) = db
            .register(&registration("+14155550100", "pw"), 0)
            .await
            .unwrap();
        let last_seen = async || {
            db.device(account.aci, DeviceId::PRIMARY)
                .await
                .unwrap()
                .unwrap()
                .last_seen
        };
        db.touch_device(account.aci, DeviceId::PRIMARY, DAY_MS / 2)
            .await
            .unwrap();
        assert_eq!(last_seen().await, 0);
        db.touch_device(account.aci, DeviceId::PRIMARY, 3 * DAY_MS + 1)
            .await
            .unwrap();
        assert_eq!(last_seen().await, 3 * DAY_MS);
        db.touch_device(account.aci, DeviceId::PRIMARY, DAY_MS)
            .await
            .unwrap();
        assert_eq!(last_seen().await, 3 * DAY_MS);
    }

    #[tokio::test]
    async fn hashes_plain_registration_locks_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        let (account, _) = db
            .register(&registration("+14155550100", "pw"), 0)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE accounts SET registration_lock = 'token', registration_lock_salt = NULL",
        )
        .execute(db.pool())
        .await
        .unwrap();
        db.close().await;

        let db = Database::open(dir.path()).await.unwrap();
        let lock = db
            .account(account.aci)
            .await
            .unwrap()
            .unwrap()
            .settings
            .registration_lock
            .unwrap();
        assert_ne!(lock.hash, "token");
        assert!(lock.verify("token"));
    }

    #[tokio::test]
    async fn set_device_name_changes_only_the_name() {
        let (_dir, db) = database().await;
        let registration = registration("+14155550100", "pw");
        let (account, _) = db.register(&registration, 0).await.unwrap();
        assert!(
            db.set_device_name(account.aci, DeviceId::PRIMARY, &[4, 5])
                .await
                .unwrap()
        );
        let device = db
            .device(account.aci, DeviceId::PRIMARY)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(device.settings.name, Some(vec![4, 5]));
        assert_eq!(
            device.settings.registration_id,
            registration.device.registration_id
        );

        let missing = DeviceId::new(2).unwrap();
        assert!(
            !db.set_device_name(account.aci, missing, &[1])
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn update_attributes_changes_settings() {
        let (_dir, db) = database().await;
        let registration = registration("+14155550100", "pw");
        let (account, _) = db.register(&registration, 0).await.unwrap();

        let settings = AccountSettings {
            unidentified_access_key: None,
            unrestricted_unidentified_access: true,
            discoverable_by_phone_number: false,
            registration_lock: Some(SaltedTokenHash::generate(
                &"a".repeat(64),
                &mut StdRng::seed_from_u64(1),
            )),
        };
        let device = DeviceSettings {
            name: Some(vec![1, 2, 3]),
            registration_id: 999,
            pni_registration_id: 999,
            capabilities: vec![],
            fetches_messages: false,
            user_agent: None,
        };
        db.update_attributes(account.aci, DeviceId::PRIMARY, &settings, &device, DAY_MS)
            .await
            .unwrap();

        let updated = db.account(account.aci).await.unwrap().unwrap();
        assert_eq!(updated.settings, settings);
        let stored = db
            .device(account.aci, DeviceId::PRIMARY)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.settings.name, Some(vec![1, 2, 3]));
        assert!(stored.settings.capabilities.is_empty());
        assert!(!stored.settings.fetches_messages);
        assert_eq!(
            stored.settings.registration_id, 1,
            "registration ID is kept"
        );
        assert_eq!(
            stored.settings.user_agent.as_deref(),
            Some("test"),
            "user agent is kept"
        );
        assert_eq!(stored.last_seen, DAY_MS);
    }

    #[tokio::test]
    async fn delete_account_keeps_pni_reserved() {
        let (_dir, db) = database().await;
        let registration = registration("+14155550100", "pw");
        let (first, _) = db.register(&registration, 0).await.unwrap();
        db.delete_account(first.aci).await.unwrap();
        assert_eq!(db.account(first.aci).await.unwrap(), None);
        assert!(db.devices(first.aci).await.unwrap().is_empty());
        let key = db
            .ec_signed_pre_key(first.aci, DeviceId::PRIMARY, IdentityType::Aci)
            .await
            .unwrap();
        assert_eq!(key, None);

        let (second, reregistered) = db.register(&registration, 0).await.unwrap();
        assert!(!reregistered);
        assert_ne!(second.aci, first.aci);
        assert_eq!(second.pni, first.pni);
    }

    #[tokio::test]
    async fn account_by_service_id() {
        let (_dir, db) = database().await;
        let (account, _) = db
            .register(&registration("+14155550100", "pw"), 0)
            .await
            .unwrap();
        let by_aci = db
            .account_by_service_id(ServiceId::aci(account.aci))
            .await
            .unwrap();
        let by_pni = db
            .account_by_service_id(ServiceId::pni(account.pni))
            .await
            .unwrap();
        assert_eq!(by_aci, Some(account.clone()));
        assert_eq!(by_pni, Some(account.clone()));
        let wrong_kind = db
            .account_by_service_id(ServiceId::pni(account.aci))
            .await
            .unwrap();
        assert_eq!(wrong_kind, None);
    }

    #[tokio::test]
    async fn missing_records() {
        let (_dir, db) = database().await;
        let aci = Uuid::new_v4();
        assert_eq!(db.account(aci).await.unwrap(), None);
        assert_eq!(db.device(aci, DeviceId::PRIMARY).await.unwrap(), None);
        assert!(db.devices(aci).await.unwrap().is_empty());
        let number = "+14155550100".parse().unwrap();
        assert_eq!(db.account_by_number(&number).await.unwrap(), None);
    }
}
