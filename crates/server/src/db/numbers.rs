//! Moving an account to a new phone number.
//!
//! An account keeps its ACI when its number changes, but takes over the PNI of
//! the new number together with a new PNI identity key. Every device gets new
//! PNI signed pre-keys and a new PNI registration ID at the same time, so the
//! account is never left with keys for the wrong identity.

use super::Database;
use super::accounts::{SignedKeyTable, upsert_signed_key};
use crate::db::{Account, SignedKey};
use crate::identifiers::{DeviceId, IdentityType, PhoneNumber};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;
use uuid::fmt::Hyphenated;

/// The new PNI keys of one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PniDeviceKeys {
    /// Signed EC pre-key for the new PNI identity.
    pub signed_pre_key: SignedKey,
    /// Kyber last resort key for the new PNI identity.
    pub kem_last_resort_key: SignedKey,
    /// Registration ID of the device for the new PNI identity.
    pub registration_id: u32,
}

/// A change of an account's phone number.
#[derive(Debug, Clone)]
pub struct NumberChange {
    /// The new phone number, which may be the current one.
    pub number: PhoneNumber,
    /// Serialized new PNI identity key.
    pub pni_identity_key: Vec<u8>,
    /// New PNI keys for every device of the account.
    pub devices: BTreeMap<DeviceId, PniDeviceKeys>,
}

/// The outcome of a number change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NumberChanged {
    /// The account with its new number and PNI.
    pub account: Account,
    /// Another account that had the new number and was deleted.
    pub displaced: Option<Uuid>,
}

/// Device IDs in a number change that do not match the account's devices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MismatchedDeviceIds {
    /// Devices of the account that the change has no keys for.
    pub missing: BTreeSet<u8>,
    /// Devices in the change that the account does not have.
    pub extra: BTreeSet<u8>,
}

impl MismatchedDeviceIds {
    /// Compares the device IDs of the account with those in a request.
    pub fn find(
        account: impl IntoIterator<Item = DeviceId>,
        request: impl IntoIterator<Item = u8>,
    ) -> Option<Self> {
        let account: BTreeSet<u8> = account.into_iter().map(DeviceId::get).collect();
        let request: BTreeSet<u8> = request.into_iter().collect();
        let mismatch = Self {
            missing: account.difference(&request).copied().collect(),
            extra: request.difference(&account).copied().collect(),
        };
        (!mismatch.missing.is_empty() || !mismatch.extra.is_empty()).then_some(mismatch)
    }
}

impl Database {
    /// Moves the account to a new phone number with new PNI keys.
    ///
    /// Another account that has the number is deleted, since the caller proved
    /// that it owns the number. Unused one-time PNI pre-keys are dropped,
    /// because they belong to the old PNI identity. Returns `None` if the
    /// account does not exist.
    pub async fn change_number(
        &self,
        aci: Uuid,
        change: &NumberChange,
    ) -> anyhow::Result<Option<Result<NumberChanged, MismatchedDeviceIds>>> {
        let mut tx = self.begin_write().await?;
        let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM accounts WHERE aci = ?")
            .bind(aci.hyphenated())
            .fetch_optional(&mut *tx)
            .await?;
        if exists.is_none() {
            return Ok(None);
        }
        let devices: Vec<u8> = sqlx::query_scalar("SELECT device_id FROM devices WHERE aci = ?")
            .bind(aci.hyphenated())
            .fetch_all(&mut *tx)
            .await?;
        let devices = devices.into_iter().filter_map(DeviceId::new);
        let requested = change.devices.keys().map(|id| id.get());
        if let Some(mismatch) = MismatchedDeviceIds::find(devices, requested) {
            return Ok(Some(Err(mismatch)));
        }

        let number = change.number.as_str();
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

        let displaced = sqlx::query_scalar::<_, Hyphenated>(
            "SELECT aci FROM accounts WHERE number = ? AND aci != ?",
        )
        .bind(number)
        .bind(aci.hyphenated())
        .fetch_optional(&mut *tx)
        .await?
        .map(Hyphenated::into_uuid);
        if let Some(displaced) = displaced {
            sqlx::query("DELETE FROM accounts WHERE aci = ?")
                .bind(displaced.hyphenated())
                .execute(&mut *tx)
                .await?;
        }

        for statement in [
            "DELETE FROM ec_one_time_pre_keys WHERE aci = ? AND identity = 'pni'",
            "DELETE FROM kem_one_time_pre_keys WHERE aci = ? AND identity = 'pni'",
        ] {
            sqlx::query(statement)
                .bind(aci.hyphenated())
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("UPDATE accounts SET number = ?, pni = ?, pni_identity_key = ? WHERE aci = ?")
            .bind(number)
            .bind(pni.hyphenated())
            .bind(&change.pni_identity_key)
            .bind(aci.hyphenated())
            .execute(&mut *tx)
            .await?;
        for (device_id, keys) in &change.devices {
            sqlx::query(
                "UPDATE devices SET pni_registration_id = ? WHERE aci = ? AND device_id = ?",
            )
            .bind(keys.registration_id)
            .bind(aci.hyphenated())
            .bind(device_id.get())
            .execute(&mut *tx)
            .await?;
            let pni_keys = [
                (SignedKeyTable::EcSignedPreKeys, &keys.signed_pre_key),
                (SignedKeyTable::KemLastResortKeys, &keys.kem_last_resort_key),
            ];
            for (table, key) in pni_keys {
                upsert_signed_key(&mut tx, table, aci, *device_id, IdentityType::Pni, key).await?;
            }
        }

        let account = sqlx::query_as("SELECT * FROM accounts WHERE aci = ?")
            .bind(aci.hyphenated())
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(Ok(NumberChanged { account, displaced })))
    }

    /// Sets whether the account can be found by its phone number.
    pub async fn set_discoverable_by_phone_number(
        &self,
        aci: Uuid,
        discoverable: bool,
    ) -> anyhow::Result<()> {
        sqlx::query("UPDATE accounts SET discoverable_by_phone_number = ? WHERE aci = ?")
            .bind(discoverable)
            .bind(aci.hyphenated())
            .execute(self.pool())
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::accounts::tests::registration;
    use crate::db::{EcPreKey, KeyUpload};

    fn key(key_id: u32) -> SignedKey {
        SignedKey {
            key_id,
            public_key: vec![key_id as u8; 33],
            signature: vec![9; 64],
        }
    }

    fn change(number: &str, devices: &[u8]) -> NumberChange {
        NumberChange {
            number: number.parse().unwrap(),
            pni_identity_key: vec![8; 33],
            devices: devices
                .iter()
                .map(|&id| {
                    (
                        DeviceId::new(id).unwrap(),
                        PniDeviceKeys {
                            signed_pre_key: key(100 + u32::from(id)),
                            kem_last_resort_key: key(200 + u32::from(id)),
                            registration_id: 300 + u32::from(id),
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn finds_mismatched_device_ids() {
        let ids = |ids: &[u8]| {
            ids.iter()
                .map(|&id| DeviceId::new(id).unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(MismatchedDeviceIds::find(ids(&[1, 2]), [2, 1]), None);
        assert_eq!(
            MismatchedDeviceIds::find(ids(&[1, 2]), [1, 3]),
            Some(MismatchedDeviceIds {
                missing: [2].into(),
                extra: [3].into(),
            })
        );
    }

    #[tokio::test]
    async fn moves_account_to_new_number() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        let (alice, _) = db
            .register(&registration("+14155550100", "pw"), 0)
            .await
            .unwrap();
        let primary = DeviceId::PRIMARY;
        db.upload_keys(
            alice.aci,
            primary,
            IdentityType::Pni,
            &KeyUpload {
                ec_one_time: vec![EcPreKey {
                    key_id: 1,
                    public_key: vec![1; 33],
                }],
                ec_signed: None,
                kem_one_time: vec![key(5)],
                kem_last_resort: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(
            db.change_number(alice.aci, &change("+14155550101", &[1, 2]))
                .await
                .unwrap(),
            Some(Err(MismatchedDeviceIds {
                missing: [].into(),
                extra: [2].into(),
            }))
        );
        let changed = db
            .change_number(alice.aci, &change("+14155550101", &[1]))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(changed.displaced, None);
        assert_eq!(changed.account.aci, alice.aci);
        assert_eq!(changed.account.number.as_str(), "+14155550101");
        assert_ne!(changed.account.pni, alice.pni);
        assert_eq!(changed.account.pni_identity_key, vec![8; 33]);
        let device = db.device(alice.aci, primary).await.unwrap().unwrap();
        assert_eq!(device.settings.pni_registration_id, 301);
        assert_eq!(
            db.ec_signed_pre_key(alice.aci, primary, IdentityType::Pni)
                .await
                .unwrap(),
            Some(key(101))
        );
        assert_eq!(
            db.kem_last_resort_key(alice.aci, primary, IdentityType::Pni)
                .await
                .unwrap(),
            Some(key(201))
        );
        let counts = db
            .one_time_pre_key_counts(alice.aci, primary, IdentityType::Pni)
            .await
            .unwrap();
        assert_eq!(counts, (0, 0));

        // The old number keeps its PNI, so changing back restores it.
        let back = db
            .change_number(alice.aci, &change("+14155550100", &[1]))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(back.account.pni, alice.pni);
    }

    #[tokio::test]
    async fn displaces_account_with_the_number() {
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
        let changed = db
            .change_number(alice.aci, &change("+14155550101", &[1]))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(changed.displaced, Some(bob.aci));
        assert_eq!(changed.account.pni, bob.pni);
        assert_eq!(db.account(bob.aci).await.unwrap(), None);
        assert_eq!(
            db.account_by_number(&"+14155550101".parse().unwrap())
                .await
                .unwrap()
                .map(|account| account.aci),
            Some(alice.aci)
        );

        // Changing to the current number only replaces the keys.
        let same = db
            .change_number(alice.aci, &change("+14155550101", &[1]))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(same.displaced, None);
        assert_eq!(same.account.pni, bob.pni);
        assert_eq!(
            db.change_number(bob.aci, &change("+14155550102", &[1]))
                .await
                .unwrap()
                .map(|_| ()),
            None
        );
    }
}
