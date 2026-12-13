//! JSON entities shared between API areas.
//!
//! Field names and encodings follow the reference server, so that clients can
//! parse responses without changes.

use super::ApiError;
use crate::auth::SaltedTokenHash;
use crate::db::{Account, AccountSettings, ConfirmedUsername, DeviceSettings, SignedKey};
use libsignal_protocol::{IdentityKey, PublicKey, kem};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Highest registration ID a device may use.
const MAX_REGISTRATION_ID: u32 = 0x3FFF;

/// Highest pre-key ID.
const MAX_KEY_ID: u32 = (1 << 31) - 1;

/// Maximum length of an encrypted device name, in bytes.
pub(super) const MAX_DEVICE_NAME_LEN: usize = 225;

/// Length of an unidentified access key, in bytes.
const UNIDENTIFIED_ACCESS_KEY_LEN: usize = 16;

/// Length of a registration lock token, in hex characters.
const REGISTRATION_LOCK_LEN: usize = 64;

/// An identity public key, as base64 in JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityKeyJson(pub IdentityKey);

impl Serialize for IdentityKeyJson {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&crate::base64::encode(self.0.serialize()))
    }
}

impl<'de> Deserialize<'de> for IdentityKeyJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = crate::base64::bytes::deserialize(deserializer)?;
        IdentityKey::decode(&bytes)
            .map(Self)
            .map_err(|_| D::Error::custom("invalid identity key"))
    }
}

/// The kind of public key in a signed pre-key.
pub trait PreKeyKind {
    /// Checks that `bytes` is a valid public key and returns its canonical encoding.
    fn canonical(bytes: &[u8]) -> Option<Box<[u8]>>;
}

/// An elliptic curve pre-key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ec;

impl PreKeyKind for Ec {
    fn canonical(bytes: &[u8]) -> Option<Box<[u8]>> {
        PublicKey::deserialize(bytes)
            .ok()
            .map(|key| key.serialize())
    }
}

/// A Kyber pre-key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kem;

impl PreKeyKind for Kem {
    fn canonical(bytes: &[u8]) -> Option<Box<[u8]>> {
        kem::PublicKey::deserialize(bytes)
            .ok()
            .map(|key| key.serialize())
    }
}

/// A pre-key signed by an identity key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", bound = "")]
pub struct SignedPreKey<K> {
    /// Key ID chosen by the client.
    pub key_id: u32,
    /// Serialized public key.
    #[serde(with = "crate::base64::bytes")]
    pub public_key: Vec<u8>,
    /// Signature of the public key by the identity key.
    #[serde(with = "crate::base64::bytes")]
    pub signature: Vec<u8>,
    #[serde(skip)]
    kind: std::marker::PhantomData<K>,
}

impl<K: PreKeyKind> SignedPreKey<K> {
    /// Checks the key ID range, the key encoding and the signature.
    pub fn is_valid(&self, identity_key: &IdentityKey) -> bool {
        if self.key_id > MAX_KEY_ID {
            return false;
        }
        let Some(canonical) = K::canonical(&self.public_key) else {
            return false;
        };
        identity_key
            .public_key()
            .verify_signature(&canonical, &self.signature)
    }
}

impl<K> From<SignedPreKey<K>> for SignedKey {
    fn from(key: SignedPreKey<K>) -> Self {
        Self {
            key_id: key.key_id,
            public_key: key.public_key,
            signature: key.signature,
        }
    }
}

impl<K> From<SignedKey> for SignedPreKey<K> {
    fn from(key: SignedKey) -> Self {
        Self {
            key_id: key.key_id,
            public_key: key.public_key,
            signature: key.signature,
            kind: std::marker::PhantomData,
        }
    }
}

/// A signed elliptic curve pre-key.
pub type EcSignedPreKey = SignedPreKey<Ec>;

/// A signed Kyber pre-key.
pub type KemSignedPreKey = SignedPreKey<Kem>;

/// An unsigned one-time EC pre-key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EcPreKey {
    /// Key ID chosen by the client.
    pub key_id: u32,
    /// Serialized public key.
    #[serde(with = "crate::base64::bytes")]
    pub public_key: Vec<u8>,
}

impl EcPreKey {
    /// Checks the key ID range and the key encoding.
    pub fn is_valid(&self) -> bool {
        self.key_id <= MAX_KEY_ID && Ec::canonical(&self.public_key).is_some()
    }
}

impl From<EcPreKey> for crate::db::EcPreKey {
    fn from(key: EcPreKey) -> Self {
        Self {
            key_id: key.key_id,
            public_key: key.public_key,
        }
    }
}

impl From<crate::db::EcPreKey> for EcPreKey {
    fn from(key: crate::db::EcPreKey) -> Self {
        Self {
            key_id: key.key_id,
            public_key: key.public_key,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Account and device attributes sent at registration and when they change.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountAttributes {
    #[serde(default)]
    pub fetches_messages: bool,
    #[serde(default)]
    pub registration_id: u32,
    pub pni_registration_id: Option<u32>,
    #[serde(default, with = "crate::base64::option")]
    pub name: Option<Vec<u8>>,
    #[serde(default)]
    pub capabilities: Option<BTreeMap<String, bool>>,
    pub registration_lock: Option<String>,
    #[serde(default, with = "crate::base64::option")]
    pub unidentified_access_key: Option<Vec<u8>>,
    #[serde(default)]
    pub unrestricted_unidentified_access: bool,
    #[serde(default = "default_true")]
    pub discoverable_by_phone_number: bool,
    #[serde(default, with = "crate::base64::option")]
    pub recovery_password: Option<Vec<u8>>,
}

/// Returns whether a registration ID is in the range clients generate.
pub(super) fn valid_registration_id(id: u32) -> bool {
    (1..=MAX_REGISTRATION_ID).contains(&id)
}

impl AccountAttributes {
    /// Checks field ranges and lengths, as the reference server's validators do.
    pub fn validate(&self) -> Result<(), ApiError> {
        let valid = valid_registration_id(self.registration_id)
            && self.pni_registration_id.is_none_or(valid_registration_id)
            && self
                .name
                .as_ref()
                .is_none_or(|name| name.len() <= MAX_DEVICE_NAME_LEN)
            && self
                .unidentified_access_key
                .as_ref()
                .is_none_or(|key| matches!(key.len(), 0 | UNIDENTIFIED_ACCESS_KEY_LEN))
            && self
                .registration_lock
                .as_ref()
                .is_none_or(|lock| matches!(lock.len(), 0 | REGISTRATION_LOCK_LEN))
            && self
                .recovery_password
                .as_ref()
                .is_none_or(|password| matches!(password.len(), 0 | 32));
        valid.then_some(()).ok_or_else(ApiError::unprocessable)
    }

    /// Names of the capabilities set to true.
    pub fn capability_names(&self) -> Vec<String> {
        self.capabilities
            .iter()
            .flatten()
            .filter(|(_, enabled)| **enabled)
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Account settings from these attributes. Empty values are treated as absent.
    pub fn account_settings(&self) -> AccountSettings {
        AccountSettings {
            unidentified_access_key: self
                .unidentified_access_key
                .clone()
                .filter(|key| !key.is_empty()),
            unrestricted_unidentified_access: self.unrestricted_unidentified_access,
            discoverable_by_phone_number: self.discoverable_by_phone_number,
            registration_lock: self
                .registration_lock
                .as_deref()
                .filter(|lock| !lock.is_empty())
                .map(|lock| SaltedTokenHash::generate(lock, &mut rand::rng())),
        }
    }

    /// Device settings from these attributes.
    pub fn device_settings(
        &self,
        pni_registration_id: u32,
        user_agent: Option<String>,
    ) -> DeviceSettings {
        DeviceSettings {
            name: self.name.clone(),
            registration_id: self.registration_id,
            pni_registration_id,
            capabilities: self.capability_names(),
            fetches_messages: self.fetches_messages,
            user_agent,
        }
    }
}

/// Entitlements of an account. This server grants none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Entitlements {
    badges: Vec<serde_json::Value>,
    backup: Option<serde_json::Value>,
}

/// Identifiers of an account, as returned after registration and by `whoami`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountIdentityResponse {
    pub uuid: Uuid,
    pub number: String,
    pub pni: Uuid,
    pub username_hash: Option<String>,
    pub username_link_handle: Option<Uuid>,
    pub storage_capable: bool,
    pub entitlements: Entitlements,
}

impl AccountIdentityResponse {
    /// Builds the response for an account.
    pub fn new(account: &Account, storage_capable: bool) -> Self {
        Self {
            uuid: account.aci,
            number: account.number.to_string(),
            pni: account.pni,
            username_hash: None,
            username_link_handle: None,
            storage_capable,
            entitlements: Entitlements::default(),
        }
    }

    /// Adds the account's confirmed username and username link handle.
    pub fn with_username(mut self, username: Option<ConfirmedUsername>) -> Self {
        if let Some(username) = username {
            self.username_hash = Some(crate::base64::encode_url_unpadded(&username.hash));
            self.username_link_handle = username.link_handle;
        }
        self
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use libsignal_protocol::IdentityKeyPair;
    use rand::{CryptoRng, Rng};
    use serde_json::{Value, json};

    /// Generates a signed EC pre-key as JSON.
    pub(crate) fn signed_ec_key<R: Rng + CryptoRng>(
        identity: &IdentityKeyPair,
        key_id: u32,
        rng: &mut R,
    ) -> Value {
        let key = libsignal_protocol::KeyPair::generate(rng)
            .public_key
            .serialize();
        let signature = identity
            .private_key()
            .calculate_signature(&key, rng)
            .unwrap();
        json!({
            "keyId": key_id,
            "publicKey": crate::base64::encode(key),
            "signature": crate::base64::encode(signature),
        })
    }

    /// Generates a signed Kyber pre-key as JSON.
    pub(crate) fn signed_kem_key<R: Rng + CryptoRng>(
        identity: &IdentityKeyPair,
        key_id: u32,
        rng: &mut R,
    ) -> Value {
        let key = kem::KeyPair::generate(kem::KeyType::Kyber1024, rng)
            .public_key
            .serialize();
        let signature = identity
            .private_key()
            .calculate_signature(&key, rng)
            .unwrap();
        json!({
            "keyId": key_id,
            "publicKey": crate::base64::encode(key),
            "signature": crate::base64::encode(signature),
        })
    }

    fn attributes(value: Value) -> AccountAttributes {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn valid_signed_keys() {
        let mut rng = rand::rng();
        let identity = IdentityKeyPair::generate(&mut rng);
        let ec: EcSignedPreKey =
            serde_json::from_value(signed_ec_key(&identity, 1, &mut rng)).unwrap();
        assert!(ec.is_valid(identity.identity_key()));
        let kem: KemSignedPreKey =
            serde_json::from_value(signed_kem_key(&identity, 2, &mut rng)).unwrap();
        assert!(kem.is_valid(identity.identity_key()));
    }

    #[test]
    fn rejects_key_signed_by_other_identity() {
        let mut rng = rand::rng();
        let identity = IdentityKeyPair::generate(&mut rng);
        let other = IdentityKeyPair::generate(&mut rng);
        let ec: EcSignedPreKey =
            serde_json::from_value(signed_ec_key(&identity, 1, &mut rng)).unwrap();
        assert!(!ec.is_valid(other.identity_key()));
    }

    #[test]
    fn rejects_wrong_key_type_and_id() {
        let mut rng = rand::rng();
        let identity = IdentityKeyPair::generate(&mut rng);
        let as_kem: KemSignedPreKey =
            serde_json::from_value(signed_ec_key(&identity, 1, &mut rng)).unwrap();
        assert!(!as_kem.is_valid(identity.identity_key()));

        let mut value = signed_ec_key(&identity, 1, &mut rng);
        value["keyId"] = json!(1u64 << 31);
        let ec: EcSignedPreKey = serde_json::from_value(value).unwrap();
        assert!(!ec.is_valid(identity.identity_key()));
    }

    #[test]
    fn identity_key_json_roundtrip() {
        let identity = IdentityKeyPair::generate(&mut rand::rng());
        let json = IdentityKeyJson(*identity.identity_key());
        let text = serde_json::to_string(&json).unwrap();
        assert_eq!(
            serde_json::from_str::<IdentityKeyJson>(&text).unwrap(),
            json
        );
        assert!(serde_json::from_str::<IdentityKeyJson>("\"AAAA\"").is_err());
    }

    #[test]
    fn attribute_defaults() {
        let parsed = attributes(json!({"registrationId": 1}));
        assert!(parsed.discoverable_by_phone_number);
        assert!(!parsed.fetches_messages);
        assert!(parsed.validate().is_ok());
    }

    #[test]
    fn attribute_validation() {
        let invalid = [
            json!({"registrationId": 0}),
            json!({"registrationId": 0x4000}),
            json!({"registrationId": 1, "pniRegistrationId": 0}),
            json!({"registrationId": 1, "unidentifiedAccessKey": crate::base64::encode([0; 5])}),
            json!({"registrationId": 1, "registrationLock": "abc"}),
            json!({"registrationId": 1, "name": crate::base64::encode([0; 226])}),
        ];
        for value in invalid {
            assert!(attributes(value.clone()).validate().is_err(), "{value}");
        }
    }

    #[test]
    fn attribute_capabilities_and_settings() {
        let parsed = attributes(json!({
            "registrationId": 1,
            "capabilities": {"storage": true, "transfer": false, "future": true},
            "unidentifiedAccessKey": "",
            "registrationLock": "",
        }));
        assert_eq!(parsed.capability_names(), vec!["future", "storage"]);
        let settings = parsed.account_settings();
        assert_eq!(settings.unidentified_access_key, None);
        assert_eq!(settings.registration_lock, None);
    }
}
