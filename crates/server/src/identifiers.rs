//! Identifiers for accounts, devices and phone numbers.

use serde::{Deserialize, Deserializer, Serialize, de::Error};
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

/// A device ID, between 1 and 127. Device 1 is the primary device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct DeviceId(u8);

impl DeviceId {
    /// The primary device of an account.
    pub const PRIMARY: Self = Self(1);

    /// The highest valid device ID.
    pub const MAX: u8 = 127;

    /// Creates a device ID, if `id` is in the valid range.
    pub fn new(id: u8) -> Option<Self> {
        (1..=Self::MAX).contains(&id).then_some(Self(id))
    }

    /// Returns the numeric device ID.
    pub fn get(self) -> u8 {
        self.0
    }

    /// Returns true for the primary device.
    pub fn is_primary(self) -> bool {
        self == Self::PRIMARY
    }
}

impl FromStr for DeviceId {
    type Err = InvalidIdentifier;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse()
            .ok()
            .and_then(Self::new)
            .ok_or(InvalidIdentifier)
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<'de> Deserialize<'de> for DeviceId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let id = u8::deserialize(deserializer)?;
        Self::new(id).ok_or_else(|| D::Error::custom("device ID out of range"))
    }
}

/// A phone number in E.164 format, such as `+14155550100`.
///
/// Only the format is checked: a plus sign followed by 7 to 15 digits, with no
/// leading zero. Unlike the reference server, numbers are not validated against
/// per-country numbering plans.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct PhoneNumber(String);

impl PhoneNumber {
    /// Returns the number as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for PhoneNumber {
    type Err = InvalidIdentifier;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let digits = text.strip_prefix('+').ok_or(InvalidIdentifier)?;
        let valid = (7..=15).contains(&digits.len())
            && digits.bytes().all(|b| b.is_ascii_digit())
            && !digits.starts_with('0');
        valid
            .then(|| Self(text.to_owned()))
            .ok_or(InvalidIdentifier)
    }
}

impl fmt::Display for PhoneNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PhoneNumber {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse()
            .map_err(|_| D::Error::custom("invalid E.164 phone number"))
    }
}

/// Which identity of an account something belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum IdentityType {
    /// The account identity.
    Aci,
    /// The phone number identity.
    Pni,
}

impl IdentityType {
    /// Lowercase name, as used in the database and query parameters.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aci => "aci",
            Self::Pni => "pni",
        }
    }
}

impl FromStr for IdentityType {
    type Err = InvalidIdentifier;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.eq_ignore_ascii_case("aci") {
            Ok(Self::Aci)
        } else if text.eq_ignore_ascii_case("pni") {
            Ok(Self::Pni)
        } else {
            Err(InvalidIdentifier)
        }
    }
}

impl<'de> Deserialize<'de> for IdentityType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse()
            .map_err(|_| D::Error::custom("expected ACI or PNI"))
    }
}

/// A service identifier: an ACI or a PNI.
///
/// As a string, an ACI is a plain UUID, optionally prefixed with `ACI:`, and a
/// PNI is a UUID prefixed with `PNI:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceId {
    /// Whether this is an ACI or a PNI.
    pub kind: IdentityType,
    /// The UUID.
    pub uuid: Uuid,
}

impl ServiceId {
    /// An ACI.
    pub fn aci(uuid: Uuid) -> Self {
        Self {
            kind: IdentityType::Aci,
            uuid,
        }
    }

    /// A PNI.
    pub fn pni(uuid: Uuid) -> Self {
        Self {
            kind: IdentityType::Pni,
            uuid,
        }
    }
}

impl FromStr for ServiceId {
    type Err = InvalidIdentifier;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (kind, uuid) = if let Some(uuid) = text.strip_prefix("PNI:") {
            (IdentityType::Pni, uuid)
        } else {
            (IdentityType::Aci, text.strip_prefix("ACI:").unwrap_or(text))
        };
        let uuid = Uuid::try_parse(uuid).map_err(|_| InvalidIdentifier)?;
        Ok(Self { kind, uuid })
    }
}

impl fmt::Display for ServiceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            IdentityType::Aci => write!(f, "{}", self.uuid),
            IdentityType::Pni => write!(f, "PNI:{}", self.uuid),
        }
    }
}

impl From<ServiceId> for libsignal_protocol::ServiceId {
    fn from(id: ServiceId) -> Self {
        match id.kind {
            IdentityType::Aci => libsignal_protocol::Aci::from(id.uuid).into(),
            IdentityType::Pni => libsignal_protocol::Pni::from(id.uuid).into(),
        }
    }
}

impl From<libsignal_protocol::ServiceId> for ServiceId {
    fn from(id: libsignal_protocol::ServiceId) -> Self {
        let kind = match id.kind() {
            libsignal_protocol::ServiceIdKind::Aci => IdentityType::Aci,
            libsignal_protocol::ServiceIdKind::Pni => IdentityType::Pni,
        };
        Self {
            kind,
            uuid: id.raw_uuid(),
        }
    }
}

impl Serialize for ServiceId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ServiceId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse()
            .map_err(|_| D::Error::custom("invalid service identifier"))
    }
}

/// Error for a malformed identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidIdentifier;

impl fmt::Display for InvalidIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid identifier")
    }
}

impl std::error::Error for InvalidIdentifier {}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn device_id_range() {
        assert_eq!(DeviceId::new(0), None);
        assert_eq!(DeviceId::new(1), Some(DeviceId::PRIMARY));
        assert!(DeviceId::new(127).is_some());
        assert_eq!(DeviceId::new(128), None);
        assert!(DeviceId::PRIMARY.is_primary());
        assert!(!DeviceId::new(2).unwrap().is_primary());
    }

    #[test]
    fn device_id_parse() {
        assert_eq!("2".parse::<DeviceId>().unwrap().get(), 2);
        assert!("0".parse::<DeviceId>().is_err());
        assert!("300".parse::<DeviceId>().is_err());
        assert!("-1".parse::<DeviceId>().is_err());
    }

    #[test]
    fn device_id_json() {
        assert_eq!(serde_json::from_str::<DeviceId>("5").unwrap().get(), 5);
        assert!(serde_json::from_str::<DeviceId>("0").is_err());
        assert_eq!(serde_json::to_string(&DeviceId::PRIMARY).unwrap(), "1");
    }

    #[test]
    fn phone_number_accepts_e164() {
        for number in ["+14155550100", "+4915123456789", "+1234567"] {
            assert_eq!(number.parse::<PhoneNumber>().unwrap().as_str(), number);
        }
    }

    #[test]
    fn phone_number_rejects_invalid() {
        for number in [
            "",
            "14155550100",
            "+",
            "+123456",
            "+1234567890123456",
            "+04155550100",
            "+1 415 555 0100",
            "+1415555010a",
        ] {
            assert!(number.parse::<PhoneNumber>().is_err(), "{number}");
        }
    }

    #[test]
    fn phone_number_json() {
        let number: PhoneNumber = serde_json::from_str("\"+14155550100\"").unwrap();
        assert_eq!(serde_json::to_string(&number).unwrap(), "\"+14155550100\"");
        assert!(serde_json::from_str::<PhoneNumber>("\"4155550100\"").is_err());
    }

    #[test]
    fn identity_type_parse() {
        assert_eq!("aci".parse::<IdentityType>().unwrap(), IdentityType::Aci);
        assert_eq!("PNI".parse::<IdentityType>().unwrap(), IdentityType::Pni);
        assert!("xyz".parse::<IdentityType>().is_err());
        assert_eq!(
            serde_json::to_string(&IdentityType::Pni).unwrap(),
            "\"PNI\""
        );
        assert_eq!(
            serde_json::from_str::<IdentityType>("\"ACI\"").unwrap(),
            IdentityType::Aci
        );
    }

    #[test]
    fn service_id_parse() {
        let uuid = "9d0652a3-dcc3-4d11-975f-74d61598733f";
        let aci: ServiceId = uuid.parse().unwrap();
        assert_eq!(aci, ServiceId::aci(uuid.parse().unwrap()));
        assert_eq!(format!("ACI:{uuid}").parse::<ServiceId>().unwrap(), aci);
        let pni: ServiceId = format!("PNI:{uuid}").parse().unwrap();
        assert_eq!(pni, ServiceId::pni(uuid.parse().unwrap()));
        assert_eq!(pni.to_string(), format!("PNI:{uuid}"));
        assert_eq!(aci.to_string(), uuid);
        for invalid in [
            "",
            "PNI:",
            "pni:9d0652a3-dcc3-4d11-975f-74d61598733f",
            "abc",
        ] {
            assert!(invalid.parse::<ServiceId>().is_err(), "{invalid}");
        }
    }

    proptest! {
        #[test]
        fn service_id_roundtrips(bytes in any::<[u8; 16]>(), pni in any::<bool>()) {
            let uuid = Uuid::from_bytes(bytes);
            let id = if pni { ServiceId::pni(uuid) } else { ServiceId::aci(uuid) };
            prop_assert_eq!(id.to_string().parse::<ServiceId>().unwrap(), id);
        }

        #[test]
        fn service_id_matches_libsignal(bytes in any::<[u8; 16]>(), pni in any::<bool>()) {
            let uuid = Uuid::from_bytes(bytes);
            let id = if pni { ServiceId::pni(uuid) } else { ServiceId::aci(uuid) };
            let converted = libsignal_protocol::ServiceId::from(id);
            prop_assert_eq!(converted.service_id_string(), id.to_string());
            prop_assert_eq!(ServiceId::from(converted), id);
        }

        #[test]
        fn phone_number_roundtrips(digits in "[1-9][0-9]{6,14}") {
            let text = format!("+{digits}");
            prop_assert_eq!(text.parse::<PhoneNumber>().unwrap().to_string(), text);
        }
    }
}
