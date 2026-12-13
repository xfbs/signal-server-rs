//! Identifiers for accounts, devices and phone numbers.

use serde::{Deserialize, Deserializer, Serialize, de::Error};
use std::fmt;
use std::str::FromStr;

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

    proptest! {
        #[test]
        fn phone_number_roundtrips(digits in "[1-9][0-9]{6,14}") {
            let text = format!("+{digits}");
            prop_assert_eq!(text.parse::<PhoneNumber>().unwrap().to_string(), text);
        }
    }
}
