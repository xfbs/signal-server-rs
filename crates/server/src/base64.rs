//! Base64 encoding as used in the API and configuration.
//!
//! Decoding accepts input with or without padding, as the reference server does.
//! Encoding adds padding unless a function says otherwise.

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

/// Standard alphabet, padding optional when decoding.
pub const STANDARD: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// URL-safe alphabet, padding optional when decoding.
pub const URL_SAFE: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Encodes bytes as padded standard base64.
pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    STANDARD.encode(bytes)
}

/// Encodes bytes as standard base64 without padding.
pub fn encode_unpadded(bytes: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes)
}

/// Encodes bytes as padded URL-safe base64, as used in object names.
pub fn encode_url(bytes: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::URL_SAFE.encode(bytes)
}

/// Encodes bytes as URL-safe base64 without padding, as used for usernames.
pub fn encode_url_unpadded(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE.encode(bytes)
}

/// Decodes URL-safe base64, with or without padding.
pub fn decode_url(text: impl AsRef<[u8]>) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE.decode(text)
}

/// Decodes standard base64, with or without padding.
pub fn decode(text: impl AsRef<[u8]>) -> Result<Vec<u8>, base64::DecodeError> {
    STANDARD.decode(text)
}

/// Serde helper that stores bytes as a base64 string.
pub mod bytes {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        super::decode(text).map_err(D::Error::custom)
    }
}

/// Serde helper that stores optional bytes as a base64 string or null.
pub mod option {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(
        bytes: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => serializer.serialize_str(&super::encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| super::decode(text).map_err(D::Error::custom))
            .transpose()
    }
}

/// Serde helper that stores bytes as an unpadded URL-safe base64 string.
pub mod url {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::encode_url_unpadded(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        super::decode_url(text).map_err(D::Error::custom)
    }
}

/// Serde helper that stores optional bytes as an unpadded URL-safe base64
/// string or null.
pub mod url_option {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(
        bytes: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => serializer.serialize_str(&super::encode_url_unpadded(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| super::decode_url(text).map_err(D::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Value {
        #[serde(with = "bytes")]
        a: Vec<u8>,
        #[serde(default, with = "option")]
        b: Option<Vec<u8>>,
    }

    #[test]
    fn decodes_with_and_without_padding() {
        assert_eq!(decode("YQ==").unwrap(), b"a");
        assert_eq!(decode("YQ").unwrap(), b"a");
        assert!(decode("Y").is_err());
        assert!(decode("YQ-_").is_err());
    }

    #[test]
    fn serde_roundtrip() {
        let value = Value {
            a: b"ab".to_vec(),
            b: Some(b"c".to_vec()),
        };
        let json = serde_json::to_string(&value).unwrap();
        assert_eq!(json, r#"{"a":"YWI=","b":"Yw=="}"#);
        assert_eq!(serde_json::from_str::<Value>(&json).unwrap(), value);
    }

    #[test]
    fn option_accepts_null_and_missing() {
        let parsed: Value = serde_json::from_str(r#"{"a":"","b":null}"#).unwrap();
        assert_eq!(parsed.b, None);
        let parsed: Value = serde_json::from_str(r#"{"a":""}"#).unwrap();
        assert_eq!(parsed.b, None);
    }

    #[test]
    fn url_safe_omits_padding() {
        assert_eq!(encode_url_unpadded([0xfb, 0xff]), "-_8");
        assert_eq!(decode_url("-_8=").unwrap(), [0xfb, 0xff]);
        assert_eq!(decode_url("-_8").unwrap(), [0xfb, 0xff]);
        assert!(decode_url("+/8").is_err());
    }

    proptest! {
        #[test]
        fn roundtrips(bytes in proptest::collection::vec(any::<u8>(), 0..100)) {
            prop_assert_eq!(&decode(encode(&bytes)).unwrap(), &bytes);
            prop_assert_eq!(decode_url(encode_url_unpadded(&bytes)).unwrap(), bytes);
        }
    }
}
