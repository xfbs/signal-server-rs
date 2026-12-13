//! Detection of fields that the protobuf definitions do not know.
//!
//! Decoding with prost silently drops unknown fields. Some routes reject such
//! messages instead, because a client that sends a field the server does not
//! know expects an effect that the server would not have. The check decodes
//! the message dynamically against the embedded descriptors, which keeps
//! unknown fields, and looks for them in every nested message.

use prost::Name;
use prost_reflect::{DescriptorPool, DynamicMessage, Value};
use std::sync::LazyLock;

/// Descriptors of all compiled protobuf files.
static POOL: LazyLock<DescriptorPool> = LazyLock::new(|| {
    DescriptorPool::decode(&include_bytes!(concat!(env!("OUT_DIR"), "/descriptors.bin"))[..])
        .expect("embedded descriptors are valid")
});

/// Returns whether `bytes`, an encoded `M`, contains fields that `M` or any
/// message nested in it does not define.
///
/// Bytes that do not decode as `M` count as having unknown fields.
pub fn has_unknown_fields<M: Name>(bytes: &[u8]) -> bool {
    let descriptor = POOL
        .get_message_by_name(&M::full_name())
        .expect("message is part of the compiled descriptors");
    match DynamicMessage::decode(descriptor, bytes) {
        Ok(message) => message_has_unknown_fields(&message),
        Err(_) => true,
    }
}

fn message_has_unknown_fields(message: &DynamicMessage) -> bool {
    message.unknown_fields().next().is_some()
        || message
            .fields()
            .any(|(_, value)| value_has_unknown_fields(value))
}

fn value_has_unknown_fields(value: &Value) -> bool {
    match value {
        Value::Message(message) => message_has_unknown_fields(message),
        Value::List(values) => values.iter().any(value_has_unknown_fields),
        Value::Map(entries) => entries.values().any(value_has_unknown_fields),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signal::{Group, Member, group_change::Actions};
    use prost::Message;

    /// Appends a varint field with an unused field number.
    fn with_unknown_field(mut bytes: Vec<u8>) -> Vec<u8> {
        // Field 1000, wire type 0 (varint), value 1.
        bytes.extend_from_slice(&[0xC0, 0x3E, 0x01]);
        bytes
    }

    #[test]
    fn known_fields_pass() {
        let group = Group {
            title: vec![1],
            members: vec![Member {
                user_id: vec![2],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(!has_unknown_fields::<Group>(&group.encode_to_vec()));
        assert!(!has_unknown_fields::<Group>(&[]));
    }

    #[test]
    fn explicit_default_values_pass() {
        // Field 6 (version) set to 0, which prost would not encode.
        assert!(!has_unknown_fields::<Group>(&[0x30, 0x00]));
    }

    #[test]
    fn unknown_top_level_field() {
        let bytes = with_unknown_field(Actions::default().encode_to_vec());
        assert!(has_unknown_fields::<Actions>(&bytes));
    }

    #[test]
    fn unknown_nested_field() {
        let member = with_unknown_field(
            Member {
                user_id: vec![2],
                ..Default::default()
            }
            .encode_to_vec(),
        );
        // Field 7 (members), length delimited.
        let mut bytes = vec![0x3A, member.len() as u8];
        bytes.extend_from_slice(&member);
        assert!(Group::decode(bytes.as_slice()).is_ok());
        assert!(has_unknown_fields::<Group>(&bytes));
    }

    #[test]
    fn invalid_bytes() {
        assert!(has_unknown_fields::<Group>(&[0xFF]));
    }
}
