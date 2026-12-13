//! Protobuf types of the Signal wire protocol.
//!
//! The types are generated at build time from the reference server's protobuf
//! definitions in the `proto` directory. The WebSocket framing types live in
//! [`websocket`], envelopes and certificates in [`textsecure`], and the types of
//! the group and storage services in [`signal`].

#![allow(clippy::all)]

/// Framing of requests and responses on Signal WebSocket connections.
pub mod websocket {
    include!(concat!(env!("OUT_DIR"), "/signalservice.rs"));
}

/// Message envelopes and sealed sender certificates.
pub mod textsecure {
    include!(concat!(env!("OUT_DIR"), "/textsecure.rs"));
}

/// Groups and encrypted storage records, as served by the storage service.
pub mod signal {
    include!(concat!(env!("OUT_DIR"), "/signal.rs"));
}

pub use prost::{Message, Name};

mod unknown;
pub use unknown::has_unknown_fields;

#[cfg(test)]
mod tests {
    use super::*;
    use textsecure::Envelope;
    use websocket::{WebSocketMessage, WebSocketRequestMessage, web_socket_message};

    #[test]
    fn websocket_message_roundtrip() {
        let message = WebSocketMessage {
            r#type: Some(web_socket_message::Type::Request as i32),
            request: Some(WebSocketRequestMessage {
                verb: Some("PUT".into()),
                path: Some("/api/v1/message".into()),
                body: Some(vec![1, 2, 3]),
                headers: vec!["X-Signal-Timestamp:0".into()],
                id: Some(7),
            }),
            response: None,
        };
        let bytes = message.encode_to_vec();
        assert_eq!(WebSocketMessage::decode(bytes.as_slice()).unwrap(), message);
    }

    #[test]
    fn envelope_defaults() {
        let envelope = Envelope::default();
        assert!(envelope.urgent(), "urgent defaults to true");
        assert_eq!(envelope.r#type(), textsecure::envelope::Type::Unknown);
    }

    #[test]
    fn group_roundtrip() {
        let group = signal::Group {
            version: 3,
            title: vec![1, 2],
            members: vec![signal::Member {
                user_id: vec![9; 65],
                role: signal::member::Role::Administrator as i32,
                joined_at_version: 1,
                ..Default::default()
            }],
            ..Default::default()
        };
        let bytes = group.encode_to_vec();
        assert_eq!(signal::Group::decode(bytes.as_slice()).unwrap(), group);
    }

    #[test]
    fn envelope_field_numbers() {
        // Field 21 (server_guid) with a two byte value.
        let envelope = Envelope {
            server_guid: Some(vec![0xAB, 0xCD]),
            ..Default::default()
        };
        assert_eq!(envelope.encode_to_vec(), vec![0xAA, 0x01, 0x02, 0xAB, 0xCD]);
    }
}
