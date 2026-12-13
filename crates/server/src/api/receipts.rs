//! Server delivery receipts.
//!
//! When a device acknowledges a message from an identified sender, the server
//! tells the sender's devices that the message arrived. Clients show this as
//! the message being delivered. Sealed sender messages carry no sender, so
//! they get no receipt.

use super::AppState;
use super::messages::service_id_bytes;
use super::now_millis;
use crate::db::NewMessage;
use crate::identifiers::{DeviceId, IdentityType, ServiceId};
use signal_proto::Message;
use signal_proto::textsecure::{Envelope, envelope};
use uuid::Uuid;

/// A receipt for one delivered message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryReceipt {
    /// Account that received the message, as the sender addressed it.
    recipient: ServiceId,
    /// Device that acknowledged the message.
    recipient_device: DeviceId,
    /// Account that sent the message.
    sender: Uuid,
    /// Timestamp the sender gave the message, which identifies it.
    timestamp: u64,
}

impl DeliveryReceipt {
    /// Returns the receipt owed for a serialized envelope that `device`
    /// acknowledged, if any.
    ///
    /// Messages without a sender, receipts themselves and messages between
    /// devices of one account get no receipt.
    pub fn for_envelope(envelope: &[u8], device: DeviceId) -> Option<Self> {
        let envelope = Envelope::decode(envelope).ok()?;
        if envelope.r#type() == envelope::Type::ServerDeliveryReceipt {
            return None;
        }
        let sender = parse_service_id(envelope.source_service_id.as_deref()?)?;
        let recipient = parse_service_id(envelope.destination_service_id.as_deref()?)?;
        if sender.kind != IdentityType::Aci || sender == recipient {
            return None;
        }
        Some(Self {
            recipient,
            recipient_device: device,
            sender: sender.uuid,
            timestamp: envelope.client_timestamp?,
        })
    }

    /// Stores the receipt for every device of the sender and wakes up the
    /// connected ones. Does nothing if the sender no longer exists.
    pub async fn send(self, state: &AppState) -> anyhow::Result<()> {
        let devices = state.db.devices(self.sender).await?;
        let now = now_millis();
        let envelope = Envelope {
            r#type: Some(envelope::Type::ServerDeliveryReceipt as i32),
            source_service_id: Some(service_id_bytes(self.recipient)),
            source_device: Some(u32::from(self.recipient_device.get())),
            destination_service_id: Some(service_id_bytes(ServiceId::aci(self.sender))),
            client_timestamp: Some(self.timestamp),
            server_timestamp: Some(u64::try_from(now)?),
            urgent: Some(false),
            ..Default::default()
        };
        let messages: Vec<NewMessage> = devices
            .iter()
            .map(|device| {
                let guid = Uuid::new_v4();
                let envelope = Envelope {
                    server_guid: Some(guid.as_bytes().to_vec()),
                    ..envelope.clone()
                };
                NewMessage {
                    aci: self.sender,
                    device_id: device.device_id,
                    guid,
                    server_timestamp: now,
                    envelope: envelope.encode_to_vec(),
                }
            })
            .collect();
        state.db.insert_messages(&messages).await?;
        for message in &messages {
            state.hub.notify(self.sender, message.device_id);
        }
        Ok(())
    }
}

/// Parses a service ID in its binary form.
fn parse_service_id(bytes: &[u8]) -> Option<ServiceId> {
    libsignal_protocol::ServiceId::parse_from_service_id_binary(bytes).map(ServiceId::from)
}

#[cfg(test)]
mod tests {
    use super::super::test_util::TestServer;
    use super::*;

    const DEVICE: DeviceId = DeviceId::PRIMARY;

    fn envelope(
        source: Option<ServiceId>,
        destination: ServiceId,
        kind: envelope::Type,
    ) -> Vec<u8> {
        Envelope {
            r#type: Some(kind as i32),
            source_service_id: source.map(service_id_bytes),
            source_device: source.map(|_| 2),
            destination_service_id: Some(service_id_bytes(destination)),
            client_timestamp: Some(1234),
            ..Default::default()
        }
        .encode_to_vec()
    }

    #[test]
    fn identified_message_gets_receipt() {
        let sender = Uuid::new_v4();
        let recipient = ServiceId::pni(Uuid::new_v4());
        let bytes = envelope(
            Some(ServiceId::aci(sender)),
            recipient,
            envelope::Type::Ciphertext,
        );
        let receipt = DeliveryReceipt::for_envelope(&bytes, DEVICE).unwrap();
        assert_eq!(
            receipt,
            DeliveryReceipt {
                recipient,
                recipient_device: DEVICE,
                sender,
                timestamp: 1234,
            }
        );
    }

    #[test]
    fn some_messages_get_no_receipt() {
        let aci = ServiceId::aci(Uuid::new_v4());
        let other = ServiceId::aci(Uuid::new_v4());
        let cases = [
            envelope(None, aci, envelope::Type::UnidentifiedSender),
            envelope(Some(aci), aci, envelope::Type::Ciphertext),
            envelope(Some(other), aci, envelope::Type::ServerDeliveryReceipt),
            envelope(
                Some(ServiceId::pni(Uuid::new_v4())),
                aci,
                envelope::Type::Ciphertext,
            ),
            b"not an envelope".to_vec(),
        ];
        for bytes in cases {
            assert_eq!(DeliveryReceipt::for_envelope(&bytes, DEVICE), None);
        }
    }

    #[tokio::test]
    async fn receipt_is_stored_for_sender() {
        let server = TestServer::new().await;
        let sender: Uuid = server
            .register_account("+14155550100")
            .await
            .aci
            .parse()
            .unwrap();
        let recipient = ServiceId::aci(Uuid::new_v4());
        let receipt = DeliveryReceipt {
            recipient,
            recipient_device: DeviceId::new(3).unwrap(),
            sender,
            timestamp: 1234,
        };
        receipt.send(&server.state).await.unwrap();

        let stored = server
            .state
            .db
            .pending_messages(sender, DeviceId::PRIMARY, 0, 10)
            .await
            .unwrap();
        assert_eq!(stored.len(), 1);
        let envelope = Envelope::decode(stored[0].envelope.as_slice()).unwrap();
        assert_eq!(envelope.r#type(), envelope::Type::ServerDeliveryReceipt);
        assert_eq!(
            envelope.source_service_id,
            Some(service_id_bytes(recipient))
        );
        assert_eq!(envelope.source_device, Some(3));
        assert_eq!(
            envelope.destination_service_id,
            Some(service_id_bytes(ServiceId::aci(sender)))
        );
        assert_eq!(envelope.client_timestamp, Some(1234));
        assert_eq!(envelope.urgent, Some(false));
        assert_eq!(
            envelope.server_guid,
            Some(stored[0].guid.as_bytes().to_vec())
        );
    }

    #[tokio::test]
    async fn receipt_for_unknown_sender_is_dropped() {
        let server = TestServer::new().await;
        let sender = Uuid::new_v4();
        let receipt = DeliveryReceipt {
            recipient: ServiceId::aci(Uuid::new_v4()),
            recipient_device: DEVICE,
            sender,
            timestamp: 1,
        };
        receipt.send(&server.state).await.unwrap();
        let stored = server
            .state
            .db
            .pending_messages(sender, DEVICE, 0, 10)
            .await
            .unwrap();
        assert!(stored.is_empty());
    }
}
