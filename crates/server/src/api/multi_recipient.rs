//! Sending one sealed sender message to many recipients
//! (`/v1/messages/multi_recipient`).
//!
//! Clients send group messages in libsignal's sealed sender v2 format: the
//! message is encrypted once, and only a small key is encrypted separately for
//! each recipient. The server checks that the sender covered exactly the
//! current devices of every recipient, then gives each recipient its own copy
//! without learning who sent it. Instead of credentials, the request carries a
//! group send token for its recipients, unless it is a story.

use super::auth::{group_send_token, verify_group_send_token};
use super::messages::{
    MAX_MESSAGE_SIZE, MAX_TIMESTAMP, MismatchedDevices, MismatchedDevicesResponse,
    StaleDevicesResponse, service_id_bytes,
};
use super::{ApiError, ApiResult, AppState, now_millis};
use crate::db::{Account, NewMessage};
use crate::identifiers::{DeviceId, ServiceId};
use crate::limits::Limit;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::put;
use axum::{Json, Router};
use libsignal_protocol::{SealedSenderV2SentMessage, SealedSenderV2SentMessageRecipient};
use serde::{Deserialize, Serialize};
use signal_proto::Message;
use signal_proto::textsecure::{Envelope, envelope};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// Content type of a sealed sender v2 message body.
pub const CONTENT_TYPE: &str = "application/vnd.signal-messenger.mrm";

/// Largest number of recipients the request body is sized for.
const MAX_RECIPIENTS: usize = 5000;

/// Largest accepted request body, in bytes.
const MAX_BODY_SIZE: usize = 32 + 256 * 1024 + MAX_RECIPIENTS * 100;

/// Routes for sending multi-recipient messages.
pub fn router() -> Router<AppState> {
    Router::new().route("/v1/messages/multi_recipient", put(send))
}

#[derive(Debug, Deserialize)]
struct MultiRecipientQuery {
    #[serde(default)]
    online: bool,
    #[serde(default)]
    ts: i64,
    #[serde(default = "default_urgent")]
    urgent: bool,
    #[serde(default)]
    story: bool,
}

fn default_urgent() -> bool {
    true
}

#[derive(Debug, Default, Serialize)]
struct MultiRecipientResponse {
    /// Recipients that have no account.
    uuids404: Vec<ServiceId>,
}

/// Device problems of one recipient, as listed in 409 and 410 responses.
#[derive(Debug, Serialize)]
struct AccountDevices<T> {
    uuid: ServiceId,
    devices: T,
}

/// A recipient that receives the message, with its account.
struct Delivery<'a, 'm> {
    id: ServiceId,
    recipient: &'a SealedSenderV2SentMessageRecipient<'m>,
    account: Account,
}

async fn send(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<MultiRecipientQuery>,
    body: Bytes,
) -> ApiResult<Json<MultiRecipientResponse>> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if content_type != Some(CONTENT_TYPE) {
        return Err(ApiError::status(StatusCode::UNSUPPORTED_MEDIA_TYPE));
    }
    if !(0..=MAX_TIMESTAMP as i64).contains(&query.ts) {
        return Err(ApiError::bad_request());
    }
    if body.len() > MAX_BODY_SIZE {
        return Err(ApiError::status(StatusCode::PAYLOAD_TOO_LARGE));
    }
    let message = SealedSenderV2SentMessage::parse(&body).map_err(|_| ApiError::bad_request())?;

    // Recipients without devices were excluded by the sender and get nothing.
    let recipients: Vec<(ServiceId, &SealedSenderV2SentMessageRecipient)> = message
        .recipients
        .iter()
        .filter(|(_, recipient)| !recipient.devices.is_empty())
        .map(|(id, recipient)| (ServiceId::from(*id), recipient))
        .collect();
    if recipients.is_empty() || recipients.iter().any(|(_, r)| has_duplicate_devices(r)) {
        return Err(ApiError::bad_request());
    }

    let token = group_send_token(&headers)?;
    match (query.story, token) {
        (true, Some(_)) => return Err(ApiError::bad_request()),
        (true, None) => {}
        (false, Some(token)) => {
            verify_group_send_token(&state, &token, recipients.iter().map(|(id, _)| *id))?;
        }
        (false, None) => return Err(ApiError::unauthorized()),
    }

    let size_of = |recipient| -> usize {
        message
            .received_message_parts_for_recipient(recipient)
            .as_ref()
            .iter()
            .map(|part| part.len())
            .sum()
    };
    if recipients
        .iter()
        .any(|(_, recipient)| size_of(recipient) > MAX_MESSAGE_SIZE)
    {
        return Err(ApiError::status(StatusCode::PAYLOAD_TOO_LARGE));
    }

    let mut deliveries = Vec::new();
    let mut unresolved = Vec::new();
    for (id, recipient) in recipients {
        match state.db.account_by_service_id(id).await? {
            Some(account) => deliveries.push(Delivery {
                id,
                recipient,
                account,
            }),
            None => unresolved.push(id),
        }
    }

    if query.story {
        for delivery in &deliveries {
            state.limit(Limit::Stories, delivery.account.aci)?;
        }
    }
    check_devices(&state, &deliveries).await?;
    store_and_notify(&state, &message, &deliveries, &query).await?;

    // Stories may name unknown recipients, which are silently skipped.
    if query.story {
        unresolved.clear();
    }
    Ok(Json(MultiRecipientResponse {
        uuids404: unresolved,
    }))
}

fn has_duplicate_devices(recipient: &SealedSenderV2SentMessageRecipient) -> bool {
    let mut seen = BTreeSet::new();
    !recipient
        .devices
        .iter()
        .all(|(device_id, _)| seen.insert(u8::from(*device_id)))
}

/// Checks the devices named for every recipient against its account.
///
/// Missing and extra devices of any recipient are reported first, with 409.
/// Otherwise, outdated registration IDs are reported with 410.
async fn check_devices(state: &AppState, deliveries: &[Delivery<'_, '_>]) -> ApiResult<()> {
    let mut mismatched = Vec::new();
    let mut stale = Vec::new();
    for delivery in deliveries {
        let devices = state.db.devices(delivery.account.aci).await?;
        let registration_ids: BTreeMap<u8, u32> = delivery
            .recipient
            .devices
            .iter()
            .map(|(device_id, registration_id)| (u8::from(*device_id), u32::from(*registration_id)))
            .collect();
        let found = MismatchedDevices::find(&devices, delivery.id.kind, &registration_ids, None);
        if !found.missing.is_empty() || !found.extra.is_empty() {
            mismatched.push(AccountDevices {
                uuid: delivery.id,
                devices: MismatchedDevicesResponse {
                    missing_devices: found.missing,
                    extra_devices: found.extra,
                },
            });
        }
        if !found.stale.is_empty() {
            stale.push(AccountDevices {
                uuid: delivery.id,
                devices: StaleDevicesResponse {
                    stale_devices: found.stale,
                },
            });
        }
    }
    if !mismatched.is_empty() {
        return Err(ApiError::with_body(StatusCode::CONFLICT, mismatched));
    }
    if !stale.is_empty() {
        return Err(ApiError::with_body(StatusCode::GONE, stale));
    }
    Ok(())
}

/// Stores one envelope per recipient device and wakes up connected devices.
async fn store_and_notify(
    state: &AppState,
    message: &SealedSenderV2SentMessage<'_>,
    deliveries: &[Delivery<'_, '_>],
    query: &MultiRecipientQuery,
) -> anyhow::Result<()> {
    let now = now_millis();
    let client_timestamp = if query.ts == 0 { now } else { query.ts };
    let mut messages = Vec::new();
    for delivery in deliveries {
        let content = message
            .received_message_parts_for_recipient(delivery.recipient)
            .as_ref()
            .concat();
        for (device_id, _) in &delivery.recipient.devices {
            let Some(device_id) = DeviceId::new(u8::from(*device_id)) else {
                continue;
            };
            // Online-only messages are dropped for devices that are not connected.
            if query.online && !state.hub.is_connected(delivery.account.aci, device_id) {
                continue;
            }
            let guid = Uuid::new_v4();
            let envelope = Envelope {
                r#type: Some(envelope::Type::UnidentifiedSender.into()),
                client_timestamp: Some(u64::try_from(client_timestamp)?),
                content: Some(content.clone()),
                server_timestamp: Some(u64::try_from(now)?),
                ephemeral: Some(query.online),
                urgent: Some(query.urgent),
                story: query.story.then_some(true),
                destination_service_id: Some(service_id_bytes(delivery.id)),
                server_guid: Some(guid.as_bytes().to_vec()),
                ..Default::default()
            };
            messages.push(NewMessage {
                aci: delivery.account.aci,
                device_id,
                guid,
                server_timestamp: now,
                envelope: envelope.encode_to_vec(),
            });
        }
    }
    state.db.insert_messages(&messages).await?;
    for message in &messages {
        state.hub.notify(message.aci, message.device_id);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::auth::GROUP_SEND_TOKEN;
    use super::super::test_util::{TestAccount, TestServer};
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use serde_json::{Value, json};

    /// Shared bytes of every test message: an ephemeral key and the payload.
    const SHARED: [u8; 40] = [0xee; 40];

    /// Builds a sealed sender v2 message for the given recipients and their
    /// devices with registration IDs. The per-recipient key material is filled
    /// with the first byte of the recipient's UUID.
    fn sent_message(recipients: &[(ServiceId, &[(u8, u16)])]) -> Vec<u8> {
        let mut out = vec![0x23, u8::try_from(recipients.len()).unwrap()];
        for (id, devices) in recipients {
            let binary = libsignal_protocol::ServiceId::from(*id).service_id_fixed_width_binary();
            out.extend_from_slice(&binary);
            if devices.is_empty() {
                out.push(0);
                continue;
            }
            for (index, (device_id, registration_id)) in devices.iter().enumerate() {
                let more = if index + 1 < devices.len() { 0x8000 } else { 0 };
                out.push(*device_id);
                out.extend_from_slice(&(registration_id | more).to_be_bytes());
            }
            out.extend_from_slice(&[id.uuid.as_bytes()[0]; 48]);
        }
        out.extend_from_slice(&SHARED);
        out
    }

    /// The payload a recipient receives for a message built by `sent_message`.
    fn received_message(id: ServiceId) -> Vec<u8> {
        let mut out = vec![0x22];
        out.extend_from_slice(&[id.uuid.as_bytes()[0]; 48]);
        out.extend_from_slice(&SHARED);
        out
    }

    async fn send(
        server: &TestServer,
        query: &str,
        token: Option<&str>,
        body: Vec<u8>,
    ) -> (StatusCode, Value) {
        let mut request = Request::put(format!("/v1/messages/multi_recipient{query}"))
            .header("content-type", CONTENT_TYPE);
        if let Some(token) = token {
            request = request.header(GROUP_SEND_TOKEN, token);
        }
        let (status, body) = server.send(request.body(Body::from(body)).unwrap()).await;
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    fn aci(account: &TestAccount) -> ServiceId {
        ServiceId::aci(account.aci.parse().unwrap())
    }

    async fn setup() -> (TestServer, ServiceId, ServiceId) {
        let server = TestServer::new().await;
        let alice = server.register_account("+14155550100").await;
        let bob = server.register_account("+14155550101").await;
        (server, aci(&alice), aci(&bob))
    }

    async fn account_envelopes(server: &TestServer, id: ServiceId) -> Vec<Envelope> {
        server
            .state
            .db
            .pending_messages(id.uuid, DeviceId::PRIMARY, 0, 100)
            .await
            .unwrap()
            .into_iter()
            .map(|message| Envelope::decode(message.envelope.as_slice()).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn delivers_to_every_recipient() {
        let (server, alice, bob) = setup().await;
        let body = sent_message(&[(alice, &[(1, 1)]), (bob, &[(1, 1)])]);
        let token = server.group_send_token(&[alice, bob], &[alice, bob]);
        let (status, response) = send(&server, "?ts=1234", Some(&token), body).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(response, json!({"uuids404": []}));

        for id in [alice, bob] {
            let envelopes = account_envelopes(&server, id).await;
            assert_eq!(envelopes.len(), 1);
            let envelope = &envelopes[0];
            assert_eq!(envelope.r#type(), envelope::Type::UnidentifiedSender);
            assert_eq!(envelope.content(), received_message(id));
            assert_eq!(envelope.client_timestamp(), 1234);
            assert_eq!(envelope.destination_service_id(), service_id_bytes(id));
            assert_eq!(envelope.source_service_id, None);
            assert!(envelope.urgent());
            assert!(!envelope.story());
            assert!(!envelope.ephemeral());
        }
    }

    #[tokio::test]
    async fn excluded_and_unknown_recipients() {
        let (server, alice, bob) = setup().await;
        let unknown = ServiceId::aci(Uuid::new_v4());
        let body = sent_message(&[(alice, &[]), (bob, &[(1, 1)]), (unknown, &[(1, 5)])]);
        let token = server.group_send_token(&[alice, bob, unknown], &[bob, unknown]);
        let (status, response) = send(&server, "", Some(&token), body).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(response, json!({"uuids404": [unknown]}));
        assert!(account_envelopes(&server, alice).await.is_empty());
        assert_eq!(account_envelopes(&server, bob).await.len(), 1);

        // A message for excluded recipients only has nobody to go to.
        let body = sent_message(&[(alice, &[])]);
        let (status, _) = send(&server, "", Some(&token), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn requires_matching_token() {
        let (server, alice, bob) = setup().await;
        let body = sent_message(&[(alice, &[(1, 1)]), (bob, &[(1, 1)])]);
        assert_eq!(
            send(&server, "", None, body.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
        let partial = server.group_send_token(&[alice, bob], &[bob]);
        assert_eq!(
            send(&server, "", Some(&partial), body.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send(&server, "", Some("AAAA"), body).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert!(account_envelopes(&server, bob).await.is_empty());
    }

    #[tokio::test]
    async fn stories_need_no_token() {
        let (server, alice, bob) = setup().await;
        let unknown = ServiceId::aci(Uuid::new_v4());
        let body = sent_message(&[(bob, &[(1, 1)]), (unknown, &[(1, 1)])]);
        let (status, response) = send(&server, "?story=true", None, body.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(response, json!({"uuids404": []}));
        let envelopes = account_envelopes(&server, bob).await;
        assert!(envelopes[0].story());

        let token = server.group_send_token(&[alice, bob, unknown], &[bob, unknown]);
        let (status, _) = send(&server, "?story=true", Some(&token), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn reports_device_mismatches() {
        let (server, alice, bob) = setup().await;
        let token = server.group_send_token(&[alice, bob], &[alice, bob]);

        let body = sent_message(&[(alice, &[(1, 1), (2, 1)]), (bob, &[(1, 9)])]);
        let (status, response) = send(&server, "", Some(&token), body).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            response,
            json!([{"uuid": alice, "devices": {"missingDevices": [], "extraDevices": [2]}}])
        );

        let body = sent_message(&[(alice, &[(1, 1)]), (bob, &[(1, 9)])]);
        let (status, response) = send(&server, "", Some(&token), body).await;
        assert_eq!(status, StatusCode::GONE);
        assert_eq!(
            response,
            json!([{"uuid": bob, "devices": {"staleDevices": [1]}}])
        );
        assert!(account_envelopes(&server, alice).await.is_empty());
    }

    #[tokio::test]
    async fn rejects_malformed_requests() {
        let (server, alice, bob) = setup().await;
        let token = server.group_send_token(&[alice, bob], &[alice, bob]);
        let valid = sent_message(&[(alice, &[(1, 1)]), (bob, &[(1, 1)])]);

        let request = Request::put("/v1/messages/multi_recipient")
            .header("content-type", "application/json")
            .header(GROUP_SEND_TOKEN, &token)
            .body(Body::from(valid.clone()))
            .unwrap();
        assert_eq!(
            server.send(request).await.0,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );

        for query in ["?ts=-1", "?ts=8640000000000000001"] {
            let (status, _) = send(&server, query, Some(&token), valid.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        }
        for body in [
            Vec::new(),
            vec![0x11, 0x00],
            valid[..valid.len() - SHARED.len()].to_vec(),
            sent_message(&[(alice, &[(1, 1), (1, 1)]), (bob, &[(1, 1)])]),
        ] {
            let (status, _) = send(&server, "", Some(&token), body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        let valid_len = valid.len();
        let mut large = valid;
        // The shared bytes count toward every recipient's copy.
        large.resize(valid_len + MAX_MESSAGE_SIZE, 0);
        let (status, _) = send(&server, "", Some(&token), large).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }
}
