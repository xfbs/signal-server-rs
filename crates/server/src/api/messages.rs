//! Sending messages (`/v1/messages`).
//!
//! A sender encrypts a message separately for every device of the recipient and
//! sends all copies in one request. The server checks that the copies cover
//! exactly the recipient's current devices, stores one envelope per device and
//! wakes up connected devices.
//!
//! Recipients can report messages as spam. The server only logs these
//! reports, since it has no spam handling for them to feed into.

use super::auth::{
    AuthenticatedDevice, UNIDENTIFIED_ACCESS_KEY, group_send_token, unidentified_access_allowed,
    verify_group_send_token,
};
use super::{ApiError, ApiResult, AppState, now_millis};
use crate::db::{Account, Device, NewMessage};
use crate::identifiers::{DeviceId, IdentityType, ServiceId};
use crate::limits::Limit;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use signal_proto::Message;
use signal_proto::textsecure::{Envelope, envelope};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// Largest accepted message content, in bytes.
pub const MAX_MESSAGE_SIZE: usize = 96 * 1024;

/// Largest accepted client timestamp, in milliseconds.
pub(super) const MAX_TIMESTAMP: u64 = 86_400_000 * 100_000_000;

/// Routes for sending messages.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/messages/{destination}", put(send))
        .route(
            "/v1/messages/report/{source}/{message_guid}",
            post(report_spam),
        )
}

/// Accepts a report that a message from `source` is spam, and logs it.
///
/// The optional body holds a token for the reference server's spam
/// filtering, which is ignored.
async fn report_spam(
    auth: AuthenticatedDevice,
    Path((source, message_guid)): Path<(Uuid, Uuid)>,
) -> StatusCode {
    tracing::info!(
        reporter = %auth.aci,
        %source,
        %message_guid,
        "message reported as spam"
    );
    StatusCode::ACCEPTED
}

#[derive(Debug, Default, Deserialize)]
struct SendQuery {
    #[serde(default)]
    story: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct IncomingMessageList {
    pub messages: Vec<IncomingMessage>,
    #[serde(default)]
    pub online: bool,
    pub urgent: Option<bool>,
    #[serde(default)]
    pub timestamp: u64,
}

/// One copy of a message, encrypted for one device.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct IncomingMessage {
    #[serde(rename = "type")]
    pub kind: i32,
    pub destination_device_id: u8,
    pub destination_registration_id: u32,
    #[serde(with = "crate::base64::bytes")]
    pub content: Vec<u8>,
}

impl IncomingMessageList {
    /// Checks the request the way the reference server's validators do.
    fn validate(&self) -> ApiResult<()> {
        if self.messages.is_empty() || self.timestamp > MAX_TIMESTAMP {
            return Err(ApiError::unprocessable());
        }
        validate_messages(&self.messages)
    }

    /// The registration ID each message was encrypted for, by device.
    pub fn registration_ids(&self) -> BTreeMap<u8, u32> {
        self.messages
            .iter()
            .map(|message| {
                (
                    message.destination_device_id,
                    message.destination_registration_id,
                )
            })
            .collect()
    }
}

/// Checks the copies of a message: each has a valid type and content, and
/// goes to a different device.
pub(super) fn validate_messages(messages: &[IncomingMessage]) -> ApiResult<()> {
    let mut device_ids = BTreeSet::new();
    let valid = messages.iter().all(|message| {
        let kind_valid = envelope::Type::try_from(message.kind)
            .is_ok_and(|kind| kind != envelope::Type::ServerDeliveryReceipt);
        kind_valid
            && !message.content.is_empty()
            && device_ids.insert(message.destination_device_id)
    });
    if !valid {
        return Err(ApiError::unprocessable());
    }
    if messages
        .iter()
        .any(|message| message.content.len() > MAX_MESSAGE_SIZE)
    {
        return Err(ApiError::status(StatusCode::PAYLOAD_TOO_LARGE));
    }
    Ok(())
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SendMessageResponse {
    needs_sync: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MismatchedDevicesResponse {
    pub missing_devices: BTreeSet<u8>,
    pub extra_devices: BTreeSet<u8>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StaleDevicesResponse {
    pub stale_devices: BTreeSet<u8>,
}

/// Device IDs that do not match the recipient's current devices.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct MismatchedDevices {
    pub missing: BTreeSet<u8>,
    pub extra: BTreeSet<u8>,
    pub stale: BTreeSet<u8>,
}

impl MismatchedDevices {
    /// Compares the devices a message was encrypted for with the account's
    /// devices, leaving out `excluded`, the sending device of a sync message.
    pub fn find(
        devices: &[Device],
        kind: IdentityType,
        registration_ids: &BTreeMap<u8, u32>,
        excluded: Option<DeviceId>,
    ) -> Self {
        let current: BTreeMap<u8, &Device> = devices
            .iter()
            .filter(|device| Some(device.device_id) != excluded)
            .map(|device| (device.device_id.get(), device))
            .collect();
        let missing = current
            .keys()
            .filter(|id| !registration_ids.contains_key(id))
            .copied()
            .collect();
        let extra = registration_ids
            .keys()
            .filter(|id| !current.contains_key(id))
            .copied()
            .collect();
        let stale = registration_ids
            .iter()
            .filter(|(id, registration_id)| {
                current.get(id).is_some_and(|device| {
                    let expected = match kind {
                        IdentityType::Aci => device.settings.registration_id,
                        IdentityType::Pni => device.settings.pni_registration_id,
                    };
                    expected != **registration_id
                })
            })
            .map(|(id, _)| *id)
            .collect();
        Self {
            missing,
            extra,
            stale,
        }
    }

    pub fn into_error(self) -> Option<ApiError> {
        if !self.stale.is_empty() {
            Some(ApiError::with_body(
                StatusCode::GONE,
                StaleDevicesResponse {
                    stale_devices: self.stale,
                },
            ))
        } else if !self.missing.is_empty() || !self.extra.is_empty() {
            Some(ApiError::with_body(
                StatusCode::CONFLICT,
                MismatchedDevicesResponse {
                    missing_devices: self.missing,
                    extra_devices: self.extra,
                },
            ))
        } else {
            None
        }
    }
}

/// Encodes a service ID in the compact binary form used in envelopes: 16 bytes
/// for an ACI, and a 0x01 prefix followed by 16 bytes for a PNI.
pub fn service_id_bytes(id: ServiceId) -> Vec<u8> {
    match id.kind {
        IdentityType::Aci => id.uuid.as_bytes().to_vec(),
        IdentityType::Pni => {
            let mut bytes = vec![0x01];
            bytes.extend_from_slice(id.uuid.as_bytes());
            bytes
        }
    }
}

/// Who is sending a message, as far as the envelope tells the recipient.
#[derive(Debug, Clone, Copy)]
pub(super) enum Sender {
    /// The sender is identified by its ACI and device.
    Identified(AuthenticatedDevice),
    /// Sealed sender or story: the server does not record the sender.
    Hidden,
}

async fn send(
    State(state): State<AppState>,
    auth: Option<AuthenticatedDevice>,
    headers: HeaderMap,
    Path(destination): Path<String>,
    Query(query): Query<SendQuery>,
    Json(request): Json<IncomingMessageList>,
) -> ApiResult<Json<SendMessageResponse>> {
    let destination_id: ServiceId = destination.parse().map_err(|_| ApiError::bad_request())?;
    let access_key = headers
        .get(UNIDENTIFIED_ACCESS_KEY)
        .and_then(|value| value.to_str().ok());
    let token = group_send_token(&headers)?;
    if token.is_some() && (auth.is_some() || access_key.is_some() || query.story) {
        return Err(ApiError::bad_request());
    }
    request.validate()?;

    let destination = state.db.account_by_service_id(destination_id).await?;
    let (destination, sender, excluded, needs_sync) = if query.story {
        // Stories to unknown accounts are silently dropped.
        let Some(destination) = destination else {
            return Ok(Json(SendMessageResponse { needs_sync: false }));
        };
        (destination, Sender::Hidden, None, false)
    } else if let Some(auth) = auth {
        let own = state
            .db
            .account(auth.aci)
            .await?
            .ok_or_else(ApiError::unauthorized)?;
        if own.aci == destination_id.uuid || own.pni == destination_id.uuid {
            // A sync message to the sender's own other devices.
            if destination_id.kind == IdentityType::Pni {
                return Err(ApiError::forbidden());
            }
            (own, Sender::Identified(auth), Some(auth.device_id), false)
        } else {
            let destination = destination.ok_or_else(ApiError::not_found)?;
            let needs_sync = state.db.devices(auth.aci).await?.len() > 1;
            (destination, Sender::Identified(auth), None, needs_sync)
        }
    } else if let Some(token) = token {
        verify_group_send_token(&state, &token, [destination_id])?;
        let destination = destination.ok_or_else(ApiError::not_found)?;
        (destination, Sender::Hidden, None, false)
    } else {
        let key = access_key.ok_or_else(ApiError::unauthorized)?;
        let destination = destination.ok_or_else(ApiError::unauthorized)?;
        if !unidentified_access_allowed(&destination, destination_id.kind, key) {
            return Err(ApiError::unauthorized());
        }
        (destination, Sender::Hidden, None, false)
    };

    match sender {
        Sender::Identified(auth) => {
            state.limit(
                Limit::Messages,
                format!("{}__{}", auth.aci, destination.aci),
            )?;
        }
        Sender::Hidden if query.story => state.limit(Limit::Stories, destination.aci)?,
        Sender::Hidden => {}
    }

    let devices = state.db.devices(destination.aci).await?;
    let registration_ids = request.registration_ids();
    if let Some(error) =
        MismatchedDevices::find(&devices, destination_id.kind, &registration_ids, excluded)
            .into_error()
    {
        return Err(error);
    }

    store_and_notify(
        &state,
        &destination,
        destination_id,
        sender,
        query.story,
        &request,
        None,
    )
    .await?;
    Ok(Json(SendMessageResponse { needs_sync }))
}

/// Builds one envelope per destination device, stores them and wakes up the
/// destination's connected devices.
///
/// `updated_pni` tells the account's own devices about a new PNI after a
/// number change.
pub(super) async fn store_and_notify(
    state: &AppState,
    destination: &Account,
    destination_id: ServiceId,
    sender: Sender,
    story: bool,
    request: &IncomingMessageList,
    updated_pni: Option<Uuid>,
) -> anyhow::Result<()> {
    let now = now_millis();
    let client_timestamp = if request.timestamp == 0 {
        u64::try_from(now)?
    } else {
        request.timestamp
    };
    let mut messages = Vec::new();
    for message in &request.messages {
        let Some(device_id) = DeviceId::new(message.destination_device_id) else {
            continue;
        };
        // Online-only messages are dropped for devices that are not connected.
        if request.online && !state.hub.is_connected(destination.aci, device_id) {
            continue;
        }
        let guid = Uuid::new_v4();
        let (source_service_id, source_device) = match sender {
            Sender::Identified(auth) => (
                Some(service_id_bytes(ServiceId::aci(auth.aci))),
                Some(u32::from(auth.device_id.get())),
            ),
            Sender::Hidden => (None, None),
        };
        let envelope = Envelope {
            r#type: Some(message.kind),
            source_device,
            client_timestamp: Some(client_timestamp),
            content: Some(message.content.clone()),
            server_timestamp: Some(u64::try_from(now)?),
            ephemeral: Some(request.online),
            urgent: Some(request.urgent.unwrap_or(true)),
            story: story.then_some(true),
            source_service_id,
            destination_service_id: Some(service_id_bytes(destination_id)),
            server_guid: Some(guid.as_bytes().to_vec()),
            updated_pni: updated_pni.map(|pni| pni.as_bytes().to_vec()),
            ..Default::default()
        };
        messages.push(NewMessage {
            aci: destination.aci,
            device_id,
            guid,
            server_timestamp: now,
            envelope: envelope.encode_to_vec(),
        });
    }
    state.db.insert_messages(&messages).await?;
    for message in &messages {
        state.hub.notify(destination.aci, message.device_id);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::auth::GROUP_SEND_TOKEN;
    use super::super::test_util::{TestAccount, TestServer};
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use serde_json::{Value, json};

    #[tokio::test]
    async fn spam_reports_are_accepted() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let uri = format!("/v1/messages/report/{}/{}", Uuid::new_v4(), Uuid::new_v4());
        let token = json!({"token": crate::base64::encode(b"token")});
        for body in [Some(token), None] {
            let (status, _) = server
                .json(Method::POST, &uri, Some(&account.auth), body)
                .await;
            assert_eq!(status, StatusCode::ACCEPTED);
        }

        let (status, _) = server.json(Method::POST, &uri, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let uri = format!("/v1/messages/report/someone/{}", Uuid::new_v4());
        let (status, _) = server
            .json(Method::POST, &uri, Some(&account.auth), None)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    fn message(device_id: u8, registration_id: u32) -> Value {
        json!({
            "type": 1,
            "destinationDeviceId": device_id,
            "destinationRegistrationId": registration_id,
            "content": crate::base64::encode(b"ciphertext"),
        })
    }

    fn body(messages: Vec<Value>) -> Value {
        json!({"messages": messages, "timestamp": 1234, "online": false, "urgent": true})
    }

    async fn send(
        server: &TestServer,
        destination: &str,
        auth: Option<&str>,
        access_key: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut headers = Vec::new();
        if let Some(auth) = auth {
            headers.push(("authorization", auth));
        }
        if let Some(key) = access_key {
            headers.push((UNIDENTIFIED_ACCESS_KEY, key));
        }
        send_with_headers(
            server,
            &format!("/v1/messages/{destination}"),
            &headers,
            body,
        )
        .await
    }

    async fn send_with_headers(
        server: &TestServer,
        path: &str,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::put(path).header("content-type", "application/json");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let (status, body) = server
            .send(request.body(Body::from(body.to_string())).unwrap())
            .await;
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn stored_envelopes(server: &TestServer, account: &TestAccount) -> Vec<Envelope> {
        let aci = account.aci.parse().unwrap();
        server
            .state
            .db
            .pending_messages(aci, DeviceId::PRIMARY, 0, 100)
            .await
            .unwrap()
            .into_iter()
            .map(|message| Envelope::decode(message.envelope.as_slice()).unwrap())
            .collect()
    }

    async fn two_accounts() -> (TestServer, TestAccount, TestAccount) {
        let server = TestServer::new().await;
        let alice = server.register_account("+14155550100").await;
        let bob = server.register_account("+14155550101").await;
        (server, alice, bob)
    }

    #[tokio::test]
    async fn identified_message_is_stored() {
        let (server, alice, bob) = two_accounts().await;
        let (status, response) = send(
            &server,
            &bob.aci,
            Some(&alice.auth),
            None,
            body(vec![message(1, 1)]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(response, json!({"needsSync": false}));

        let envelopes = stored_envelopes(&server, &bob).await;
        assert_eq!(envelopes.len(), 1);
        let envelope = &envelopes[0];
        let alice_aci: Uuid = alice.aci.parse().unwrap();
        let bob_aci: Uuid = bob.aci.parse().unwrap();
        assert_eq!(envelope.r#type(), envelope::Type::Ciphertext);
        assert_eq!(envelope.source_service_id(), alice_aci.as_bytes());
        assert_eq!(envelope.source_device(), 1);
        assert_eq!(envelope.destination_service_id(), bob_aci.as_bytes());
        assert_eq!(envelope.content(), b"ciphertext");
        assert_eq!(envelope.client_timestamp(), 1234);
        assert!(envelope.server_timestamp() > 0);
        assert_eq!(envelope.server_guid().len(), 16);
        assert!(envelope.urgent());
        assert_eq!(envelope.story, None);
    }

    #[tokio::test]
    async fn message_to_pni_uses_pni_registration_id() {
        let (server, alice, bob) = two_accounts().await;
        let destination = format!("PNI:{}", bob.pni);
        let (status, response) = send(
            &server,
            &destination,
            Some(&alice.auth),
            None,
            body(vec![message(1, 1)]),
        )
        .await;
        assert_eq!(status, StatusCode::GONE);
        assert_eq!(response, json!({"staleDevices": [1]}));

        let (status, _) = send(
            &server,
            &destination,
            Some(&alice.auth),
            None,
            body(vec![message(1, 2)]),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let envelope = &stored_envelopes(&server, &bob).await[0];
        let pni: Uuid = bob.pni.parse().unwrap();
        assert_eq!(envelope.destination_service_id()[0], 0x01);
        assert_eq!(&envelope.destination_service_id()[1..], pni.as_bytes());
    }

    #[tokio::test]
    async fn identified_messages_are_rate_limited_per_recipient() {
        let (mut server, alice, bob) = two_accounts().await;
        server.limit_to(crate::limits::Limit::Messages, 1);
        let carol = server.register_account("+14155550102").await;
        let send_to = |aci: String| {
            let server = &server;
            let auth = alice.auth.clone();
            async move { send(server, &aci, Some(&auth), None, body(vec![message(1, 1)])).await }
        };
        assert_eq!(send_to(bob.aci.clone()).await.0, StatusCode::OK);
        assert_eq!(
            send_to(bob.aci.clone()).await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(send_to(carol.aci.clone()).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn mismatched_devices() {
        let (server, alice, bob) = two_accounts().await;
        let (status, response) = send(
            &server,
            &bob.aci,
            Some(&alice.auth),
            None,
            body(vec![message(2, 1)]),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            response,
            json!({"missingDevices": [1], "extraDevices": [2]})
        );
        let (status, _) = send(
            &server,
            &bob.aci,
            Some(&alice.auth),
            None,
            body(vec![message(1, 1), message(3, 1)]),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(stored_envelopes(&server, &bob).await.is_empty());
    }

    #[tokio::test]
    async fn sealed_sender_message() {
        let (server, _alice, bob) = two_accounts().await;
        let key = crate::base64::encode([7u8; 16]);
        let wrong = crate::base64::encode([8u8; 16]);
        let mut sealed = body(vec![message(1, 1)]);
        sealed["messages"][0]["type"] = json!(6);

        assert_eq!(
            send(&server, &bob.aci, None, None, sealed.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send(&server, &bob.aci, None, Some(&wrong), sealed.clone())
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        let unknown = Uuid::new_v4().to_string();
        assert_eq!(
            send(&server, &unknown, None, Some(&key), sealed.clone())
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        let (status, _) = send(&server, &bob.aci, None, Some(&key), sealed).await;
        assert_eq!(status, StatusCode::OK);

        let envelope = &stored_envelopes(&server, &bob).await[0];
        assert_eq!(envelope.r#type(), envelope::Type::UnidentifiedSender);
        assert_eq!(envelope.source_service_id, None);
        assert_eq!(envelope.source_device, None);
    }

    #[tokio::test]
    async fn group_send_token_message() {
        let (server, alice, bob) = two_accounts().await;
        let alice_id = ServiceId::aci(alice.aci.parse().unwrap());
        let bob_id = ServiceId::aci(bob.aci.parse().unwrap());
        let mut sealed = body(vec![message(1, 1)]);
        sealed["messages"][0]["type"] = json!(6);
        let token = server.group_send_token(&[alice_id, bob_id], &[bob_id]);
        let header = [(GROUP_SEND_TOKEN, token.as_str())];
        let bob_path = format!("/v1/messages/{}", bob.aci);

        let (status, _) = send_with_headers(&server, &bob_path, &header, sealed.clone()).await;
        assert_eq!(status, StatusCode::OK);
        let envelope = &stored_envelopes(&server, &bob).await[0];
        assert_eq!(envelope.r#type(), envelope::Type::UnidentifiedSender);
        assert_eq!(envelope.source_service_id, None);

        let alice_path = format!("/v1/messages/{}", alice.aci);
        let (status, _) = send_with_headers(&server, &alice_path, &header, sealed.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // A valid token for an unknown account reveals that it does not exist.
        let unknown = ServiceId::aci(Uuid::new_v4());
        let token = server.group_send_token(&[bob_id, unknown], &[unknown]);
        let header = [(GROUP_SEND_TOKEN, token.as_str())];
        let path = format!("/v1/messages/{unknown}");
        let (status, _) = send_with_headers(&server, &path, &header, sealed.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let header = [(GROUP_SEND_TOKEN, "AAAA")];
        let (status, _) = send_with_headers(&server, &bob_path, &header, sealed.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let token = server.group_send_token(&[alice_id, bob_id], &[bob_id]);
        let header = [(GROUP_SEND_TOKEN, token.as_str())];
        let story = format!("{bob_path}?story=true");
        let (status, _) = send_with_headers(&server, &story, &header, sealed.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let header = [
            (GROUP_SEND_TOKEN, token.as_str()),
            ("authorization", alice.auth.as_str()),
        ];
        let (status, _) = send_with_headers(&server, &bob_path, &header, sealed).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn sync_message_rules() {
        let (server, alice, _bob) = two_accounts().await;
        let own_pni = format!("PNI:{}", alice.pni);
        let (status, _) = send(
            &server,
            &own_pni,
            Some(&alice.auth),
            None,
            body(vec![message(1, 1)]),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // The sending device is excluded from the device check, so a sync message
        // to an account with one device names an extra device.
        let (status, response) = send(
            &server,
            &alice.aci,
            Some(&alice.auth),
            None,
            body(vec![message(1, 1)]),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(response, json!({"missingDevices": [], "extraDevices": [1]}));
    }

    #[tokio::test]
    async fn unknown_destination() {
        let (server, alice, _bob) = two_accounts().await;
        let unknown = Uuid::new_v4().to_string();
        let (status, _) = send(
            &server,
            &unknown,
            Some(&alice.auth),
            None,
            body(vec![message(1, 1)]),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let story = format!("{unknown}?story=true");
        let (status, response) = send(&server, &story, None, None, body(vec![message(1, 1)])).await;
        assert_eq!(
            (status, response),
            (StatusCode::OK, json!({"needsSync": false}))
        );
    }

    #[tokio::test]
    async fn story_message() {
        let (server, _alice, bob) = two_accounts().await;
        let path = format!("{}?story=true", bob.aci);
        let (status, _) = send(&server, &path, None, None, body(vec![message(1, 1)])).await;
        assert_eq!(status, StatusCode::OK);
        let envelope = &stored_envelopes(&server, &bob).await[0];
        assert_eq!(envelope.story, Some(true));
        assert_eq!(envelope.source_service_id, None);
    }

    #[tokio::test]
    async fn online_messages_need_a_connection() {
        let (server, alice, bob) = two_accounts().await;
        let mut online = body(vec![message(1, 1)]);
        online["online"] = json!(true);
        let (status, _) = send(&server, &bob.aci, Some(&alice.auth), None, online.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(stored_envelopes(&server, &bob).await.is_empty());

        let bob_aci = bob.aci.parse().unwrap();
        let mut presence = server.state.hub.connect(bob_aci, DeviceId::PRIMARY);
        send(&server, &bob.aci, Some(&alice.auth), None, online).await;
        let envelopes = stored_envelopes(&server, &bob).await;
        assert_eq!(envelopes.len(), 1);
        assert!(envelopes[0].ephemeral());
        assert_eq!(
            presence.events.try_recv(),
            Ok(crate::delivery::Event::NewMessages)
        );
    }

    #[tokio::test]
    async fn validation() {
        let (server, alice, bob) = two_accounts().await;
        let send_body = async |body: Value| {
            send(&server, &bob.aci, Some(&alice.auth), None, body)
                .await
                .0
        };

        assert_eq!(
            send_body(body(vec![])).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let mut receipt = message(1, 1);
        receipt["type"] = json!(5);
        assert_eq!(
            send_body(body(vec![receipt])).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            send_body(body(vec![message(1, 1), message(1, 1)])).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let mut large = message(1, 1);
        large["content"] = json!(crate::base64::encode(vec![0u8; MAX_MESSAGE_SIZE + 1]));
        assert_eq!(
            send_body(body(vec![large])).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    #[test]
    fn pni_service_id_bytes() {
        let uuid = Uuid::new_v4();
        assert_eq!(service_id_bytes(ServiceId::aci(uuid)), uuid.as_bytes());
        let pni = service_id_bytes(ServiceId::pni(uuid));
        assert_eq!(pni.len(), 17);
        assert_eq!(pni[0], 1);
    }
}
