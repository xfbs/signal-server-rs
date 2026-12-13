//! Changing phone numbers (`/v2/accounts/number`) and phone number
//! discoverability.
//!
//! The primary device proves that it owns the new number with a verified
//! session, and sends a new PNI identity key with fresh PNI pre-keys for every
//! device. Linked devices learn about the new identity through sync messages
//! that the primary device encrypts for them, which the server delivers once
//! the change is stored.

use super::entities::{
    AccountIdentityResponse, EcSignedPreKey, IdentityKeyJson, KemSignedPreKey,
    valid_registration_id,
};
use super::messages::{
    IncomingMessage, IncomingMessageList, MismatchedDevices, MismatchedDevicesResponse, Sender,
    store_and_notify, validate_messages,
};
use super::registration::verified_session;
use super::{ApiError, ApiResult, AppState, AuthenticatedDevice, now_millis};
use crate::capabilities::Capability;
use crate::db::{MismatchedDeviceIds, NumberChange, PniDeviceKeys};
use crate::identifiers::{DeviceId, IdentityType, PhoneNumber, ServiceId};
use crate::limits::Limit;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::put;
use axum::{Json, Router};
use serde::Deserialize;
use std::collections::BTreeMap;

/// Routes for changing the phone number.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v2/accounts/number", put(change_number))
        .route(
            "/v2/accounts/phone_number_discoverability",
            put(set_discoverability),
        )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangeNumberRequest {
    session_id: Option<String>,
    #[serde(default, with = "crate::base64::option")]
    recovery_password: Option<Vec<u8>>,
    number: String,
    #[serde(rename = "reglock")]
    registration_lock: Option<String>,
    pni_identity_key: IdentityKeyJson,
    device_messages: Vec<IncomingMessage>,
    device_pni_signed_prekeys: BTreeMap<u8, EcSignedPreKey>,
    device_pni_pq_last_resort_prekeys: BTreeMap<u8, KemSignedPreKey>,
    pni_registration_ids: BTreeMap<u8, u32>,
}

impl ChangeNumberRequest {
    /// Checks that there are keys, that registration IDs are in range and that
    /// the new identity key signed every pre-key.
    fn validate(&self) -> ApiResult<()> {
        let identity = &self.pni_identity_key.0;
        let valid = !self.device_pni_signed_prekeys.is_empty()
            && !self.device_pni_pq_last_resort_prekeys.is_empty()
            && !self.pni_registration_ids.is_empty()
            && self
                .pni_registration_ids
                .values()
                .all(|id| valid_registration_id(*id))
            && self
                .device_pni_signed_prekeys
                .values()
                .all(|key| key.is_valid(identity))
            && self
                .device_pni_pq_last_resort_prekeys
                .values()
                .all(|key| key.is_valid(identity));
        valid.then_some(()).ok_or_else(ApiError::unprocessable)
    }

    /// Combines the keys and registration IDs by device, if they name exactly
    /// the account's devices.
    fn device_keys(
        &self,
        devices: &[DeviceId],
    ) -> Result<BTreeMap<DeviceId, PniDeviceKeys>, MismatchedDeviceIds> {
        let device_ids: [Vec<u8>; 3] = [
            self.device_pni_signed_prekeys.keys().copied().collect(),
            self.device_pni_pq_last_resort_prekeys
                .keys()
                .copied()
                .collect(),
            self.pni_registration_ids.keys().copied().collect(),
        ];
        for ids in device_ids {
            if let Some(mismatch) = MismatchedDeviceIds::find(devices.iter().copied(), ids) {
                return Err(mismatch);
            }
        }
        Ok(devices
            .iter()
            .map(|device_id| {
                let id = device_id.get();
                let keys = PniDeviceKeys {
                    signed_pre_key: self.device_pni_signed_prekeys[&id].clone().into(),
                    kem_last_resort_key: self.device_pni_pq_last_resort_prekeys[&id].clone().into(),
                    registration_id: self.pni_registration_ids[&id],
                };
                (*device_id, keys)
            })
            .collect())
    }
}

fn mismatched(mismatch: MismatchedDeviceIds) -> ApiError {
    ApiError::with_body(
        StatusCode::CONFLICT,
        MismatchedDevicesResponse {
            missing_devices: mismatch.missing,
            extra_devices: mismatch.extra,
        },
    )
}

async fn change_number(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Json(mut request): Json<ChangeNumberRequest>,
) -> ApiResult<Json<AccountIdentityResponse>> {
    if !auth.device_id.is_primary() {
        return Err(ApiError::forbidden());
    }
    request.validate()?;
    let number: PhoneNumber = request
        .number
        .parse()
        .map_err(|_| ApiError::unprocessable())?;
    let account = state
        .db
        .account(auth.aci)
        .await?
        .ok_or_else(ApiError::unauthorized)?;

    // Moving to another number needs proof of owning it. Recovery passwords are
    // not stored, so they never match.
    let session = if account.number == number {
        None
    } else {
        state.limit(Limit::Registration, &number)?;
        let session_id = request.session_id.as_deref().filter(|id| !id.is_empty());
        let session = match (session_id, &request.recovery_password) {
            (Some(session_id), None) => verified_session(&state, session_id, &number).await?,
            (None, Some(_)) => return Err(ApiError::forbidden()),
            _ => return Err(ApiError::bad_request()),
        };
        // Another account with the number may be protected by a registration lock.
        if let Some(other) = state.db.account_by_number(&number).await? {
            let devices = state.db.devices(other.aci).await?;
            super::registration_lock::verify(
                &state,
                &other,
                &devices,
                request.registration_lock.as_deref(),
                now_millis(),
            )?;
        }
        Some(session)
    };

    let devices = state.db.devices(auth.aci).await?;
    validate_messages(&request.device_messages)?;
    let sync = IncomingMessageList {
        messages: std::mem::take(&mut request.device_messages),
        online: false,
        urgent: Some(true),
        timestamp: 0,
    };
    if !sync.messages.is_empty()
        && let Some(error) = MismatchedDevices::find(
            &devices,
            IdentityType::Aci,
            &sync.registration_ids(),
            Some(DeviceId::PRIMARY),
        )
        .into_error()
    {
        return Err(error);
    }
    let device_ids: Vec<DeviceId> = devices.iter().map(|device| device.device_id).collect();
    let device_keys = request.device_keys(&device_ids).map_err(mismatched)?;

    let displaced_avatars = match state.db.account_by_number(&number).await? {
        Some(other) if other.aci != auth.aci => state.db.profile_avatars(other.aci).await?,
        _ => Vec::new(),
    };
    let change = NumberChange {
        number,
        pni_identity_key: request.pni_identity_key.0.serialize().into_vec(),
        devices: device_keys,
    };
    let changed = state
        .db
        .change_number(auth.aci, &change)
        .await?
        .ok_or_else(ApiError::unauthorized)?
        .map_err(mismatched)?;
    if let Some(session) = session {
        state.db.delete_verification_session(&session.id).await?;
    }
    super::profiles::delete_avatars(&state, &displaced_avatars).await;
    if let Some(displaced) = changed.displaced {
        state.hub.disconnect_account(displaced);
        tracing::info!(aci = %displaced, "account displaced by number change");
    }

    let account = changed.account;
    if !sync.messages.is_empty() {
        store_and_notify(
            &state,
            &account,
            ServiceId::aci(account.aci),
            Sender::Identified(auth),
            false,
            &sync,
            Some(account.pni),
        )
        .await?;
    }
    let storage_capable = Capability::Storage.account_has(&devices);
    let username = state.db.username(auth.aci).await?;
    Ok(Json(
        AccountIdentityResponse::new(&account, storage_capable).with_username(username),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiscoverabilityRequest {
    discoverable_by_phone_number: bool,
}

async fn set_discoverability(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Json(request): Json<DiscoverabilityRequest>,
) -> ApiResult<StatusCode> {
    state
        .db
        .set_discoverable_by_phone_number(auth.aci, request.discoverable_by_phone_number)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::super::entities::tests::{signed_ec_key, signed_kem_key};
    use super::super::test_util::{TestAccount, TestServer};
    use axum::http::{Method, StatusCode};
    use libsignal_protocol::IdentityKeyPair;
    use serde_json::{Map, Value, json};

    const ALICE: &str = "+14155550100";
    const BOB: &str = "+14155550101";
    const NEW: &str = "+14155550102";

    fn body(identity: &IdentityKeyPair, number: &str, devices: &[u8]) -> Value {
        let mut rng = rand::rng();
        let mut signed = Map::new();
        let mut kem = Map::new();
        let mut registration_ids = Map::new();
        for &device in devices {
            let id = device.to_string();
            signed.insert(
                id.clone(),
                signed_ec_key(identity, u32::from(device), &mut rng),
            );
            kem.insert(
                id.clone(),
                signed_kem_key(identity, u32::from(device), &mut rng),
            );
            registration_ids.insert(id, json!(100 + u32::from(device)));
        }
        json!({
            "number": number,
            "pniIdentityKey": crate::base64::encode(identity.identity_key().serialize()),
            "deviceMessages": [],
            "devicePniSignedPrekeys": signed,
            "devicePniPqLastResortPrekeys": kem,
            "pniRegistrationIds": registration_ids,
        })
    }

    async fn change(
        server: &TestServer,
        account: &TestAccount,
        body: Value,
    ) -> (StatusCode, Value) {
        server
            .json(
                Method::PUT,
                "/v2/accounts/number",
                Some(&account.auth),
                Some(body),
            )
            .await
    }

    #[tokio::test]
    async fn changes_to_a_verified_number() {
        let server = TestServer::new().await;
        let alice = server.register_account(ALICE).await;
        let identity = IdentityKeyPair::generate(&mut rand::rng());
        let session = server.verified_session(NEW).await;
        let mut request = body(&identity, NEW, &[1]);
        request["sessionId"] = json!(session);

        let (status, response) = change(&server, &alice, request.clone()).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(response["uuid"], alice.aci);
        assert_eq!(response["number"], NEW);
        assert_ne!(response["pni"], alice.pni);
        let new_pni = response["pni"].clone();

        let (_, whoami) = server
            .json(Method::GET, "/v1/accounts/whoami", Some(&alice.auth), None)
            .await;
        assert_eq!(whoami["number"], NEW);
        assert_eq!(whoami["pni"], new_pni);
        let (status, keys) = server
            .json(
                Method::GET,
                &format!("/v2/keys/PNI:{}/1", new_pni.as_str().unwrap()),
                Some(&alice.auth),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            keys["identityKey"],
            crate::base64::encode(identity.identity_key().serialize())
        );

        // The session cannot be used again, but the current number needs none.
        request["number"] = json!(ALICE);
        let (status, _) = change(&server, &alice, request.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, response) = change(&server, &alice, body(&identity, NEW, &[1])).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(response["pni"], new_pni);
    }

    #[tokio::test]
    async fn displaces_the_account_with_the_number() {
        let server = TestServer::new().await;
        let alice = server.register_account(ALICE).await;
        let bob = server.register_account(BOB).await;
        let identity = IdentityKeyPair::generate(&mut rand::rng());
        let mut request = body(&identity, BOB, &[1]);
        request["sessionId"] = json!(server.verified_session(BOB).await);
        let (status, response) = change(&server, &alice, request).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(response["pni"], bob.pni);
        let (status, _) = server
            .json(Method::GET, "/v1/accounts/whoami", Some(&bob.auth), None)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn respects_registration_lock_of_displaced_account() {
        let server = TestServer::new().await;
        let alice = server.register_account(ALICE).await;
        let bob = server.register_account(BOB).await;
        let token = "a".repeat(64);
        let (status, _) = server
            .json(
                Method::PUT,
                "/v1/accounts/registration_lock",
                Some(&bob.auth),
                Some(json!({"registrationLock": token})),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);

        let identity = IdentityKeyPair::generate(&mut rand::rng());
        let mut request = body(&identity, BOB, &[1]);
        request["sessionId"] = json!(server.verified_session(BOB).await);
        let (status, response) = change(&server, &alice, request.clone()).await;
        assert_eq!(status, StatusCode::LOCKED);
        assert!(response["timeRemaining"].as_i64().unwrap() > 0);

        request["reglock"] = json!(token);
        let (status, response) = change(&server, &alice, request).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(response["pni"], bob.pni);
    }

    #[tokio::test]
    async fn rejects_bad_requests() {
        let server = TestServer::new().await;
        let alice = server.register_account(ALICE).await;
        let identity = IdentityKeyPair::generate(&mut rand::rng());
        let verified = server.verified_session(NEW).await;
        let unverified = server.session(NEW).await;

        let with = |mut request: Value, key: &str, value: Value| {
            request[key] = value;
            request
        };
        let cases = [
            (body(&identity, NEW, &[1]), StatusCode::BAD_REQUEST),
            (
                with(
                    body(&identity, NEW, &[1]),
                    "recoveryPassword",
                    json!("AAAA"),
                ),
                StatusCode::FORBIDDEN,
            ),
            (
                with(body(&identity, NEW, &[1]), "sessionId", json!(unverified)),
                StatusCode::UNAUTHORIZED,
            ),
            (
                with(body(&identity, BOB, &[1]), "sessionId", json!(verified)),
                StatusCode::BAD_REQUEST,
            ),
            (
                with(
                    body(&identity, "not a number", &[1]),
                    "sessionId",
                    json!(verified),
                ),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                with(body(&identity, NEW, &[]), "sessionId", json!(verified)),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            // The keys are signed by another identity key.
            (
                with(
                    body(&alice.pni_identity, NEW, &[1]),
                    "pniIdentityKey",
                    json!(crate::base64::encode(identity.identity_key().serialize())),
                ),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
        ];
        for (request, expected) in cases {
            let (status, response) = change(&server, &alice, request.clone()).await;
            assert_eq!(status, expected, "{request} {response}");
        }

        let (status, response) = change(
            &server,
            &alice,
            with(body(&identity, NEW, &[1, 2]), "sessionId", json!(verified)),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(response, json!({"missingDevices": [], "extraDevices": [2]}));

        // Nothing changed.
        let (_, whoami) = server
            .json(Method::GET, "/v1/accounts/whoami", Some(&alice.auth), None)
            .await;
        assert_eq!(whoami["number"], ALICE);
        assert_eq!(whoami["pni"], alice.pni);
    }

    #[tokio::test]
    async fn sets_discoverability() {
        let server = TestServer::new().await;
        let alice = server.register_account(ALICE).await;
        let (status, _) = server
            .json(
                Method::PUT,
                "/v2/accounts/phone_number_discoverability",
                Some(&alice.auth),
                Some(json!({"discoverableByPhoneNumber": false})),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let aci = alice.aci.parse().unwrap();
        let account = server.state.db.account(aci).await.unwrap().unwrap();
        assert!(!account.settings.discoverable_by_phone_number);
    }
}
