//! Linked devices (`/v1/devices`).
//!
//! The primary device of an account asks for a link token, sends it to the new
//! device in a provisioning message, and then waits for the new device to link
//! itself with that token. Devices can be listed and removed, and change their
//! capabilities.

use super::auth::AuthenticatedDevice;
use super::entities::{AccountAttributes, EcSignedPreKey, KemSignedPreKey};
use super::{ApiError, ApiResult, AppState, now_millis};
use crate::auth::{BasicCredentials, SaltedTokenHash};
use crate::db::{Device, DeviceKeys, LinkError, MAX_DEVICES, NewDevice};
use crate::identifiers::DeviceId;
use crate::limits::Limit;
use crate::linking::{self, LINKED_RETENTION_MS, TOKEN_LIFETIME_MS};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use libsignal_protocol::IdentityKey;
use serde::{Deserialize, Serialize};
use signal_crypto::SimpleHpkeSender;
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::time::Instant;
use uuid::Uuid;

/// HPKE info string for encrypting device creation times.
const CREATED_AT_INFO: &[u8] = b"deviceCreatedAt";

/// Accepted lengths of a token identifier in a wait request.
const IDENTIFIER_LENGTHS: std::ops::RangeInclusive<usize> = 32..=64;

/// Accepted wait timeouts, in seconds.
const WAIT_TIMEOUTS: std::ops::RangeInclusive<u64> = 1..=3600;

/// How often to check whether the primary device has fetched its messages
/// after a link.
const DRAIN_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Routes for linked devices.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/devices", get(list_devices))
        .route("/v1/devices/{device_id}", delete(remove_device))
        .route("/v1/devices/provisioning/code", get(create_link_token))
        .route("/v1/devices/link", put(link_device))
        .route(
            "/v1/devices/wait_for_linked_device/{identifier}",
            get(wait_for_linked_device),
        )
        .route("/v1/devices/capabilities", put(set_capabilities))
}

/// Public information about a device.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceInfo {
    id: u8,
    #[serde(with = "crate::base64::option")]
    name: Option<Vec<u8>>,
    last_seen: i64,
    registration_id: u32,
    /// Creation time encrypted to the account's ACI identity key, in unpadded
    /// base64.
    created_at_ciphertext: String,
}

impl DeviceInfo {
    fn new(device: &Device, aci_identity_key: &[u8]) -> ApiResult<Self> {
        let identity = IdentityKey::decode(aci_identity_key).map_err(anyhow::Error::from)?;
        let ciphertext = encrypt_created_at(
            &identity,
            device.device_id,
            device.settings.registration_id,
            device.created_at,
        )?;
        Ok(Self {
            id: device.device_id.get(),
            name: device.settings.name.clone(),
            last_seen: device.last_seen,
            registration_id: device.settings.registration_id,
            created_at_ciphertext: STANDARD_NO_PAD.encode(ciphertext),
        })
    }
}

/// Encrypts a device's creation time to the account's identity key, so that
/// only devices of the account can read it.
///
/// The device ID and registration ID are bound as associated data, so that the
/// ciphertexts of two devices cannot be swapped.
fn encrypt_created_at(
    identity: &IdentityKey,
    device_id: DeviceId,
    registration_id: u32,
    created_at: i64,
) -> anyhow::Result<Vec<u8>> {
    let mut associated = vec![device_id.get()];
    associated.extend_from_slice(&registration_id.to_be_bytes());
    identity
        .public_key()
        .seal(CREATED_AT_INFO, &associated, &created_at.to_be_bytes())
        .map_err(|error| anyhow::anyhow!("sealing creation time failed: {error}"))
}

#[derive(Debug, Serialize)]
struct DeviceInfoList {
    devices: Vec<DeviceInfo>,
}

async fn list_devices(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
) -> ApiResult<Json<DeviceInfoList>> {
    let account = state
        .db
        .account(auth.aci)
        .await?
        .ok_or_else(ApiError::forbidden)?;
    let devices = state
        .db
        .devices(auth.aci)
        .await?
        .iter()
        .map(|device| DeviceInfo::new(device, &account.aci_identity_key))
        .collect::<ApiResult<_>>()?;
    Ok(Json(DeviceInfoList { devices }))
}

/// Removes a device. The primary device can remove any linked device, and a
/// linked device can remove itself.
async fn remove_device(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Path(device_id): Path<u8>,
) -> ApiResult<StatusCode> {
    if !auth.device_id.is_primary() && auth.device_id.get() != device_id {
        return Err(ApiError::unauthorized());
    }
    if device_id == DeviceId::PRIMARY.get() {
        return Err(ApiError::forbidden());
    }
    if let Some(device_id) = DeviceId::new(device_id)
        && state.db.remove_device(auth.aci, device_id).await?
    {
        state.hub.disconnect(auth.aci, device_id);
        tracing::info!(aci = %auth.aci, device = %device_id, "device removed");
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LinkDeviceToken {
    verification_code: String,
    token_identifier: String,
}

async fn create_link_token(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
) -> ApiResult<Json<LinkDeviceToken>> {
    if !auth.device_id.is_primary() {
        return Err(ApiError::unauthorized());
    }
    state.limit(Limit::AllocateDevice, auth.aci)?;
    if state.db.devices(auth.aci).await?.len() >= MAX_DEVICES {
        return Err(ApiError::status(StatusCode::LENGTH_REQUIRED));
    }
    let token = linking::generate_token(&mut rand::rng());
    let identifier = linking::token_identifier(&token);
    let now = now_millis();
    state
        .db
        .create_link_token(
            &identifier,
            auth.aci,
            now,
            now - TOKEN_LIFETIME_MS - LINKED_RETENTION_MS,
        )
        .await?;
    Ok(Json(LinkDeviceToken {
        verification_code: token,
        token_identifier: identifier,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinkDeviceRequest {
    verification_code: String,
    account_attributes: AccountAttributes,
    aci_signed_pre_key: EcSignedPreKey,
    pni_signed_pre_key: Option<EcSignedPreKey>,
    aci_pq_last_resort_pre_key: KemSignedPreKey,
    pni_pq_last_resort_pre_key: Option<KemSignedPreKey>,
    apn_token: Option<serde_json::Value>,
    gcm_token: Option<serde_json::Value>,
}

impl LinkDeviceRequest {
    /// Checks the fields that the reference server validates before looking at
    /// the token.
    fn validate(&self) -> ApiResult<()> {
        self.account_attributes.validate()?;
        let push_tokens =
            usize::from(self.apn_token.is_some()) + usize::from(self.gcm_token.is_some());
        let delivery_valid = if self.account_attributes.fetches_messages {
            push_tokens == 0
        } else {
            push_tokens == 1
        };
        (!self.verification_code.is_empty() && delivery_valid)
            .then_some(())
            .ok_or_else(ApiError::unprocessable)
    }

    /// The agent recorded for the new device, which tells its platform.
    fn agent(&self) -> &'static str {
        if self.apn_token.is_some() {
            "OWP"
        } else if self.gcm_token.is_some() {
            "OWA"
        } else {
            "OWD"
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LinkDeviceResponse {
    uuid: Uuid,
    pni: Uuid,
    device_id: u8,
}

/// Links a new device, authorized by a link token from the primary device. The
/// new device's password comes in the `Authorization` header.
async fn link_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<LinkDeviceRequest>,
) -> ApiResult<Json<LinkDeviceResponse>> {
    let credentials = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(BasicCredentials::parse)
        .ok_or_else(ApiError::unauthorized)?;
    request.validate()?;

    let now = now_millis();
    let issued_after = now - TOKEN_LIFETIME_MS;
    let identifier = linking::token_identifier(&request.verification_code);
    let token = state
        .db
        .link_token(&identifier)
        .await?
        .filter(|token| token.created_at >= issued_after && token.linked.is_none())
        .ok_or_else(ApiError::forbidden)?;
    state.limit(Limit::VerifyDevice, token.aci)?;
    let account = state
        .db
        .account(token.aci)
        .await?
        .ok_or_else(ApiError::forbidden)?;

    let aci_identity =
        IdentityKey::decode(&account.aci_identity_key).map_err(anyhow::Error::from)?;
    let pni_identity =
        IdentityKey::decode(&account.pni_identity_key).map_err(anyhow::Error::from)?;
    let attributes = &request.account_attributes;
    let (Some(pni_signed), Some(pni_kem), Some(pni_registration_id), Some(_)) = (
        &request.pni_signed_pre_key,
        &request.pni_pq_last_resort_pre_key,
        attributes.pni_registration_id,
        &attributes.capabilities,
    ) else {
        return Err(ApiError::unprocessable());
    };
    let keys_valid = request.aci_signed_pre_key.is_valid(&aci_identity)
        && request.aci_pq_last_resort_pre_key.is_valid(&aci_identity)
        && pni_signed.is_valid(&pni_identity)
        && pni_kem.is_valid(&pni_identity);
    if !keys_valid {
        return Err(ApiError::unprocessable());
    }

    let device = NewDevice {
        auth_token: SaltedTokenHash::generate(&credentials.password, &mut rand::rng()),
        settings: attributes.device_settings(pni_registration_id, Some(request.agent().to_owned())),
        keys: DeviceKeys {
            aci_signed_pre_key: request.aci_signed_pre_key.clone().into(),
            pni_signed_pre_key: pni_signed.clone().into(),
            aci_kem_last_resort_key: request.aci_pq_last_resort_pre_key.clone().into(),
            pni_kem_last_resort_key: pni_kem.clone().into(),
        },
    };
    let (aci, device_id) = match state
        .db
        .link_device(&identifier, &device, issued_after, now)
        .await?
    {
        Ok(linked) => linked,
        Err(LinkError::InvalidToken) => return Err(ApiError::forbidden()),
        Err(LinkError::TooManyDevices) => {
            return Err(ApiError::status(StatusCode::LENGTH_REQUIRED));
        }
    };
    state.links.notify();
    tracing::info!(%aci, device = %device_id, "device linked");
    Ok(Json(LinkDeviceResponse {
        uuid: aci,
        pni: account.pni,
        device_id: device_id.get(),
    }))
}

#[derive(Debug, Deserialize)]
struct WaitQuery {
    timeout: Option<u64>,
}

/// Waits until a device is linked with the token named by `identifier`, and
/// returns the new device. Answers 204 if that does not happen in time.
///
/// Before answering, this also waits until the primary device has fetched the
/// messages it received before the link. It then has seen everything that the
/// new device's mailbox misses, and can include it when it syncs its state to
/// the new device.
async fn wait_for_linked_device(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Path(identifier): Path<String>,
    Query(query): Query<WaitQuery>,
) -> ApiResult<Response> {
    let timeout = query.timeout.unwrap_or(30);
    if !WAIT_TIMEOUTS.contains(&timeout)
        || !IDENTIFIER_LENGTHS.contains(&identifier.len())
        || !linking::is_valid_identifier(&identifier)
        || !auth.device_id.is_primary()
    {
        return Err(ApiError::bad_request());
    }
    state.limit(Limit::WaitForLinkedDevice, auth.aci)?;
    let deadline = Instant::now() + Duration::from_secs(timeout);

    let (device, linked_at) = loop {
        let notified = state.links.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if let Some(linked) = linked_device(&state, auth.aci, &identifier).await? {
            break linked;
        }
        tokio::select! {
            () = notified => {}
            () = tokio::time::sleep_until(deadline) => {
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
        }
    };

    while state
        .db
        .oldest_pending_timestamp(auth.aci, auth.device_id)
        .await?
        .is_some_and(|oldest| oldest < linked_at)
    {
        if Instant::now() >= deadline {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        tokio::time::sleep_until(deadline.min(Instant::now() + DRAIN_POLL_INTERVAL)).await;
    }

    let account = state
        .db
        .account(auth.aci)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    Ok(Json(DeviceInfo::new(&device, &account.aci_identity_key)?).into_response())
}

/// Looks up the device linked with a token of the given account, and when it
/// was linked.
async fn linked_device(
    state: &AppState,
    aci: Uuid,
    identifier: &str,
) -> anyhow::Result<Option<(Device, i64)>> {
    let Some(token) = state.db.link_token(identifier).await? else {
        return Ok(None);
    };
    let Some((device_id, linked_at)) = token.linked.filter(|_| token.aci == aci) else {
        return Ok(None);
    };
    Ok(state
        .db
        .device(aci, device_id)
        .await?
        .map(|device| (device, linked_at)))
}

async fn set_capabilities(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Json(capabilities): Json<BTreeMap<String, bool>>,
) -> ApiResult<StatusCode> {
    let names: Vec<String> = capabilities
        .into_iter()
        .filter(|(_, enabled)| *enabled)
        .map(|(name, _)| name)
        .collect();
    state
        .db
        .set_capabilities(auth.aci, auth.device_id, &names)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::api::entities::tests::{signed_ec_key, signed_kem_key};
    use crate::api::test_util::{TestAccount, TestServer, basic_auth};
    use crate::db::NewMessage;
    use axum::http::Method;
    use libsignal_protocol::IdentityKeyPair;
    use serde_json::{Value, json};
    use signal_crypto::SimpleHpkeReceiver;

    pub(in crate::api) const NUMBER: &str = "+14155550100";

    /// Builds a link request for `account`, signed by its identity keys.
    fn link_body(account: &TestAccount, token: &str) -> Value {
        link_body_with_keys(token, &account.aci_identity, &account.pni_identity)
    }

    fn link_body_with_keys(token: &str, aci: &IdentityKeyPair, pni: &IdentityKeyPair) -> Value {
        let mut rng = rand::rng();
        json!({
            "verificationCode": token,
            "accountAttributes": {
                "fetchesMessages": true,
                "registrationId": 77,
                "pniRegistrationId": 78,
                "name": crate::base64::encode(b"laptop"),
                "capabilities": {"storage": true},
            },
            "aciSignedPreKey": signed_ec_key(aci, 10, &mut rng),
            "pniSignedPreKey": signed_ec_key(pni, 11, &mut rng),
            "aciPqLastResortPreKey": signed_kem_key(aci, 12, &mut rng),
            "pniPqLastResortPreKey": signed_kem_key(pni, 13, &mut rng),
        })
    }

    async fn link_token(server: &TestServer, auth: &str) -> (StatusCode, Value) {
        server
            .json(
                Method::GET,
                "/v1/devices/provisioning/code",
                Some(auth),
                None,
            )
            .await
    }

    async fn link(server: &TestServer, body: Value) -> (StatusCode, Value) {
        server
            .json(
                Method::PUT,
                "/v1/devices/link",
                Some(&basic_auth(NUMBER, "linked")),
                Some(body),
            )
            .await
    }

    /// Links a new device to `account` and returns its device ID.
    pub(in crate::api) async fn link_new_device(server: &TestServer, account: &TestAccount) -> u64 {
        let (status, token) = link_token(server, &account.auth).await;
        assert_eq!(status, StatusCode::OK, "{token}");
        let code = token["verificationCode"].as_str().unwrap();
        let (status, linked) = link(server, link_body(account, code)).await;
        assert_eq!(status, StatusCode::OK, "{linked}");
        linked["deviceId"].as_u64().unwrap()
    }

    #[tokio::test]
    async fn link_and_list_devices() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        let (status, token) = link_token(&server, &account.auth).await;
        assert_eq!(status, StatusCode::OK);
        let code = token["verificationCode"].as_str().unwrap();
        assert_eq!(
            token["tokenIdentifier"],
            linking::token_identifier(code).as_str()
        );

        let (status, linked) = link(&server, link_body(&account, code)).await;
        assert_eq!(status, StatusCode::OK, "{linked}");
        assert_eq!(linked["uuid"], account.aci.as_str());
        assert_eq!(linked["pni"], account.pni.as_str());
        assert_eq!(linked["deviceId"], 2);

        // The token works only once.
        let (status, _) = link(&server, link_body(&account, code)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // The new device authenticates with its own password.
        let linked_auth = basic_auth(&format!("{}.2", account.aci), "linked");
        let (status, list) = server
            .json(Method::GET, "/v1/devices", Some(&linked_auth), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{list}");
        let devices = list["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0]["id"], 1);
        assert_eq!(devices[0]["registrationId"], 1);
        assert_eq!(devices[1]["id"], 2);
        assert_eq!(devices[1]["registrationId"], 77);
        assert_eq!(devices[1]["name"], crate::base64::encode(b"laptop"));

        // Devices of the account can decrypt the creation time.
        let ciphertext = STANDARD_NO_PAD
            .decode(devices[1]["createdAtCiphertext"].as_str().unwrap())
            .unwrap();
        let plaintext = account
            .aci_identity
            .private_key()
            .open(CREATED_AT_INFO, &[2, 0, 0, 0, 77], &ciphertext)
            .unwrap();
        let created_at = i64::from_be_bytes(plaintext.try_into().unwrap());
        assert!((now_millis() - created_at).abs() < 60_000);
    }

    #[tokio::test]
    async fn link_rejects_bad_requests() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        let (_, token) = link_token(&server, &account.auth).await;
        let code = token["verificationCode"].as_str().unwrap();

        let (status, _) = link(&server, link_body(&account, "wrong")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let other = IdentityKeyPair::generate(&mut rand::rng());
        let wrong_keys = link_body_with_keys(code, &other, &account.pni_identity);
        let (status, _) = link(&server, wrong_keys).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        let mut no_pni = link_body(&account, code);
        no_pni["pniSignedPreKey"] = Value::Null;
        let (status, _) = link(&server, no_pni).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        let mut no_capabilities = link_body(&account, code);
        no_capabilities["accountAttributes"]["capabilities"] = Value::Null;
        let (status, _) = link(&server, no_capabilities).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        let mut no_delivery = link_body(&account, code);
        no_delivery["accountAttributes"]["fetchesMessages"] = false.into();
        let (status, _) = link(&server, no_delivery).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        let (status, _) = server
            .json(
                Method::PUT,
                "/v1/devices/link",
                None,
                Some(link_body(&account, code)),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // None of the failures used up the token.
        let (status, _) = link(&server, link_body(&account, code)).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn only_primary_creates_tokens() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        link_new_device(&server, &account).await;
        let linked_auth = basic_auth(&format!("{}.2", account.aci), "linked");
        let (status, _) = link_token(&server, &linked_auth).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn device_limit() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        for _ in 1..MAX_DEVICES {
            link_new_device(&server, &account).await;
        }
        let (status, _) = link_token(&server, &account.auth).await;
        assert_eq!(status, StatusCode::LENGTH_REQUIRED);
    }

    #[tokio::test]
    async fn remove_devices() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        link_new_device(&server, &account).await;
        link_new_device(&server, &account).await;
        let auth2 = basic_auth(&format!("{}.2", account.aci), "linked");
        let auth3 = basic_auth(&format!("{}.3", account.aci), "linked");

        let remove = |auth: String, id: u8| {
            let server = &server;
            async move {
                server
                    .json(
                        Method::DELETE,
                        &format!("/v1/devices/{id}"),
                        Some(&auth),
                        None,
                    )
                    .await
                    .0
            }
        };
        assert_eq!(remove(auth2.clone(), 3).await, StatusCode::UNAUTHORIZED);
        assert_eq!(remove(account.auth.clone(), 1).await, StatusCode::FORBIDDEN);
        assert_eq!(remove(auth3.clone(), 3).await, StatusCode::NO_CONTENT);
        assert_eq!(
            remove(account.auth.clone(), 2).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            remove(account.auth.clone(), 9).await,
            StatusCode::NO_CONTENT
        );

        let (status, _) = server
            .json(Method::GET, "/v1/devices", Some(&auth2), None)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (_, list) = server
            .json(Method::GET, "/v1/devices", Some(&account.auth), None)
            .await;
        assert_eq!(list["devices"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn wait_for_linked_device() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        let (_, token) = link_token(&server, &account.auth).await;
        let code = token["verificationCode"].as_str().unwrap().to_owned();
        let identifier = token["tokenIdentifier"].as_str().unwrap().to_owned();
        let path = format!("/v1/devices/wait_for_linked_device/{identifier}");

        let (status, _) = server
            .json(
                Method::GET,
                &format!("{path}?timeout=1"),
                Some(&account.auth),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);

        let waiting = server.json(Method::GET, &path, Some(&account.auth), None);
        let linking = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            link(&server, link_body(&account, &code)).await
        };
        let ((status, device), (link_status, _)) = tokio::join!(waiting, linking);
        assert_eq!(link_status, StatusCode::OK);
        assert_eq!(status, StatusCode::OK, "{device}");
        assert_eq!(device["id"], 2);
        assert_eq!(device["registrationId"], 77);

        // A linked token answers at once.
        let (status, _) = server
            .json(Method::GET, &path, Some(&account.auth), None)
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn wait_rejects_bad_requests() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        let (_, token) = link_token(&server, &account.auth).await;
        let identifier = token["tokenIdentifier"].as_str().unwrap().to_owned();
        let wait = |path: String, auth: String| {
            let server = &server;
            async move { server.json(Method::GET, &path, Some(&auth), None).await.0 }
        };
        let base = "/v1/devices/wait_for_linked_device";
        for path in [
            format!("{base}/short"),
            format!("{base}/{}", "A".repeat(44)),
            format!("{base}/{identifier}?timeout=0"),
            format!("{base}/{identifier}?timeout=3601"),
        ] {
            assert_eq!(
                wait(path.clone(), account.auth.clone()).await,
                StatusCode::BAD_REQUEST,
                "{path}"
            );
        }

        link_new_device(&server, &account).await;
        let linked_auth = basic_auth(&format!("{}.2", account.aci), "linked");
        assert_eq!(
            wait(format!("{base}/{identifier}?timeout=1"), linked_auth).await,
            StatusCode::BAD_REQUEST
        );

        // Tokens of other accounts are never reported.
        let other = server.register_account("+14155550101").await;
        assert_eq!(
            wait(format!("{base}/{identifier}?timeout=1"), other.auth).await,
            StatusCode::NO_CONTENT
        );
    }

    #[tokio::test]
    async fn wait_until_primary_fetched_older_messages() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        let aci: Uuid = account.aci.parse().unwrap();
        let message = NewMessage {
            aci,
            device_id: DeviceId::PRIMARY,
            guid: Uuid::new_v4(),
            server_timestamp: now_millis() - 1000,
            envelope: vec![1],
        };
        server.state.db.insert_messages(&[message]).await.unwrap();

        let (_, token) = link_token(&server, &account.auth).await;
        let code = token["verificationCode"].as_str().unwrap();
        let identifier = token["tokenIdentifier"].as_str().unwrap();
        let (status, _) = link(&server, link_body(&account, code)).await;
        assert_eq!(status, StatusCode::OK);

        let path = format!("/v1/devices/wait_for_linked_device/{identifier}?timeout=1");
        let (status, _) = server
            .json(Method::GET, &path, Some(&account.auth), None)
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);

        let pending = server
            .state
            .db
            .pending_messages(aci, DeviceId::PRIMARY, 0, 10)
            .await
            .unwrap();
        server
            .state
            .db
            .delete_message(aci, DeviceId::PRIMARY, pending[0].id)
            .await
            .unwrap();
        let (status, _) = server
            .json(Method::GET, &path, Some(&account.auth), None)
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn set_capabilities() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        let (status, _) = server
            .json(
                Method::PUT,
                "/v1/devices/capabilities",
                Some(&account.auth),
                Some(json!({"transfer": true, "storage": false})),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let device = server
            .state
            .db
            .device(account.aci.parse().unwrap(), DeviceId::PRIMARY)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(device.settings.capabilities, vec!["transfer".to_owned()]);
    }
}
