//! Pre-keys (`/v2/keys`).
//!
//! Devices upload pre-keys here, and other clients fetch them to start an
//! encrypted session with a device.

use super::auth::{
    AuthenticatedDevice, UNIDENTIFIED_ACCESS_KEY, group_send_token, unidentified_access_allowed,
    verify_group_send_token,
};
use super::entities::{EcPreKey, EcSignedPreKey, KemSignedPreKey};
use super::{ApiError, ApiResult, AppState};
use crate::db::{Account, Device, KeyUpload, SignedKey};
use crate::identifiers::{DeviceId, IdentityType, ServiceId};
use crate::limits::Limit;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use libsignal_protocol::IdentityKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Maximum number of one-time keys of each type in one upload.
const MAX_UPLOAD_KEYS: usize = 100;

/// Device selector for all devices of an account.
const ALL_DEVICES: &str = "*";

/// Routes for pre-keys.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v2/keys", get(counts).put(upload))
        .route("/v2/keys/check", post(check))
        .route("/v2/keys/{identifier}/{device_id}", get(fetch))
}

#[derive(Debug, Deserialize)]
struct IdentityQuery {
    identity: Option<String>,
}

impl IdentityQuery {
    fn identity(&self) -> ApiResult<IdentityType> {
        match &self.identity {
            None => Ok(IdentityType::Aci),
            Some(text) => text.parse().map_err(|_| ApiError::bad_request()),
        }
    }
}

/// Returns the serialized identity key of `account` for `identity`.
fn identity_key_bytes(account: &Account, identity: IdentityType) -> &[u8] {
    match identity {
        IdentityType::Aci => &account.aci_identity_key,
        IdentityType::Pni => &account.pni_identity_key,
    }
}

fn identity_key(account: &Account, identity: IdentityType) -> ApiResult<IdentityKey> {
    IdentityKey::decode(identity_key_bytes(account, identity))
        .map_err(|error| anyhow::anyhow!("stored identity key is invalid: {error}").into())
}

async fn authenticated_account(state: &AppState, auth: AuthenticatedDevice) -> ApiResult<Account> {
    state
        .db
        .account(auth.aci)
        .await?
        .ok_or_else(ApiError::unauthorized)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PreKeyCount {
    count: u32,
    pq_count: u32,
}

async fn counts(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Query(query): Query<IdentityQuery>,
) -> ApiResult<Json<PreKeyCount>> {
    let identity = query.identity()?;
    let (count, pq_count) = state
        .db
        .one_time_pre_key_counts(auth.aci, auth.device_id, identity)
        .await?;
    Ok(Json(PreKeyCount { count, pq_count }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetKeysRequest {
    #[serde(default)]
    pre_keys: Vec<EcPreKey>,
    signed_pre_key: Option<EcSignedPreKey>,
    #[serde(default)]
    pq_pre_keys: Vec<KemSignedPreKey>,
    pq_last_resort_pre_key: Option<KemSignedPreKey>,
}

impl SetKeysRequest {
    fn is_valid(&self, identity_key: &IdentityKey) -> bool {
        self.pre_keys.len() <= MAX_UPLOAD_KEYS
            && self.pq_pre_keys.len() <= MAX_UPLOAD_KEYS
            && self.pre_keys.iter().all(EcPreKey::is_valid)
            && self
                .pq_pre_keys
                .iter()
                .all(|key| key.is_valid(identity_key))
            && self
                .signed_pre_key
                .as_ref()
                .is_none_or(|key| key.is_valid(identity_key))
            && self
                .pq_last_resort_pre_key
                .as_ref()
                .is_none_or(|key| key.is_valid(identity_key))
    }
}

async fn upload(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Query(query): Query<IdentityQuery>,
    Json(request): Json<SetKeysRequest>,
) -> ApiResult<StatusCode> {
    let identity = query.identity()?;
    let account = authenticated_account(&state, auth).await?;
    if !request.is_valid(&identity_key(&account, identity)?) {
        return Err(ApiError::unprocessable());
    }
    let upload = KeyUpload {
        ec_one_time: request.pre_keys.into_iter().map(Into::into).collect(),
        ec_signed: request.signed_pre_key.map(Into::into),
        kem_one_time: request.pq_pre_keys.into_iter().map(Into::into).collect(),
        kem_last_resort: request.pq_last_resort_pre_key.map(Into::into),
    };
    state
        .db
        .upload_keys(auth.aci, auth.device_id, identity, &upload)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CheckKeysRequest {
    identity_type: IdentityType,
    #[serde(with = "crate::base64::bytes")]
    digest: Vec<u8>,
}

/// Digest of a device's repeated-use keys, as defined by the reference server:
/// SHA-256 over the identity key, the signed EC pre-key ID as a big-endian u64,
/// the signed EC pre-key, the last resort key ID as a big-endian u64 and the
/// last resort key.
fn repeated_use_key_digest(
    identity_key: &[u8],
    ec_signed: &SignedKey,
    last_resort: &SignedKey,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(identity_key);
    hasher.update(u64::from(ec_signed.key_id).to_be_bytes());
    hasher.update(&ec_signed.public_key);
    hasher.update(u64::from(last_resort.key_id).to_be_bytes());
    hasher.update(&last_resort.public_key);
    hasher.finalize().into()
}

async fn check(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Json(request): Json<CheckKeysRequest>,
) -> ApiResult<StatusCode> {
    let account = authenticated_account(&state, auth).await?;
    let identity = request.identity_type;
    let ec_signed = state
        .db
        .ec_signed_pre_key(auth.aci, auth.device_id, identity)
        .await?;
    let last_resort = state
        .db
        .kem_last_resort_key(auth.aci, auth.device_id, identity)
        .await?;
    let matches = match (ec_signed, last_resort) {
        (Some(ec_signed), Some(last_resort)) => {
            let digest = repeated_use_key_digest(
                identity_key_bytes(&account, identity),
                &ec_signed,
                &last_resort,
            );
            bool::from(digest.ct_eq(request.digest.as_slice()))
        }
        _ => false,
    };
    Ok(if matches {
        StatusCode::OK
    } else {
        StatusCode::CONFLICT
    })
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PreKeyResponseItem {
    device_id: DeviceId,
    registration_id: u32,
    signed_pre_key: EcSignedPreKey,
    pre_key: Option<EcPreKey>,
    pq_pre_key: KemSignedPreKey,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PreKeyResponse {
    #[serde(with = "crate::base64::bytes")]
    identity_key: Vec<u8>,
    devices: Vec<PreKeyResponseItem>,
}

async fn fetch(
    State(state): State<AppState>,
    auth: Option<AuthenticatedDevice>,
    headers: HeaderMap,
    Path((identifier, device_selector)): Path<(String, String)>,
) -> ApiResult<Json<PreKeyResponse>> {
    let target_id: ServiceId = identifier.parse().map_err(|_| ApiError::bad_request())?;
    let selected = match device_selector.as_str() {
        ALL_DEVICES => None,
        id => Some(id.parse::<u8>().map_err(|_| ApiError::unprocessable())?),
    };
    let access_key = headers
        .get(UNIDENTIFIED_ACCESS_KEY)
        .and_then(|value| value.to_str().ok());
    let token = group_send_token(&headers)?;

    let target = state.db.account_by_service_id(target_id).await?;
    let target = match (auth, access_key, token, target) {
        (Some(_), _, Some(_), _) | (_, Some(_), Some(_), _) => {
            return Err(ApiError::bad_request());
        }
        (None, None, Some(token), target) => {
            verify_group_send_token(&state, &token, [target_id])?;
            target.ok_or_else(ApiError::not_found)?
        }
        (Some(_), _, None, Some(target)) => target,
        (Some(_), _, None, None) => return Err(ApiError::not_found()),
        (None, Some(key), None, Some(target))
            if unidentified_access_allowed(&target, target_id.kind, key) =>
        {
            target
        }
        (None, _, None, _) => return Err(ApiError::unauthorized()),
    };
    // Credentials and tokens may learn which devices exist, access keys may not.
    let reveal_devices = auth.is_some() || access_key.is_none();

    let devices: Vec<Device> = state.db.devices(target.aci).await?;
    let devices: Vec<Device> = match selected {
        None => devices,
        Some(id) => {
            let device: Vec<Device> = devices
                .into_iter()
                .filter(|device| device.device_id.get() == id)
                .collect();
            if device.is_empty() {
                // Without credentials, a missing device looks like missing access.
                return Err(if reveal_devices {
                    ApiError::not_found()
                } else {
                    ApiError::unauthorized()
                });
            }
            device
        }
    };

    if let Some(auth) = auth {
        // As in the reference server, the key names the requested device and
        // its registration ID, so a re-registered device gets a fresh bucket.
        let target = match (selected, devices.as_slice()) {
            (Some(id), [device]) => {
                let registration_id = match target_id.kind {
                    IdentityType::Aci => device.settings.registration_id,
                    IdentityType::Pni => device.settings.pni_registration_id,
                };
                format!("{id}.{registration_id}")
            }
            _ => "*.*".to_owned(),
        };
        let key = format!(
            "{}.{}__{}.{target}",
            auth.aci, auth.device_id, target_id.uuid
        );
        state.limit(Limit::PreKeys, key)?;
    }

    let mut items = Vec::new();
    for device in devices {
        let Some(keys) = state
            .db
            .take_pre_keys(target.aci, device.device_id, target_id.kind)
            .await?
        else {
            continue;
        };
        let registration_id = match target_id.kind {
            IdentityType::Aci => device.settings.registration_id,
            IdentityType::Pni => device.settings.pni_registration_id,
        };
        items.push(PreKeyResponseItem {
            device_id: device.device_id,
            registration_id,
            signed_pre_key: keys.ec_signed.into(),
            pre_key: keys.ec_one_time.map(Into::into),
            pq_pre_key: keys.kem.into(),
        });
    }
    if items.is_empty() {
        return Err(ApiError::not_found());
    }
    Ok(Json(PreKeyResponse {
        identity_key: identity_key_bytes(&target, target_id.kind).to_vec(),
        devices: items,
    }))
}

#[cfg(test)]
mod tests {
    use super::super::auth::GROUP_SEND_TOKEN;
    use super::super::entities::tests::{signed_ec_key, signed_kem_key};
    use super::super::test_util::{TestAccount, TestServer};
    use super::*;
    use axum::http::Method;
    use serde_json::{Value, json};

    fn ec_pre_key(key_id: u32) -> Value {
        let key = libsignal_protocol::KeyPair::generate(&mut rand::rng()).public_key;
        json!({"keyId": key_id, "publicKey": crate::base64::encode(key.serialize())})
    }

    async fn upload(
        server: &TestServer,
        account: &TestAccount,
        query: &str,
        body: Value,
    ) -> StatusCode {
        let path = format!("/v2/keys{query}");
        server
            .json(Method::PUT, &path, Some(&account.auth), Some(body))
            .await
            .0
    }

    async fn counts(server: &TestServer, account: &TestAccount, query: &str) -> Value {
        let path = format!("/v2/keys{query}");
        let (status, body) = server
            .json(Method::GET, &path, Some(&account.auth), None)
            .await;
        assert_eq!(status, StatusCode::OK);
        body
    }

    #[tokio::test]
    async fn upload_and_count_keys() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let mut rng = rand::rng();
        assert_eq!(
            counts(&server, &account, "").await,
            json!({"count": 0, "pqCount": 0})
        );

        let body = json!({
            "preKeys": [ec_pre_key(1), ec_pre_key(2)],
            "pqPreKeys": [signed_kem_key(&account.aci_identity, 5, &mut rng)],
        });
        assert_eq!(
            upload(&server, &account, "", body).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            counts(&server, &account, "").await,
            json!({"count": 2, "pqCount": 1})
        );
        assert_eq!(counts(&server, &account, "?identity=aci").await["count"], 2);
        assert_eq!(counts(&server, &account, "?identity=pni").await["count"], 0);

        let body = json!({"preKeys": [ec_pre_key(3)]});
        assert_eq!(
            upload(&server, &account, "?identity=pni", body).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(counts(&server, &account, "?identity=pni").await["count"], 1);
    }

    #[tokio::test]
    async fn upload_checks_signatures_against_identity() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let mut rng = rand::rng();
        let aci_signed = json!({"signedPreKey": signed_ec_key(&account.aci_identity, 9, &mut rng)});
        assert_eq!(
            upload(&server, &account, "?identity=pni", aci_signed.clone()).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            upload(&server, &account, "", aci_signed).await,
            StatusCode::NO_CONTENT
        );

        let bad_kem =
            json!({"pqLastResortPreKey": signed_kem_key(&account.aci_identity, 9, &mut rng)});
        assert_eq!(
            upload(&server, &account, "?identity=pni", bad_kem).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[tokio::test]
    async fn upload_limits_and_validation() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let too_many: Vec<Value> = (0..101).map(ec_pre_key).collect();
        let status = upload(&server, &account, "", json!({"preKeys": too_many})).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let invalid = json!({"preKeys": [{"keyId": 1, "publicKey": "AAAA"}]});
        assert_eq!(
            upload(&server, &account, "", invalid).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let status = upload(&server, &account, "?identity=xyz", json!({})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    async fn fetch(
        server: &TestServer,
        path: &str,
        auth: Option<&str>,
        access_key: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut headers = Vec::new();
        if let Some(auth) = auth {
            headers.push(("authorization", auth));
        }
        if let Some(key) = access_key {
            headers.push((UNIDENTIFIED_ACCESS_KEY, key));
        }
        fetch_with_headers(server, path, &headers).await
    }

    async fn fetch_with_headers(
        server: &TestServer,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let mut request = axum::http::Request::get(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let (status, body) = server
            .send(request.body(axum::body::Body::empty()).unwrap())
            .await;
        let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
        (status, body)
    }

    #[tokio::test]
    async fn fetch_keys_as_authenticated_account() {
        let server = TestServer::new().await;
        let alice = server.register_account("+14155550100").await;
        let bob = server.register_account("+14155550101").await;
        upload(&server, &bob, "", json!({"preKeys": [ec_pre_key(7)]})).await;

        let path = format!("/v2/keys/{}/1", bob.aci);
        let (status, body) = fetch(&server, &path, Some(&alice.auth), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["identityKey"],
            crate::base64::encode(bob.aci_identity.identity_key().serialize())
        );
        let device = &body["devices"][0];
        assert_eq!(device["deviceId"], 1);
        assert_eq!(device["registrationId"], 1);
        assert_eq!(device["preKey"]["keyId"], 7);
        assert_eq!(device["signedPreKey"]["keyId"], 1);
        assert_eq!(
            device["pqPreKey"]["keyId"], 3,
            "falls back to the last resort key"
        );

        // The one-time key was used up.
        let (_, body) = fetch(&server, &path, Some(&alice.auth), None).await;
        assert_eq!(body["devices"][0]["preKey"], Value::Null);

        let (status, body) = fetch(
            &server,
            &format!("/v2/keys/PNI:{}/*", bob.pni),
            Some(&alice.auth),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["devices"][0]["registrationId"], 2);
        assert_eq!(
            body["identityKey"],
            crate::base64::encode(bob.pni_identity.identity_key().serialize())
        );
    }

    #[tokio::test]
    async fn fetch_missing_targets() {
        let server = TestServer::new().await;
        let alice = server.register_account("+14155550100").await;
        let path = format!("/v2/keys/{}/1", uuid::Uuid::new_v4());
        assert_eq!(
            fetch(&server, &path, Some(&alice.auth), None).await.0,
            StatusCode::NOT_FOUND
        );
        let path = format!("/v2/keys/{}/2", alice.aci);
        assert_eq!(
            fetch(&server, &path, Some(&alice.auth), None).await.0,
            StatusCode::NOT_FOUND
        );
        let path = format!("/v2/keys/{}/x", alice.aci);
        assert_eq!(
            fetch(&server, &path, Some(&alice.auth), None).await.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[tokio::test]
    async fn fetch_with_unidentified_access_key() {
        let server = TestServer::new().await;
        let bob = server.register_account("+14155550101").await;
        let path = format!("/v2/keys/{}/*", bob.aci);
        let key = crate::base64::encode([7u8; 16]);

        assert_eq!(
            fetch(&server, &path, None, None).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            fetch(&server, &path, None, Some(&key)).await.0,
            StatusCode::OK
        );
        let wrong = crate::base64::encode([8u8; 16]);
        assert_eq!(
            fetch(&server, &path, None, Some(&wrong)).await.0,
            StatusCode::UNAUTHORIZED
        );

        // PNIs cannot be fetched without credentials, and missing devices look
        // like missing access.
        let pni_path = format!("/v2/keys/PNI:{}/*", bob.pni);
        assert_eq!(
            fetch(&server, &pni_path, None, Some(&key)).await.0,
            StatusCode::UNAUTHORIZED
        );
        let device_path = format!("/v2/keys/{}/2", bob.aci);
        assert_eq!(
            fetch(&server, &device_path, None, Some(&key)).await.0,
            StatusCode::UNAUTHORIZED
        );
        let missing = format!("/v2/keys/{}/*", uuid::Uuid::new_v4());
        assert_eq!(
            fetch(&server, &missing, None, Some(&key)).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn fetch_with_group_send_token() {
        let server = TestServer::new().await;
        let alice = server.register_account("+14155550100").await;
        let bob = server.register_account("+14155550101").await;
        let bob_id = ServiceId::aci(bob.aci.parse().unwrap());
        let alice_id = ServiceId::aci(alice.aci.parse().unwrap());
        let path = format!("/v2/keys/{}/*", bob.aci);
        let token = server.group_send_token(&[alice_id, bob_id], &[bob_id]);
        let header = [(GROUP_SEND_TOKEN, token.as_str())];

        let (status, body) = fetch_with_headers(&server, &path, &header).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["devices"][0]["deviceId"], 1);

        // Tokens reveal which devices exist, unlike access keys.
        let device_path = format!("/v2/keys/{}/2", bob.aci);
        let (status, _) = fetch_with_headers(&server, &device_path, &header).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // The token covers only the recipients it was made for.
        let alice_path = format!("/v2/keys/{}/*", alice.aci);
        let (status, _) = fetch_with_headers(&server, &alice_path, &header).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let both = server.group_send_token(&[alice_id, bob_id], &[alice_id, bob_id]);
        let header = [(GROUP_SEND_TOKEN, both.as_str())];
        let (status, _) = fetch_with_headers(&server, &path, &header).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let header = [(GROUP_SEND_TOKEN, "AAAA")];
        let (status, _) = fetch_with_headers(&server, &path, &header).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Tokens cannot be combined with other authorization.
        let key = crate::base64::encode([7u8; 16]);
        for other in [
            ("authorization", alice.auth.as_str()),
            (UNIDENTIFIED_ACCESS_KEY, &key),
        ] {
            let headers = [(GROUP_SEND_TOKEN, token.as_str()), other];
            let (status, _) = fetch_with_headers(&server, &path, &headers).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn check_repeated_use_key_digest() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let aci = account.aci.parse().unwrap();
        let db = &server.state.db;
        let signed = db
            .ec_signed_pre_key(aci, DeviceId::PRIMARY, IdentityType::Pni)
            .await
            .unwrap()
            .unwrap();
        let last_resort = db
            .kem_last_resort_key(aci, DeviceId::PRIMARY, IdentityType::Pni)
            .await
            .unwrap()
            .unwrap();
        let digest = repeated_use_key_digest(
            &account.pni_identity.identity_key().serialize(),
            &signed,
            &last_resort,
        );

        let check = async |identity: &str, digest: &[u8]| {
            let body = json!({"identityType": identity, "digest": crate::base64::encode(digest)});
            server
                .json(
                    Method::POST,
                    "/v2/keys/check",
                    Some(&account.auth),
                    Some(body),
                )
                .await
                .0
        };
        assert_eq!(check("PNI", &digest).await, StatusCode::OK);
        assert_eq!(check("ACI", &digest).await, StatusCode::CONFLICT);
        assert_eq!(check("PNI", &[0; 32]).await, StatusCode::CONFLICT);
    }

    #[test]
    fn digest_layout() {
        let signed = SignedKey {
            key_id: 1,
            public_key: vec![2],
            signature: vec![],
        };
        let last_resort = SignedKey {
            key_id: 3,
            public_key: vec![4],
            signature: vec![],
        };
        let mut expected = Sha256::new();
        expected.update([9, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 3, 4]);
        let expected: [u8; 32] = expected.finalize().into();
        assert_eq!(
            repeated_use_key_digest(&[9], &signed, &last_resort),
            expected
        );
    }
}
