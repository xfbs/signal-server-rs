//! Profiles (`/v1/profile`).
//!
//! Profiles hold an account's name, about text and avatar, encrypted with the
//! account's profile key, which it shares with its contacts. Each profile key
//! has its own version, so contacts with an old key cannot read newer profiles.
//! Alongside a profile, the server issues profile key credentials, with which a
//! client proves to the groups service that it holds a member's profile key
//! without revealing it.

use super::auth::{
    AuthenticatedDevice, UNIDENTIFIED_ACCESS_KEY, group_send_token, unidentified_access_allowed,
    verify_group_send_token,
};
use super::cdn::MAX_UPLOAD_SIZE;
use super::{ApiError, ApiResult, AppState, now_millis};
use crate::capabilities::profile_capabilities;
use crate::db::{Account, Profile};
use crate::identifiers::{IdentityType, ServiceId};
use crate::limits::Limit;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use hmac::{Hmac, KeyInit, Mac};
use libsignal_protocol::Aci;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zkgroup::profiles::{ProfileKeyCommitment, ProfileKeyCredentialRequest};

/// Length of a hex encoded profile version.
const VERSION_LENGTH: usize = 64;

/// How long an expiring profile key credential is valid, in seconds. The
/// expiration is rounded down to the start of a day.
const CREDENTIAL_LIFETIME: u64 = 7 * 24 * 60 * 60;

/// Credential type that clients request along with a profile.
const EXPIRING_PROFILE_KEY: &str = "expiringProfileKey";

/// Prefix of the object names of avatars.
const AVATAR_PREFIX: &str = "profiles/";

/// Largest number of identity keys a batch identity check may cover.
const MAX_IDENTITY_CHECKS: usize = 1000;

/// Length of an identity key fingerprint in a batch identity check.
const FINGERPRINT_LENGTH: usize = 4;

/// Routes for profiles.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/profile", put(set_profile))
        .route(
            "/v1/profile/identity_check/batch",
            post(batch_identity_check),
        )
        .route("/v1/profile/{identifier}", get(unversioned_profile))
        .route("/v1/profile/{identifier}/{version}", get(versioned_profile))
        .route(
            "/v1/profile/{identifier}/{version}/{credential_request}",
            get(profile_with_credential),
        )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateProfileRequest {
    #[serde(with = "crate::base64::bytes")]
    commitment: Vec<u8>,
    version: String,
    #[serde(default, with = "crate::base64::option")]
    name: Option<Vec<u8>>,
    #[serde(default, with = "crate::base64::option")]
    about_emoji: Option<Vec<u8>>,
    #[serde(default, with = "crate::base64::option")]
    about: Option<Vec<u8>>,
    #[serde(default, with = "crate::base64::option")]
    payment_address: Option<Vec<u8>>,
    #[serde(default, with = "crate::base64::option")]
    phone_number_sharing: Option<Vec<u8>>,
    #[serde(default, rename = "avatar")]
    has_avatar: bool,
    #[serde(default)]
    same_avatar: bool,
}

/// What a profile update does to the avatar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AvatarChange {
    Unchanged,
    Clear,
    Update,
}

impl CreateProfileRequest {
    fn avatar_change(&self) -> AvatarChange {
        match (self.has_avatar, self.same_avatar) {
            (false, _) => AvatarChange::Clear,
            (true, false) => AvatarChange::Update,
            (true, true) => AvatarChange::Unchanged,
        }
    }

    /// Checks field sizes the way the reference server does. Encrypted fields
    /// are padded to fixed sizes, so other sizes point to a broken client.
    fn is_valid(&self) -> bool {
        let size_in = |field: &Option<Vec<u8>>, sizes: &[usize]| {
            sizes.contains(&field.as_ref().map_or(0, Vec::len))
        };
        self.version.len() == VERSION_LENGTH
            && self.version.bytes().all(|byte| byte.is_ascii_hexdigit())
            && size_in(&self.name, &[81, 285])
            && size_in(&self.about_emoji, &[0, 60])
            && size_in(&self.about, &[0, 156, 282, 540])
            && size_in(&self.payment_address, &[0, 582])
            && size_in(&self.phone_number_sharing, &[0, 29])
    }
}

/// Form with which the client uploads a new avatar.
#[derive(Debug, Serialize)]
struct AvatarUploadForm {
    key: String,
    credential: String,
    acl: String,
    algorithm: String,
    date: String,
    policy: String,
    signature: String,
}

async fn set_profile(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Json(request): Json<CreateProfileRequest>,
) -> ApiResult<Response> {
    if !request.is_valid() {
        return Err(ApiError::unprocessable());
    }
    zkgroup::deserialize::<ProfileKeyCommitment>(&request.commitment)
        .map_err(|_| ApiError::bad_request())?;
    state
        .db
        .account(auth.aci)
        .await?
        .ok_or_else(ApiError::unauthorized)?;

    let version = request.version.to_ascii_lowercase();
    let current_avatar = state
        .db
        .profile(auth.aci, &version)
        .await?
        .and_then(|profile| profile.avatar)
        .filter(|avatar| avatar.starts_with(AVATAR_PREFIX));
    let change = request.avatar_change();
    let avatar = match change {
        AvatarChange::Unchanged => current_avatar.clone(),
        AvatarChange::Clear => None,
        AvatarChange::Update => Some(new_avatar_name()),
    };

    let profile = Profile {
        version,
        name: request.name,
        about_emoji: request.about_emoji,
        about: request.about,
        payment_address: request.payment_address,
        phone_number_sharing: request.phone_number_sharing,
        avatar: avatar.clone(),
        commitment: request.commitment,
    };
    state.db.set_profile(auth.aci, &profile).await?;
    if change != AvatarChange::Unchanged
        && let Some(old) = current_avatar
    {
        state.files.delete(&old).await?;
    }

    match (change, avatar) {
        (AvatarChange::Update, Some(key)) => {
            let now = now_millis() / 1000;
            let signed = state.upload_signer.sign(&key, MAX_UPLOAD_SIZE, now);
            Ok(Json(AvatarUploadForm {
                key,
                credential: "signal-server-rs".to_owned(),
                acl: "private".to_owned(),
                algorithm: crate::upload::ALGORITHM.to_owned(),
                date: now.to_string(),
                policy: signed.policy,
                signature: signed.signature,
            })
            .into_response())
        }
        _ => Ok(StatusCode::OK.into_response()),
    }
}

/// Deletes avatar files of profiles that no longer exist. Failures are only
/// logged, since the profiles are gone either way.
pub(super) async fn delete_avatars(state: &AppState, avatars: &[String]) {
    for avatar in avatars {
        if let Err(error) = state.files.delete(avatar).await {
            tracing::warn!(%error, avatar, "failed to delete avatar");
        }
    }
}

/// Generates the object name for a new avatar.
fn new_avatar_name() -> String {
    let mut id = [0u8; 16];
    rand::rng().fill_bytes(&mut id);
    format!("{AVATAR_PREFIX}{}", crate::base64::encode_url(id))
}

/// Profile fields that do not depend on the profile version.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BaseProfile {
    #[serde(with = "crate::base64::bytes")]
    identity_key: Vec<u8>,
    #[serde(with = "crate::base64::option")]
    unidentified_access: Option<Vec<u8>>,
    unrestricted_unidentified_access: bool,
    capabilities: BTreeMap<&'static str, bool>,
    badges: Vec<serde_json::Value>,
    uuid: ServiceId,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VersionedProfile {
    #[serde(flatten)]
    base: BaseProfile,
    #[serde(with = "crate::base64::option")]
    name: Option<Vec<u8>>,
    #[serde(with = "crate::base64::option")]
    about: Option<Vec<u8>>,
    #[serde(with = "crate::base64::option")]
    about_emoji: Option<Vec<u8>>,
    avatar: Option<String>,
    #[serde(with = "crate::base64::option")]
    payment_address: Option<Vec<u8>>,
    #[serde(with = "crate::base64::option")]
    phone_number_sharing: Option<Vec<u8>>,
}

#[derive(Debug, Serialize)]
struct ProfileWithCredential {
    #[serde(flatten)]
    profile: VersionedProfile,
    #[serde(with = "crate::base64::option")]
    credential: Option<Vec<u8>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CredentialQuery {
    credential_type: Option<String>,
}

/// Checksum of an unidentified access key, with which a client checks that the
/// key it derived from a profile key is the one the account uses.
fn access_key_checksum(key: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any key length works");
    mac.update(&[0u8; 32]);
    mac.finalize().into_bytes().to_vec()
}

/// Finds the target of a profile request and checks that the requester may see
/// it: authenticated devices may see any profile, others need the target's
/// access key.
async fn authorized_target(
    state: &AppState,
    auth: Option<AuthenticatedDevice>,
    access_key: Option<&str>,
    target: ServiceId,
) -> ApiResult<Account> {
    if let Some(auth) = auth {
        state.limit(Limit::Profile, auth.aci)?;
    }
    let account = state.db.account_by_service_id(target).await?;
    match (auth, access_key, account) {
        (Some(_), _, Some(account)) => Ok(account),
        (Some(_), _, None) => Err(ApiError::not_found()),
        (None, Some(key), Some(account))
            if unidentified_access_allowed(&account, target.kind, key) =>
        {
            Ok(account)
        }
        (None, _, _) => Err(ApiError::unauthorized()),
    }
}

/// Parses a path identifier that must be an ACI.
fn parse_aci(identifier: &str) -> ApiResult<ServiceId> {
    identifier
        .parse::<ServiceId>()
        .ok()
        .filter(|id| id.kind == IdentityType::Aci)
        .ok_or_else(ApiError::bad_request)
}

fn access_key(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(UNIDENTIFIED_ACCESS_KEY)
        .and_then(|value| value.to_str().ok())
}

async fn base_profile(
    state: &AppState,
    account: &Account,
    kind: IdentityType,
) -> ApiResult<BaseProfile> {
    let devices = state.db.devices(account.aci).await?;
    Ok(match kind {
        IdentityType::Aci => BaseProfile {
            identity_key: account.aci_identity_key.clone(),
            unidentified_access: account
                .settings
                .unidentified_access_key
                .as_deref()
                .map(access_key_checksum),
            unrestricted_unidentified_access: account.settings.unrestricted_unidentified_access,
            capabilities: profile_capabilities(&devices),
            badges: Vec::new(),
            uuid: ServiceId::aci(account.aci),
        },
        IdentityType::Pni => BaseProfile {
            identity_key: account.pni_identity_key.clone(),
            unidentified_access: None,
            unrestricted_unidentified_access: false,
            capabilities: profile_capabilities(&devices),
            badges: Vec::new(),
            uuid: ServiceId::pni(account.pni),
        },
    })
}

async fn versioned(
    state: &AppState,
    account: &Account,
    profile: Option<&Profile>,
) -> ApiResult<VersionedProfile> {
    let base = base_profile(state, account, IdentityType::Aci).await?;
    // The payment address is only shown for the current version, or if the
    // account never set one.
    let is_current = |profile: &&Profile| {
        account
            .current_profile_version
            .as_ref()
            .is_none_or(|current| *current == profile.version)
    };
    Ok(VersionedProfile {
        base,
        name: profile.and_then(|p| p.name.clone()),
        about: profile.and_then(|p| p.about.clone()),
        about_emoji: profile.and_then(|p| p.about_emoji.clone()),
        avatar: profile.and_then(|p| p.avatar.clone()),
        payment_address: profile
            .filter(is_current)
            .and_then(|p| p.payment_address.clone()),
        phone_number_sharing: profile.and_then(|p| p.phone_number_sharing.clone()),
    })
}

async fn unversioned_profile(
    State(state): State<AppState>,
    auth: Option<AuthenticatedDevice>,
    headers: HeaderMap,
    Path(identifier): Path<String>,
) -> ApiResult<Json<BaseProfile>> {
    let target: ServiceId = identifier.parse().map_err(|_| ApiError::bad_request())?;
    let access_key = access_key(&headers);
    let account = match group_send_token(&headers)? {
        Some(token) => {
            if access_key.is_some() {
                return Err(ApiError::bad_request());
            }
            verify_group_send_token(&state, &token, [target])?;
            state
                .db
                .account_by_service_id(target)
                .await?
                .ok_or_else(ApiError::not_found)?
        }
        None => {
            // PNIs never accept access keys.
            let access_key = access_key.filter(|_| target.kind == IdentityType::Aci);
            authorized_target(&state, auth, access_key, target).await?
        }
    };
    Ok(Json(base_profile(&state, &account, target.kind).await?))
}

async fn versioned_profile(
    State(state): State<AppState>,
    auth: Option<AuthenticatedDevice>,
    headers: HeaderMap,
    Path((identifier, version)): Path<(String, String)>,
) -> ApiResult<Json<VersionedProfile>> {
    let target = parse_aci(&identifier)?;
    let account = authorized_target(&state, auth, access_key(&headers), target).await?;
    let profile = state
        .db
        .profile(account.aci, &version.to_ascii_lowercase())
        .await?;
    Ok(Json(versioned(&state, &account, profile.as_ref()).await?))
}

async fn profile_with_credential(
    State(state): State<AppState>,
    auth: Option<AuthenticatedDevice>,
    headers: HeaderMap,
    Path((identifier, version, credential_request)): Path<(String, String, String)>,
    Query(query): Query<CredentialQuery>,
) -> ApiResult<Json<ProfileWithCredential>> {
    if query.credential_type.as_deref() != Some(EXPIRING_PROFILE_KEY) {
        return Err(ApiError::bad_request());
    }
    let target = parse_aci(&identifier)?;
    let account = authorized_target(&state, auth, access_key(&headers), target).await?;
    let profile = state
        .db
        .profile(account.aci, &version.to_ascii_lowercase())
        .await?;

    // Credentials are only issued for the current version.
    let credential = match &profile {
        Some(profile) if account.current_profile_version.as_ref() == Some(&profile.version) => {
            Some(issue_credential(
                &state,
                account.aci,
                profile,
                &credential_request,
            )?)
        }
        _ => None,
    };
    Ok(Json(ProfileWithCredential {
        profile: versioned(&state, &account, profile.as_ref()).await?,
        credential,
    }))
}

/// Issues an expiring profile key credential for the profile key that the
/// profile's commitment was made with.
fn issue_credential(
    state: &AppState,
    aci: uuid::Uuid,
    profile: &Profile,
    request: &str,
) -> ApiResult<Vec<u8>> {
    let request = hex::decode(request).map_err(|_| ApiError::bad_request())?;
    let request: ProfileKeyCredentialRequest =
        zkgroup::deserialize(&request).map_err(|_| ApiError::bad_request())?;
    let commitment: ProfileKeyCommitment = zkgroup::deserialize(&profile.commitment)
        .map_err(|_| anyhow::anyhow!("stored profile key commitment is invalid"))?;

    let now = u64::try_from(now_millis() / 1000).unwrap_or_default();
    let expiration = now + CREDENTIAL_LIFETIME;
    let expiration = expiration - expiration % (24 * 60 * 60);
    let mut randomness = [0u8; zkgroup::RANDOMNESS_LEN];
    rand::rng().fill_bytes(&mut randomness);
    let response = state
        .keys
        .zkgroup
        .issue_expiring_profile_key_credential(
            randomness,
            &request,
            Aci::from(aci),
            commitment,
            zkgroup::Timestamp::from_epoch_seconds(expiration),
        )
        .map_err(|_| ApiError::bad_request())?;
    Ok(zkgroup::serialize(&response))
}

#[derive(Debug, Deserialize)]
struct IdentityCheckRequest {
    elements: Vec<IdentityCheck>,
}

#[derive(Debug, Deserialize)]
struct IdentityCheck {
    uuid: ServiceId,
    #[serde(with = "crate::base64::bytes")]
    fingerprint: Vec<u8>,
}

#[derive(Debug, Serialize)]
struct IdentityCheckResponse {
    elements: Vec<IdentityMismatch>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IdentityMismatch {
    uuid: ServiceId,
    #[serde(with = "crate::base64::bytes")]
    identity_key: Vec<u8>,
}

/// Fingerprint of an identity key: the first four bytes of its SHA-256 hash.
fn fingerprint(identity_key: &[u8]) -> [u8; FINGERPRINT_LENGTH] {
    let digest = Sha256::digest(identity_key);
    let mut fingerprint = [0u8; FINGERPRINT_LENGTH];
    fingerprint.copy_from_slice(&digest[..FINGERPRINT_LENGTH]);
    fingerprint
}

/// Checks the identity keys that a client has stored for its contacts, and
/// returns the current keys of those that changed. Unknown accounts are
/// skipped. This needs no credentials, since identity keys are public.
async fn batch_identity_check(
    State(state): State<AppState>,
    Json(request): Json<IdentityCheckRequest>,
) -> ApiResult<Json<IdentityCheckResponse>> {
    if request.elements.len() > MAX_IDENTITY_CHECKS
        || request
            .elements
            .iter()
            .any(|check| check.fingerprint.len() != FINGERPRINT_LENGTH)
    {
        return Err(ApiError::unprocessable());
    }
    let mut elements = Vec::new();
    for check in request.elements {
        let Some(account) = state.db.account_by_service_id(check.uuid).await? else {
            continue;
        };
        let identity_key = match check.uuid.kind {
            IdentityType::Aci => account.aci_identity_key,
            IdentityType::Pni => account.pni_identity_key,
        };
        if fingerprint(&identity_key) != check.fingerprint.as_slice() {
            elements.push(IdentityMismatch {
                uuid: check.uuid,
                identity_key,
            });
        }
    }
    Ok(Json(IdentityCheckResponse { elements }))
}

#[cfg(test)]
mod tests {
    use super::super::auth::GROUP_SEND_TOKEN;
    use super::super::test_util::{TestAccount, TestServer};
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use serde_json::{Value, json};
    use zkgroup::profiles::{ExpiringProfileKeyCredentialResponse, ProfileKey};

    /// Access key that test accounts register with.
    const ACCESS_KEY: [u8; 16] = [7; 16];

    struct Keys {
        profile_key: ProfileKey,
        aci: Aci,
    }

    impl Keys {
        fn new(account: &TestAccount) -> Self {
            let mut bytes = [0u8; 32];
            rand::rng().fill_bytes(&mut bytes);
            let uuid: uuid::Uuid = account.aci.parse().unwrap();
            Self {
                profile_key: ProfileKey::generate(bytes),
                aci: Aci::from(uuid),
            }
        }

        fn version(&self) -> String {
            let version = self.profile_key.get_profile_key_version(self.aci);
            String::from_utf8(version.hex_bytes().to_vec()).unwrap()
        }

        fn body(&self, avatar: bool, same_avatar: bool) -> Value {
            let commitment = self.profile_key.get_commitment(self.aci);
            json!({
                "commitment": crate::base64::encode(zkgroup::serialize(&commitment)),
                "version": self.version(),
                "name": crate::base64::encode([1u8; 81]),
                "about": crate::base64::encode([2u8; 156]),
                "aboutEmoji": crate::base64::encode([3u8; 60]),
                "paymentAddress": crate::base64::encode([4u8; 582]),
                "phoneNumberSharing": crate::base64::encode([5u8; 29]),
                "avatar": avatar,
                "sameAvatar": same_avatar,
                "badgeIds": [],
            })
        }
    }

    async fn set(server: &TestServer, account: &TestAccount, body: Value) -> (StatusCode, Value) {
        server
            .json(Method::PUT, "/v1/profile", Some(&account.auth), Some(body))
            .await
    }

    async fn get_with(
        server: &TestServer,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let mut request = Request::get(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let (status, body) = server.send(request.body(Body::empty()).unwrap()).await;
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn set_and_fetch_profile() {
        let server = TestServer::new().await;
        let alice = server.register_account("+14155550100").await;
        let bob = server.register_account("+14155550101").await;
        let keys = Keys::new(&alice);

        let (status, body) = set(&server, &alice, keys.body(false, false)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, Value::Null);

        let path = format!("/v1/profile/{}/{}", alice.aci, keys.version());
        let key = crate::base64::encode(ACCESS_KEY);
        let (status, own) = get_with(&server, &path, &[("authorization", &alice.auth)]).await;
        assert_eq!(status, StatusCode::OK, "{own}");
        let (status, shared) = get_with(&server, &path, &[(UNIDENTIFIED_ACCESS_KEY, &key)]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(own, shared);
        assert_eq!(own["name"], crate::base64::encode([1u8; 81]));
        assert_eq!(own["about"], crate::base64::encode([2u8; 156]));
        assert_eq!(own["aboutEmoji"], crate::base64::encode([3u8; 60]));
        assert_eq!(own["paymentAddress"], crate::base64::encode([4u8; 582]));
        assert_eq!(own["phoneNumberSharing"], crate::base64::encode([5u8; 29]));
        assert_eq!(own["avatar"], Value::Null);
        assert_eq!(own["uuid"], alice.aci);
        assert_eq!(
            own["identityKey"],
            crate::base64::encode(alice.aci_identity.identity_key().serialize())
        );
        assert_eq!(
            own["unidentifiedAccess"],
            crate::base64::encode(access_key_checksum(&ACCESS_KEY))
        );
        assert_eq!(own["unrestrictedUnidentifiedAccess"], false);
        assert_eq!(own["capabilities"]["usernameChangeSyncMessage"], true);
        assert_eq!(own["badges"], json!([]));

        // An unknown version still describes the account.
        let other = format!("/v1/profile/{}/{}", alice.aci, "0".repeat(64));
        let (status, body) = get_with(&server, &other, &[("authorization", &bob.auth)]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["name"], Value::Null);
        assert_eq!(body["uuid"], alice.aci);

        let wrong = crate::base64::encode([8u8; 16]);
        let (status, _) = get_with(&server, &path, &[(UNIDENTIFIED_ACCESS_KEY, &wrong)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = get_with(&server, &path, &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let unknown = format!("/v1/profile/{}/{}", uuid::Uuid::new_v4(), keys.version());
        let (status, _) = get_with(&server, &unknown, &[("authorization", &bob.auth)]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = get_with(&server, &unknown, &[(UNIDENTIFIED_ACCESS_KEY, &key)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let pni = format!("/v1/profile/PNI:{}/{}", alice.pni, keys.version());
        let (status, _) = get_with(&server, &pni, &[("authorization", &bob.auth)]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn payment_address_only_for_current_version() {
        let server = TestServer::new().await;
        let alice = server.register_account("+14155550100").await;
        let old = Keys::new(&alice);
        let new = Keys::new(&alice);
        set(&server, &alice, old.body(false, false)).await;
        set(&server, &alice, new.body(false, false)).await;

        let path = format!("/v1/profile/{}/{}", alice.aci, old.version());
        let (_, body) = get_with(&server, &path, &[("authorization", &alice.auth)]).await;
        assert_eq!(body["name"], crate::base64::encode([1u8; 81]));
        assert_eq!(body["paymentAddress"], Value::Null);
    }

    #[tokio::test]
    async fn rejects_invalid_profiles() {
        let server = TestServer::new().await;
        let alice = server.register_account("+14155550100").await;
        let keys = Keys::new(&alice);

        let (status, _) = server
            .json(
                Method::PUT,
                "/v1/profile",
                None,
                Some(keys.body(false, false)),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let changes = [
            ("version", json!("abc")),
            ("version", json!("x".repeat(64))),
            ("name", Value::Null),
            ("name", json!(crate::base64::encode([1u8; 80]))),
            ("about", json!(crate::base64::encode([1u8; 10]))),
            ("aboutEmoji", json!(crate::base64::encode([1u8; 10]))),
            ("paymentAddress", json!(crate::base64::encode([1u8; 10]))),
            (
                "phoneNumberSharing",
                json!(crate::base64::encode([1u8; 10])),
            ),
        ];
        for (field, value) in changes {
            let mut body = keys.body(false, false);
            body[field] = value;
            let (status, _) = set(&server, &alice, body).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{field}");
        }

        let mut body = keys.body(false, false);
        body["commitment"] = json!(crate::base64::encode([1u8; 97]));
        assert_eq!(set(&server, &alice, body).await.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn avatar_lifecycle() {
        let server = TestServer::new().await;
        let alice = server.register_account("+14155550100").await;
        let keys = Keys::new(&alice);
        let path = format!("/v1/profile/{}/{}", alice.aci, keys.version());

        let (status, form) = set(&server, &alice, keys.body(true, false)).await;
        assert_eq!(status, StatusCode::OK);
        let avatar = form["key"].as_str().unwrap().to_owned();
        assert!(avatar.starts_with(AVATAR_PREFIX));
        let policy = server
            .state
            .upload_signer
            .verify(
                form["policy"].as_str().unwrap(),
                form["signature"].as_str().unwrap(),
                now_millis() / 1000,
            )
            .unwrap();
        assert_eq!(policy.key, avatar);
        assert_eq!(policy.max_size, MAX_UPLOAD_SIZE);
        server.state.files.put(&avatar, b"avatar").await.unwrap();

        let (_, body) = get_with(&server, &path, &[("authorization", &alice.auth)]).await;
        assert_eq!(body["avatar"], avatar);

        // Keeping the avatar needs no new upload.
        let (status, body) = set(&server, &alice, keys.body(true, true)).await;
        assert_eq!((status, body), (StatusCode::OK, Value::Null));
        let (_, body) = get_with(&server, &path, &[("authorization", &alice.auth)]).await;
        assert_eq!(body["avatar"], avatar);

        // Removing it deletes the file.
        set(&server, &alice, keys.body(false, false)).await;
        let (_, body) = get_with(&server, &path, &[("authorization", &alice.auth)]).await;
        assert_eq!(body["avatar"], Value::Null);
        assert_eq!(server.state.files.get(&avatar).await.unwrap(), None);
    }

    #[tokio::test]
    async fn avatars_are_deleted_with_their_account() {
        let server = TestServer::new().await;
        for reregister in [false, true] {
            let alice = server.register_account("+14155550100").await;
            let keys = Keys::new(&alice);
            let (_, form) = set(&server, &alice, keys.body(true, false)).await;
            let avatar = form["key"].as_str().unwrap();
            server.state.files.put(avatar, b"avatar").await.unwrap();

            if reregister {
                server.register_account("+14155550100").await;
            } else {
                let (status, _) = server
                    .json(Method::DELETE, "/v1/accounts/me", Some(&alice.auth), None)
                    .await;
                assert_eq!(status, StatusCode::NO_CONTENT);
            }
            assert_eq!(server.state.files.get(avatar).await.unwrap(), None);
        }
    }

    #[tokio::test]
    async fn issues_expiring_profile_key_credential() {
        let server = TestServer::new().await;
        let alice = server.register_account("+14155550100").await;
        let bob = server.register_account("+14155550101").await;
        let keys = Keys::new(&alice);
        set(&server, &alice, keys.body(false, false)).await;

        let public = server.state.keys.zkgroup.get_public_params();
        let mut randomness = [0u8; zkgroup::RANDOMNESS_LEN];
        rand::rng().fill_bytes(&mut randomness);
        let context = public.create_profile_key_credential_request_context(
            randomness,
            keys.aci,
            keys.profile_key,
        );
        let request = hex::encode(zkgroup::serialize(&context.get_request()));
        let path = format!("/v1/profile/{}/{}/{request}", alice.aci, keys.version());

        let query = format!("{path}?credentialType={EXPIRING_PROFILE_KEY}");
        let (status, body) = get_with(&server, &query, &[("authorization", &bob.auth)]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["name"], crate::base64::encode([1u8; 81]));
        let response: ExpiringProfileKeyCredentialResponse = zkgroup::deserialize(
            &crate::base64::decode(body["credential"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let now = zkgroup::Timestamp::from_epoch_seconds((now_millis() / 1000) as u64);
        let credential = public
            .receive_expiring_profile_key_credential(&context, &response, now)
            .unwrap();
        let expiration = credential.get_expiration_time().epoch_seconds();
        assert_eq!(expiration % (24 * 60 * 60), 0);
        assert!(expiration > now.epoch_seconds() + CREDENTIAL_LIFETIME - 24 * 60 * 60);

        let (status, _) = get_with(&server, &path, &[("authorization", &bob.auth)]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let garbage = format!(
            "/v1/profile/{}/{}/abcd?credentialType={EXPIRING_PROFILE_KEY}",
            alice.aci,
            keys.version()
        );
        let (status, _) = get_with(&server, &garbage, &[("authorization", &bob.auth)]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Older versions come without a credential.
        let newer = Keys::new(&alice);
        set(&server, &alice, newer.body(false, false)).await;
        let (status, body) = get_with(&server, &query, &[("authorization", &bob.auth)]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["credential"], Value::Null);
    }

    #[tokio::test]
    async fn unversioned_profiles() {
        let server = TestServer::new().await;
        let alice = server.register_account("+14155550100").await;
        let bob = server.register_account("+14155550101").await;
        let key = crate::base64::encode(ACCESS_KEY);

        let aci_path = format!("/v1/profile/{}", alice.aci);
        let (status, body) = get_with(&server, &aci_path, &[(UNIDENTIFIED_ACCESS_KEY, &key)]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["uuid"], alice.aci);
        assert!(body.get("name").is_none());

        let pni_path = format!("/v1/profile/PNI:{}", alice.pni);
        let (status, body) = get_with(&server, &pni_path, &[("authorization", &bob.auth)]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["uuid"], format!("PNI:{}", alice.pni));
        assert_eq!(
            body["identityKey"],
            crate::base64::encode(alice.pni_identity.identity_key().serialize())
        );
        assert_eq!(body["unidentifiedAccess"], Value::Null);
        let (status, _) = get_with(&server, &pni_path, &[(UNIDENTIFIED_ACCESS_KEY, &key)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let alice_id: ServiceId = alice.aci.parse().unwrap();
        let bob_id: ServiceId = bob.aci.parse().unwrap();
        let token = server.group_send_token(&[alice_id, bob_id], &[alice_id]);
        let (status, _) = get_with(&server, &aci_path, &[(GROUP_SEND_TOKEN, &token)]).await;
        assert_eq!(status, StatusCode::OK);
        let bob_path = format!("/v1/profile/{}", bob.aci);
        let (status, _) = get_with(&server, &bob_path, &[(GROUP_SEND_TOKEN, &token)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let headers = [
            (GROUP_SEND_TOKEN, token.as_str()),
            (UNIDENTIFIED_ACCESS_KEY, &key),
        ];
        let (status, _) = get_with(&server, &aci_path, &headers).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn batch_identity_check() {
        let server = TestServer::new().await;
        let alice = server.register_account("+14155550100").await;
        let aci_key = alice.aci_identity.identity_key().serialize();
        let pni_key = alice.pni_identity.identity_key().serialize();
        let pni = format!("PNI:{}", alice.pni);
        let unknown = uuid::Uuid::new_v4().to_string();
        let element = |uuid: &str, fingerprint: &[u8]| json!({"uuid": uuid, "fingerprint": crate::base64::encode(fingerprint)});

        let body = json!({"elements": [
            element(&alice.aci, &fingerprint(&aci_key)),
            element(&pni, &fingerprint(&aci_key)),
            element(&unknown, &[0; 4]),
        ]});
        let (status, response) = server.post("/v1/profile/identity_check/batch", body).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(
            response,
            json!({"elements": [
                {"uuid": pni, "identityKey": crate::base64::encode(&pni_key)},
            ]})
        );

        let invalid = json!({"elements": [element(&alice.aci, &[0; 5])]});
        let (status, _) = server
            .post("/v1/profile/identity_check/batch", invalid)
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let elements: Vec<Value> = (0..=MAX_IDENTITY_CHECKS)
            .map(|_| element(&unknown, &[0; 4]))
            .collect();
        let (status, _) = server
            .post(
                "/v1/profile/identity_check/batch",
                json!({"elements": elements}),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
}
