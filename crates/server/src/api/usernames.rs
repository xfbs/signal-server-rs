//! Usernames and username links (`/v1/accounts/username_hash`,
//! `/v1/accounts/username_link`).
//!
//! The server only sees hashes of usernames. Clients prove that a hash belongs
//! to a valid username with a zero-knowledge proof when they confirm it. Lookups
//! by hash or link handle are for clients that are not signed in, so they refuse
//! authenticated requests.

use super::{ApiError, ApiResult, AppState, AuthenticatedDevice, ClientIp, now_millis};
use crate::db::{ConfirmError, ConfirmedUsername};
use crate::limits::Limit;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Length of a username hash.
const HASH_LENGTH: usize = 32;

/// Most candidate hashes per reservation.
const MAX_CANDIDATES: usize = 20;

/// Largest encrypted username.
const MAX_ENCRYPTED_USERNAME: usize = 128;

/// Routes for usernames and username links.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/accounts/username_hash", delete(clear_username))
        .route("/v1/accounts/username_hash/reserve", put(reserve))
        .route("/v1/accounts/username_hash/confirm", put(confirm))
        .route("/v1/accounts/username_hash/{hash}", get(lookup))
        .route(
            "/v1/accounts/username_link",
            put(set_link).delete(clear_link),
        )
        .route("/v1/accounts/username_link/{handle}", get(lookup_link))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReserveRequest {
    username_hashes: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReserveResponse {
    #[serde(with = "crate::base64::url")]
    username_hash: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmRequest {
    #[serde(with = "crate::base64::url")]
    username_hash: Vec<u8>,
    #[serde(with = "crate::base64::url")]
    zk_proof: Vec<u8>,
    #[serde(default, with = "crate::base64::url_option")]
    encrypted_username: Option<Vec<u8>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmResponse {
    #[serde(with = "crate::base64::url")]
    username_hash: Vec<u8>,
    username_link_handle: Option<Uuid>,
}

#[derive(Serialize)]
struct AccountIdentifier {
    uuid: Uuid,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncryptedUsername {
    #[serde(with = "crate::base64::url")]
    username_link_encrypted_value: Vec<u8>,
    #[serde(default, skip_serializing)]
    keep_link_handle: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LinkHandle {
    username_link_handle: Uuid,
}

/// Parses a username hash, which must have the right length.
fn parse_hash(hash: &[u8]) -> ApiResult<[u8; HASH_LENGTH]> {
    hash.try_into().map_err(|_| ApiError::unprocessable())
}

/// Rejects requests that carry credentials.
fn require_unauthenticated(auth: Option<AuthenticatedDevice>) -> ApiResult<()> {
    match auth {
        Some(_) => Err(ApiError::bad_request()),
        None => Ok(()),
    }
}

/// Checks the size of an encrypted username.
fn check_encrypted_username(value: &[u8]) -> ApiResult<()> {
    if (1..=MAX_ENCRYPTED_USERNAME).contains(&value.len()) {
        Ok(())
    } else {
        Err(ApiError::unprocessable())
    }
}

async fn reserve(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Json(request): Json<ReserveRequest>,
) -> ApiResult<Json<ReserveResponse>> {
    state.limit(Limit::UsernameReserve, auth.aci)?;
    if !(1..=MAX_CANDIDATES).contains(&request.username_hashes.len()) {
        return Err(ApiError::unprocessable());
    }
    let hashes = request
        .username_hashes
        .iter()
        .map(|hash| {
            let hash = crate::base64::decode_url(hash).map_err(|_| ApiError::unprocessable())?;
            parse_hash(&hash)?;
            Ok(hash)
        })
        .collect::<ApiResult<Vec<_>>>()?;
    let reserved = state
        .db
        .reserve_username_hash(auth.aci, &hashes, now_millis())
        .await?
        .ok_or_else(|| ApiError::status(StatusCode::CONFLICT))?;
    Ok(Json(ReserveResponse {
        username_hash: reserved,
    }))
}

async fn confirm(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Json(request): Json<ConfirmRequest>,
) -> ApiResult<Json<ConfirmResponse>> {
    let hash = parse_hash(&request.username_hash)?;
    if let Some(encrypted) = &request.encrypted_username {
        check_encrypted_username(encrypted)?;
    }
    usernames::Username::verify_proof(&request.zk_proof, hash)
        .map_err(|_| ApiError::unprocessable())?;
    state.limit(Limit::UsernameSet, auth.aci)?;
    let confirmed = state
        .db
        .confirm_username_hash(
            auth.aci,
            &hash,
            request.encrypted_username.as_deref(),
            now_millis(),
        )
        .await?
        .map_err(|error| {
            ApiError::status(match error {
                ConfirmError::NotReserved => StatusCode::CONFLICT,
                ConfirmError::Taken => StatusCode::GONE,
            })
        })?;
    let ConfirmedUsername { hash, link_handle } = confirmed;
    Ok(Json(ConfirmResponse {
        username_hash: hash,
        username_link_handle: link_handle,
    }))
}

async fn clear_username(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
) -> ApiResult<StatusCode> {
    state.db.clear_username_hash(auth.aci, now_millis()).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn lookup(
    State(state): State<AppState>,
    auth: Option<AuthenticatedDevice>,
    ip: ClientIp,
    Path(hash): Path<String>,
) -> ApiResult<Json<AccountIdentifier>> {
    require_unauthenticated(auth)?;
    state.limit(Limit::UsernameLookup, ip)?;
    let hash = crate::base64::decode_url(&hash).map_err(|_| ApiError::unprocessable())?;
    let hash = parse_hash(&hash)?;
    let aci = state
        .db
        .account_by_username_hash(&hash)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(AccountIdentifier { uuid: aci }))
}

async fn set_link(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Json(request): Json<EncryptedUsername>,
) -> ApiResult<Json<LinkHandle>> {
    state.limit(Limit::UsernameLinkOperation, auth.aci)?;
    check_encrypted_username(&request.username_link_encrypted_value)?;
    let handle = state
        .db
        .set_username_link(
            auth.aci,
            &request.username_link_encrypted_value,
            request.keep_link_handle,
        )
        .await?
        .ok_or_else(|| ApiError::status(StatusCode::CONFLICT))?;
    Ok(Json(LinkHandle {
        username_link_handle: handle,
    }))
}

async fn clear_link(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
) -> ApiResult<StatusCode> {
    state.limit(Limit::UsernameLinkOperation, auth.aci)?;
    state.db.clear_username_link(auth.aci).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn lookup_link(
    State(state): State<AppState>,
    auth: Option<AuthenticatedDevice>,
    ip: ClientIp,
    Path(handle): Path<Uuid>,
) -> ApiResult<Json<EncryptedUsername>> {
    require_unauthenticated(auth)?;
    state.limit(Limit::UsernameLinkLookup, ip)?;
    let value = state
        .db
        .encrypted_username(handle)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(EncryptedUsername {
        username_link_encrypted_value: value,
        keep_link_handle: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{TestServer, basic_auth};
    use crate::base64::encode_url_unpadded;
    use axum::http::{Method, StatusCode};
    use serde_json::{Value, json};
    use usernames::Username;

    struct User {
        auth: String,
        aci: String,
    }

    async fn user(server: &TestServer, number: &str) -> User {
        let account = server.register(number, "pw").await;
        let aci = account["uuid"].as_str().unwrap().to_owned();
        User {
            auth: basic_auth(&aci, "pw"),
            aci,
        }
    }

    fn username(name: &str) -> (String, String) {
        let username = Username::new(name).unwrap();
        let proof = username.proof(&[7; 32]).unwrap();
        (
            encode_url_unpadded(username.hash()),
            encode_url_unpadded(proof),
        )
    }

    async fn call(
        server: &TestServer,
        method: Method,
        uri: &str,
        user: Option<&User>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        server
            .json(method, uri, user.map(|user| user.auth.as_str()), body)
            .await
    }

    #[tokio::test]
    async fn reserve_confirm_and_look_up() {
        let server = TestServer::new().await;
        let alice = user(&server, "+14155550100").await;
        let bob = user(&server, "+14155550101").await;
        let (hash, proof) = username("alice.42");

        let (status, body) = call(
            &server,
            Method::PUT,
            "/v1/accounts/username_hash/reserve",
            Some(&alice),
            Some(json!({ "usernameHashes": [hash] })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["usernameHash"], hash);

        let (status, _) = call(
            &server,
            Method::PUT,
            "/v1/accounts/username_hash/reserve",
            Some(&bob),
            Some(json!({ "usernameHashes": [hash] })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        // Bob has not reserved the hash.
        let (status, _) = call(
            &server,
            Method::PUT,
            "/v1/accounts/username_hash/confirm",
            Some(&bob),
            Some(json!({ "usernameHash": hash, "zkProof": proof })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        let (status, body) = call(
            &server,
            Method::PUT,
            "/v1/accounts/username_hash/confirm",
            Some(&alice),
            Some(json!({
                "usernameHash": hash,
                "zkProof": proof,
                "encryptedUsername": encode_url_unpadded(b"secret"),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["usernameHash"], hash);
        let handle = body["usernameLinkHandle"].as_str().unwrap().to_owned();

        let (status, body) = call(
            &server,
            Method::GET,
            "/v1/accounts/whoami",
            Some(&alice),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["usernameHash"], hash);
        assert_eq!(body["usernameLinkHandle"], handle);

        let uri = format!("/v1/accounts/username_hash/{hash}");
        let (status, body) = call(&server, Method::GET, &uri, None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["uuid"], alice.aci);
        let (status, _) = call(&server, Method::GET, &uri, Some(&bob), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let uri = format!("/v1/accounts/username_link/{handle}");
        let (status, body) = call(&server, Method::GET, &uri, None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            json!({ "usernameLinkEncryptedValue": encode_url_unpadded(b"secret") })
        );

        let (status, _) = call(
            &server,
            Method::DELETE,
            "/v1/accounts/username_hash",
            Some(&alice),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let uri = format!("/v1/accounts/username_hash/{hash}");
        let (status, _) = call(&server, Method::GET, &uri, None, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let uri = format!("/v1/accounts/username_link/{handle}");
        let (status, _) = call(&server, Method::GET, &uri, None, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn rejects_bad_hashes_and_proofs() {
        let server = TestServer::new().await;
        let alice = user(&server, "+14155550100").await;
        let (hash, proof) = username("alice.42");
        let (other, _) = username("alice.43");

        for hashes in [
            json!([]),
            json!(["AAAA"]),
            json!(["!"]),
            json!(vec![hash.clone(); 21]),
        ] {
            let (status, _) = call(
                &server,
                Method::PUT,
                "/v1/accounts/username_hash/reserve",
                Some(&alice),
                Some(json!({ "usernameHashes": hashes })),
            )
            .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{hashes}");
        }

        call(
            &server,
            Method::PUT,
            "/v1/accounts/username_hash/reserve",
            Some(&alice),
            Some(json!({ "usernameHashes": [other] })),
        )
        .await;
        // The proof is for a different username.
        let (status, _) = call(
            &server,
            Method::PUT,
            "/v1/accounts/username_hash/confirm",
            Some(&alice),
            Some(json!({ "usernameHash": other, "zkProof": proof })),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let (status, _) = call(
            &server,
            Method::PUT,
            "/v1/accounts/username_hash/confirm",
            Some(&alice),
            Some(json!({ "usernameHash": hash, "zkProof": "AAAA" })),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        let (status, _) = call(
            &server,
            Method::GET,
            "/v1/accounts/username_hash/AAAA",
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn username_links() {
        let server = TestServer::new().await;
        let alice = user(&server, "+14155550100").await;
        let link = |keep: bool| {
            Some(json!({
                "usernameLinkEncryptedValue": encode_url_unpadded(b"secret"),
                "keepLinkHandle": keep,
            }))
        };

        // Without a username there is nothing to link to.
        let (status, _) = call(
            &server,
            Method::PUT,
            "/v1/accounts/username_link",
            Some(&alice),
            link(false),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        let (hash, proof) = username("alice.42");
        call(
            &server,
            Method::PUT,
            "/v1/accounts/username_hash/reserve",
            Some(&alice),
            Some(json!({ "usernameHashes": [hash] })),
        )
        .await;
        let (status, body) = call(
            &server,
            Method::PUT,
            "/v1/accounts/username_hash/confirm",
            Some(&alice),
            Some(json!({ "usernameHash": hash, "zkProof": proof })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["usernameLinkHandle"], Value::Null);

        let (status, body) = call(
            &server,
            Method::PUT,
            "/v1/accounts/username_link",
            Some(&alice),
            link(true),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let handle = body["usernameLinkHandle"].clone();
        let (_, body) = call(
            &server,
            Method::PUT,
            "/v1/accounts/username_link",
            Some(&alice),
            link(true),
        )
        .await;
        assert_eq!(body["usernameLinkHandle"], handle);
        let (_, body) = call(
            &server,
            Method::PUT,
            "/v1/accounts/username_link",
            Some(&alice),
            link(false),
        )
        .await;
        assert_ne!(body["usernameLinkHandle"], handle);
        let handle = body["usernameLinkHandle"].as_str().unwrap().to_owned();

        let (status, _) = call(
            &server,
            Method::PUT,
            "/v1/accounts/username_link",
            Some(&alice),
            Some(json!({ "usernameLinkEncryptedValue": "" })),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        let (status, _) = call(
            &server,
            Method::DELETE,
            "/v1/accounts/username_link",
            Some(&alice),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let uri = format!("/v1/accounts/username_link/{handle}");
        let (status, _) = call(&server, Method::GET, &uri, None, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
