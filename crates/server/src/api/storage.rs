//! Encrypted storage of an account's contacts and settings, which the
//! reference implementation serves from its storage service (`/v1/storage`).
//!
//! The devices of an account keep a manifest and a set of records here, all
//! encrypted with a key derived from the account's master key. Each write
//! carries a manifest with the next version, and a device that lost a race gets
//! the current manifest back. Devices authenticate with credentials that the
//! server hands out to authenticated devices of the account.

use super::protobuf::{decode, protobuf, protobuf_with};
use super::{ApiError, ApiResult, AppState, AuthenticatedDevice, now_millis};
use crate::auth::BasicCredentials;
use crate::db::StorageWrite;
use crate::external::ExternalCredentials;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::Deserialize;
use signal_proto::signal::{ReadOperation, StorageItems, WriteOperation};
use uuid::Uuid;

/// HKDF info for the key of storage service credentials.
pub const CREDENTIAL_INFO: &[u8] = b"signal-server-rs storage service credentials";

/// Most records that one request may read.
const MAX_READ_KEYS: usize = 5120;

/// Most changes that one write may make, counting two for each insert.
const MAX_MUTATIONS: usize = 1_000_000;

/// Largest request body.
const MAX_REQUEST_SIZE: usize = 64 * 1024 * 1024;

/// Routes for the storage service.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/storage/auth", get(credentials))
        .route("/v1/storage", put(write).delete(delete))
        .route("/v1/storage/manifest", get(manifest))
        .route(
            "/v1/storage/manifest/version/{version}",
            get(manifest_if_changed),
        )
        .route("/v1/storage/read", put(read))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_SIZE))
}

fn now_seconds() -> u64 {
    u64::try_from(now_millis() / 1000).unwrap_or_default()
}

/// Issues storage service credentials for the account of the device.
async fn credentials(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
) -> ApiResult<Json<ExternalCredentials>> {
    Ok(Json(
        state
            .storage_credentials
            .issue(&auth.aci.to_string(), now_seconds()),
    ))
}

/// The account of a storage request, authenticated with storage service
/// credentials. Requests without valid credentials, or for an account that no
/// longer exists, get 401.
struct StorageUser(Uuid);

impl FromRequestParts<AppState> for StorageUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let credentials = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(BasicCredentials::parse)
            .filter(|credentials| {
                state.storage_credentials.verify(
                    &credentials.username,
                    &credentials.password,
                    now_seconds(),
                )
            })
            .ok_or_else(ApiError::unauthorized)?;
        let aci = credentials.account().ok_or_else(ApiError::unauthorized)?;
        state
            .db
            .account(aci)
            .await?
            .ok_or_else(ApiError::unauthorized)?;
        Ok(Self(aci))
    }
}

/// Returns the account's manifest, or 404 if it has none.
async fn manifest(
    State(state): State<AppState>,
    StorageUser(aci): StorageUser,
) -> ApiResult<Response> {
    let manifest = state
        .db
        .storage_manifest(aci)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(protobuf(&manifest))
}

/// Returns the account's manifest unless it is at `version`, which the device
/// already has. Gives 204 if there is nothing new.
async fn manifest_if_changed(
    State(state): State<AppState>,
    StorageUser(aci): StorageUser,
    Path(version): Path<u64>,
) -> ApiResult<Response> {
    match state.db.storage_manifest(aci).await? {
        Some(manifest) if manifest.version != version => Ok(protobuf(&manifest)),
        _ => Ok(StatusCode::NO_CONTENT.into_response()),
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WriteQuery {
    #[serde(default = "default_true")]
    send_remote_manifest_on_conflict: bool,
}

/// Replaces the manifest and changes records. A write that is not based on the
/// stored manifest gets 409, with the stored manifest unless the device asked
/// not to receive it.
async fn write(
    State(state): State<AppState>,
    StorageUser(aci): StorageUser,
    Query(query): Query<WriteQuery>,
    body: Bytes,
) -> ApiResult<Response> {
    let operation: WriteOperation = decode(&body)?;
    let manifest = operation
        .manifest
        .as_ref()
        .ok_or_else(ApiError::bad_request)?;
    if i64::try_from(manifest.version).is_err() {
        return Err(ApiError::bad_request());
    }
    let mutations = 2 * operation.insert_item.len() + operation.delete_key.len();
    if mutations > MAX_MUTATIONS {
        return Err(ApiError::status(StatusCode::PAYLOAD_TOO_LARGE));
    }
    let write = StorageWrite {
        manifest,
        inserts: &operation.insert_item,
        deletes: &operation.delete_key,
        clear_all: operation.clear_all,
    };
    match state.db.write_storage(aci, write).await? {
        Ok(()) => Ok(StatusCode::OK.into_response()),
        Err(current) if query.send_remote_manifest_on_conflict => {
            Ok(protobuf_with(StatusCode::CONFLICT, &current))
        }
        Err(_) => Ok(StatusCode::CONFLICT.into_response()),
    }
}

/// Returns the records with the requested keys. Unknown keys are skipped.
async fn read(
    State(state): State<AppState>,
    StorageUser(aci): StorageUser,
    body: Bytes,
) -> ApiResult<Response> {
    let operation: ReadOperation = decode(&body)?;
    if operation.read_key.is_empty() {
        return Err(ApiError::bad_request());
    }
    if operation.read_key.len() > MAX_READ_KEYS {
        return Err(ApiError::status(StatusCode::PAYLOAD_TOO_LARGE));
    }
    let contacts = state.db.storage_items(aci, &operation.read_key).await?;
    Ok(protobuf(&StorageItems { contacts }))
}

/// Deletes the manifest and all records of the account.
async fn delete(
    State(state): State<AppState>,
    StorageUser(aci): StorageUser,
) -> ApiResult<StatusCode> {
    state.db.delete_storage(aci).await?;
    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::protobuf::PROTOBUF;
    use crate::api::test_util::{TestServer, basic_auth};
    use axum::body::Body;
    use axum::http::{Method, Request};
    use signal_proto::Message;
    use signal_proto::signal::{StorageItem, StorageManifest};

    async fn storage_auth(server: &TestServer, auth: &str) -> String {
        let (status, body) = server
            .json(Method::GET, "/v1/storage/auth", Some(auth), None)
            .await;
        assert_eq!(status, StatusCode::OK);
        basic_auth(
            body["username"].as_str().unwrap(),
            body["password"].as_str().unwrap(),
        )
    }

    async fn send(
        server: &TestServer,
        method: Method,
        uri: &str,
        auth: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Vec<u8>) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, auth)
            .header(header::CONTENT_TYPE, PROTOBUF)
            .body(Body::from(body))
            .unwrap();
        server.send(request).await
    }

    fn item(key: u8, value: u8) -> StorageItem {
        StorageItem {
            key: vec![key],
            value: vec![value],
        }
    }

    fn write_operation(version: u64, inserts: Vec<StorageItem>, deletes: Vec<Vec<u8>>) -> Vec<u8> {
        WriteOperation {
            manifest: Some(StorageManifest {
                version,
                value: vec![version as u8],
            }),
            insert_item: inserts,
            delete_key: deletes,
            clear_all: false,
        }
        .encode_to_vec()
    }

    fn read_operation(keys: &[u8]) -> Vec<u8> {
        ReadOperation {
            read_key: keys.iter().map(|&key| vec![key]).collect(),
        }
        .encode_to_vec()
    }

    #[tokio::test]
    async fn issues_credentials_for_the_account() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let (status, body) = server
            .json(Method::GET, "/v1/storage/auth", Some(&account.auth), None)
            .await;
        assert_eq!(status, StatusCode::OK);
        let username = body["username"].as_str().unwrap();
        assert_eq!(username, account.aci);
        let password = body["password"].as_str().unwrap();
        assert!(
            server
                .state
                .storage_credentials
                .verify(username, password, now_seconds())
        );

        let (status, _) = server.get("/v1/storage/auth").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn requires_storage_credentials() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let (status, _) = send(
            &server,
            Method::GET,
            "/v1/storage/manifest",
            &account.auth,
            vec![],
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let auth = storage_auth(&server, &account.auth).await;
        server
            .json(Method::DELETE, "/v1/accounts/me", Some(&account.auth), None)
            .await;
        let (status, _) = send(&server, Method::GET, "/v1/storage/manifest", &auth, vec![]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn write_and_read_records() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let auth = storage_auth(&server, &account.auth).await;

        let (status, _) = send(&server, Method::GET, "/v1/storage/manifest", &auth, vec![]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let first = write_operation(1, vec![item(1, 10), item(2, 20)], vec![]);
        let (status, _) = send(&server, Method::PUT, "/v1/storage", &auth, first.clone()).await;
        assert_eq!(status, StatusCode::OK);

        let (status, body) =
            send(&server, Method::GET, "/v1/storage/manifest", &auth, vec![]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(StorageManifest::decode(body.as_slice()).unwrap().version, 1);
        let (status, _) = send(
            &server,
            Method::GET,
            "/v1/storage/manifest/version/1",
            &auth,
            vec![],
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, body) = send(
            &server,
            Method::GET,
            "/v1/storage/manifest/version/0",
            &auth,
            vec![],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(StorageManifest::decode(body.as_slice()).unwrap().version, 1);

        // A second write of version 1 conflicts and returns the stored manifest.
        let (status, body) = send(&server, Method::PUT, "/v1/storage", &auth, first.clone()).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(StorageManifest::decode(body.as_slice()).unwrap().version, 1);
        let uri = "/v1/storage?sendRemoteManifestOnConflict=false";
        let (status, body) = send(&server, Method::PUT, uri, &auth, first).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(body.is_empty());

        let second = write_operation(2, vec![item(3, 30)], vec![vec![1]]);
        let (status, _) = send(&server, Method::PUT, "/v1/storage", &auth, second).await;
        assert_eq!(status, StatusCode::OK);
        let (status, body) = send(
            &server,
            Method::PUT,
            "/v1/storage/read",
            &auth,
            read_operation(&[1, 2, 3]),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let items = StorageItems::decode(body.as_slice()).unwrap();
        assert_eq!(items.contacts, [item(2, 20), item(3, 30)]);

        let (status, _) = send(&server, Method::DELETE, "/v1/storage", &auth, vec![]).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = send(&server, Method::GET, "/v1/storage/manifest", &auth, vec![]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn rejects_invalid_operations() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let auth = storage_auth(&server, &account.auth).await;

        let no_manifest = WriteOperation::default().encode_to_vec();
        let (status, _) = send(&server, Method::PUT, "/v1/storage", &auth, no_manifest).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = send(&server, Method::PUT, "/v1/storage", &auth, vec![0xFF]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let huge = write_operation(u64::MAX, vec![], vec![]);
        let (status, _) = send(&server, Method::PUT, "/v1/storage", &auth, huge).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = send(
            &server,
            Method::PUT,
            "/v1/storage/read",
            &auth,
            read_operation(&[]),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let many = ReadOperation {
            read_key: vec![vec![0]; MAX_READ_KEYS + 1],
        }
        .encode_to_vec();
        let (status, _) = send(&server, Method::PUT, "/v1/storage/read", &auth, many).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }
}
