//! Device transfer and account restore (`/v1/devices/restore_account`,
//! `/v1/devices/transfer_archive`).
//!
//! When a user registers on a new phone, the new phone tells the old one how it
//! wants to restore the account's data, for example by a direct transfer
//! between the two phones. The old phone waits for that request under a token
//! the two phones share. When a device is linked, the primary device can
//! upload an archive of its data for the new device and tell it where to find
//! the archive. The server only passes these small values on, and forgets them
//! after an hour.

use super::{ApiError, ApiResult, AppState, AuthenticatedDevice, ClientIp};
use crate::limits::Limit;
use crate::mailbox::Mailbox;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::put;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use uuid::Uuid;

/// How long restore requests and transfer archive locations are kept.
pub const LIFETIME: Duration = Duration::from_secs(60 * 60);

/// Longest restore request token.
const MAX_TOKEN_LEN: usize = 64;

/// Largest device transfer bootstrap data, in bytes.
const MAX_BOOTSTRAP_SIZE: usize = 4096;

/// Longest transfer archive key.
const MAX_ARCHIVE_KEY_LEN: usize = 64;

/// Highest registration ID clients generate.
const MAX_REGISTRATION_ID: u32 = 0x3FFF;

/// Highest device ID.
const MAX_DEVICE_ID: u8 = 127;

/// The device that a transfer archive is for: account, device ID and
/// registration ID, so that a device that was linked again does not get an
/// archive meant for its predecessor.
pub type ArchiveKey = (Uuid, u8, u32);

/// Routes for device transfer.
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/devices/restore_account/{token}",
            put(record_restore_request).get(wait_for_restore_request),
        )
        .route(
            "/v1/devices/transfer_archive",
            put(record_transfer_archive).get(wait_for_transfer_archive),
        )
}

/// How a new device wants to restore the account's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum RestoreMethod {
    RemoteBackup,
    LocalBackup,
    DeviceTransfer,
    Decline,
}

/// A new device's request to restore the account's data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreRequest {
    method: RestoreMethod,
    /// Data that helps the devices connect to each other directly.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "unpadded_option"
    )]
    device_transfer_bootstrap: Option<Vec<u8>>,
}

/// Serde helper for optional bytes as unpadded standard base64, which the
/// reference server writes for restore requests.
mod unpadded_option {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        bytes: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => serializer.serialize_str(&crate::base64::encode_unpadded(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        crate::base64::option::deserialize(deserializer)
    }
}

/// Why the primary device did not upload a transfer archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ArchiveError {
    RelinkRequested,
    ContinueWithoutUpload,
}

/// Where a transfer archive was uploaded, or why it was not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TransferArchive {
    /// The archive is an attachment on a CDN.
    Uploaded { cdn: u32, key: String },
    /// The upload failed.
    Failed { error: ArchiveError },
}

impl TransferArchive {
    fn is_valid(&self) -> bool {
        match self {
            Self::Uploaded { key, .. } => {
                !key.is_empty()
                    && key.len() <= MAX_ARCHIVE_KEY_LEN
                    && crate::base64::decode_url(key).is_ok()
            }
            Self::Failed { .. } => true,
        }
    }
}

#[derive(Debug, Deserialize)]
struct WaitQuery {
    #[serde(default = "default_timeout")]
    timeout: u64,
}

fn default_timeout() -> u64 {
    30
}

impl WaitQuery {
    /// The wait time, which must be between a second and an hour.
    fn timeout(&self) -> ApiResult<Duration> {
        if (1..=3600).contains(&self.timeout) {
            Ok(Duration::from_secs(self.timeout))
        } else {
            Err(ApiError::bad_request())
        }
    }
}

fn check_token(token: &str) -> ApiResult<()> {
    if token.trim().is_empty() || token.len() > MAX_TOKEN_LEN {
        return Err(ApiError::bad_request());
    }
    Ok(())
}

async fn record_restore_request(
    State(state): State<AppState>,
    ip: ClientIp,
    Path(token): Path<String>,
    Json(request): Json<RestoreRequest>,
) -> ApiResult<StatusCode> {
    state.limit(Limit::RecordDeviceTransferRequest, ip)?;
    check_token(&token)?;
    if request
        .device_transfer_bootstrap
        .as_ref()
        .is_some_and(|bootstrap| bootstrap.len() > MAX_BOOTSTRAP_SIZE)
    {
        return Err(ApiError::unprocessable());
    }
    state.restore_requests.put(token, request);
    Ok(StatusCode::NO_CONTENT)
}

async fn wait_for_restore_request(
    State(state): State<AppState>,
    ip: ClientIp,
    Path(token): Path<String>,
    Query(query): Query<WaitQuery>,
) -> ApiResult<Response> {
    state.limit(Limit::WaitForDeviceTransferRequest, ip)?;
    check_token(&token)?;
    let timeout = query.timeout()?;
    Ok(match state.restore_requests.wait(token, timeout).await {
        Some(request) => Json(request).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArchiveUploadedRequest {
    destination_device_id: u8,
    destination_device_registration_id: u32,
    transfer_archive: TransferArchive,
}

async fn record_transfer_archive(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Json(request): Json<ArchiveUploadedRequest>,
) -> ApiResult<StatusCode> {
    state.limit(Limit::UploadTransferArchive, auth.aci)?;
    let valid = (1..=MAX_DEVICE_ID).contains(&request.destination_device_id)
        && request.destination_device_registration_id <= MAX_REGISTRATION_ID
        && request.transfer_archive.is_valid();
    if !valid {
        return Err(ApiError::unprocessable());
    }
    let key = (
        auth.aci,
        request.destination_device_id,
        request.destination_device_registration_id,
    );
    state.transfer_archives.put(key, request.transfer_archive);
    Ok(StatusCode::NO_CONTENT)
}

async fn wait_for_transfer_archive(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Query(query): Query<WaitQuery>,
) -> ApiResult<Response> {
    state.limit(
        Limit::WaitForTransferArchive,
        format!("{}:{}", auth.aci, auth.device_id),
    )?;
    let timeout = query.timeout()?;
    let device = state
        .db
        .device(auth.aci, auth.device_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let key = (
        auth.aci,
        auth.device_id.get(),
        device.settings.registration_id,
    );
    Ok(match state.transfer_archives.wait(key, timeout).await {
        Some(archive) => Json(archive).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

/// Creates the mailboxes for restore requests and transfer archives.
pub fn mailboxes() -> (
    Mailbox<String, RestoreRequest>,
    Mailbox<ArchiveKey, TransferArchive>,
) {
    (Mailbox::new(LIFETIME), Mailbox::new(LIFETIME))
}

#[cfg(test)]
mod tests {
    use super::super::test_util::TestServer;
    use crate::limits::Limit;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    const NUMBER: &str = "+14155550100";

    #[tokio::test]
    async fn restore_request_reaches_waiting_device() {
        let server = TestServer::new().await;
        let waiting = tokio::spawn(
            super::super::router(server.state.clone()).oneshot(
                Request::get("/v1/devices/restore_account/token?timeout=10")
                    .body(Body::empty())
                    .unwrap(),
            ),
        );
        tokio::task::yield_now().await;
        let request = json!({"method": "DEVICE_TRANSFER", "deviceTransferBootstrap": "AQID"});
        let (status, _) = server
            .put("/v1/devices/restore_account/token", request)
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let response = waiting.await.unwrap().unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body,
            json!({"method": "DEVICE_TRANSFER", "deviceTransferBootstrap": "AQID"})
        );
    }

    #[tokio::test]
    async fn stored_restore_request_is_returned_at_once() {
        let server = TestServer::new().await;
        let (status, _) = server
            .put(
                "/v1/devices/restore_account/token",
                json!({"method": "DECLINE"}),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, body) = server.get("/v1/devices/restore_account/token").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"method": "DECLINE"}));
    }

    #[tokio::test]
    async fn bootstrap_is_written_without_padding() {
        let server = TestServer::new().await;
        let request = json!({"method": "DEVICE_TRANSFER", "deviceTransferBootstrap": "AQI="});
        server
            .put("/v1/devices/restore_account/token", request)
            .await;
        let (_, body) = server.get("/v1/devices/restore_account/token").await;
        assert_eq!(body["deviceTransferBootstrap"], "AQI");
    }

    #[tokio::test]
    async fn waiting_without_request_times_out() {
        let server = TestServer::new().await;
        let (status, body) = server
            .get("/v1/devices/restore_account/token?timeout=1")
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(body, Value::Null);
    }

    #[tokio::test]
    async fn invalid_restore_requests_are_rejected() {
        let server = TestServer::new().await;
        let long = "a".repeat(65);
        let (status, _) = server
            .put(
                &format!("/v1/devices/restore_account/{long}"),
                json!({"method": "DECLINE"}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = server
            .put(
                "/v1/devices/restore_account/token",
                json!({"method": "CARRIER_PIGEON"}),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        let bootstrap = crate::base64::encode(vec![0; 4097]);
        let (status, _) = server
            .put(
                "/v1/devices/restore_account/token",
                json!({"method": "DEVICE_TRANSFER", "deviceTransferBootstrap": bootstrap}),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        for timeout in ["0", "3601"] {
            let (status, _) = server
                .get(&format!(
                    "/v1/devices/restore_account/token?timeout={timeout}"
                ))
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn restore_requests_are_rate_limited() {
        let mut server = TestServer::new().await;
        server.limit_to(Limit::RecordDeviceTransferRequest, 1);
        let request = json!({"method": "DECLINE"});
        let (status, _) = server
            .put("/v1/devices/restore_account/token", request.clone())
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _) = server
            .put("/v1/devices/restore_account/token", request)
            .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    async fn put_archive(
        server: &TestServer,
        auth: &str,
        device: u8,
        registration: u32,
        archive: Value,
    ) -> StatusCode {
        let body = json!({
            "destinationDeviceId": device,
            "destinationDeviceRegistrationId": registration,
            "transferArchive": archive,
        });
        let (status, _) = server
            .json(
                Method::PUT,
                "/v1/devices/transfer_archive",
                Some(auth),
                Some(body),
            )
            .await;
        status
    }

    #[tokio::test]
    async fn transfer_archive_reaches_destination_device() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        let archive = json!({"cdn": 3, "key": "abc-_w"});
        let status = put_archive(&server, &account.auth, 1, 1, archive.clone()).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, body) = server
            .json(
                Method::GET,
                "/v1/devices/transfer_archive?timeout=1",
                Some(&account.auth),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, archive);
    }

    #[tokio::test]
    async fn transfer_archive_for_other_registration_is_not_returned() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        let archive = json!({"error": "RELINK_REQUESTED"});
        let status = put_archive(&server, &account.auth, 1, 2, archive).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _) = server
            .json(
                Method::GET,
                "/v1/devices/transfer_archive?timeout=1",
                Some(&account.auth),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn invalid_transfer_archives_are_rejected() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        let valid = json!({"error": "CONTINUE_WITHOUT_UPLOAD"});
        let cases = [
            (0, 1, valid.clone()),
            (128, 1, valid.clone()),
            (2, 0x4000, valid),
            (2, 1, json!({"cdn": 3, "key": ""})),
            (2, 1, json!({"cdn": 3, "key": "a".repeat(65)})),
            (2, 1, json!({"cdn": 3, "key": "not base64!"})),
            (2, 1, json!({"error": "LOST"})),
        ];
        for (device, registration, archive) in cases {
            let status = put_archive(&server, &account.auth, device, registration, archive).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        }
    }

    #[tokio::test]
    async fn transfer_archive_needs_authentication() {
        let server = TestServer::new().await;
        let (status, _) = server.get("/v1/devices/transfer_archive").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
