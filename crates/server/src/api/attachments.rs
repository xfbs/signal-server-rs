//! Attachment upload forms (`/v4/attachments`).
//!
//! Before uploading an attachment, a client asks for a form. The form names a
//! random key for the attachment and carries a token that lets the client
//! upload it to this server's CDN 3 with the tus protocol.

use super::auth::AuthenticatedDevice;
use super::tus::{ATTACHMENTS, CDN3_PATH};
use super::{ApiError, ApiResult, AppState, now_millis};
use crate::limits::Limit;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Largest attachment clients can upload, in bytes.
pub const MAX_ATTACHMENT_SIZE: u64 = 100 * 1024 * 1024;

/// How long an upload token can be used, in seconds.
pub const UPLOAD_TOKEN_LIFETIME: i64 = 24 * 60 * 60;

/// The CDN number clients upload attachments to.
const CDN: u32 = 3;

/// Number of random bytes in an attachment key.
const KEY_LEN: usize = 15;

/// Routes for attachment upload forms.
pub fn router() -> Router<AppState> {
    Router::new().route("/v4/attachments/form/upload", get(upload_form))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadFormQuery {
    upload_length: Option<i64>,
}

/// An upload form, as the reference server's `AttachmentDescriptorV3`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct UploadForm {
    cdn: u32,
    key: String,
    headers: BTreeMap<&'static str, String>,
    signed_upload_location: String,
}

/// Generates a random attachment key, as the reference server does.
fn generate_key() -> String {
    let mut bytes = [0; KEY_LEN];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE.encode(bytes)
}

async fn upload_form(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Query(query): Query<UploadFormQuery>,
) -> ApiResult<Json<UploadForm>> {
    state.limit(Limit::Attachment, auth.aci)?;
    let length = query
        .upload_length
        .filter(|length| *length > 0)
        .ok_or_else(ApiError::bad_request)?;
    if length as u64 > MAX_ATTACHMENT_SIZE {
        return Err(ApiError::status(StatusCode::PAYLOAD_TOO_LARGE));
    }
    let key = generate_key();
    let max_size = usize::try_from(length).map_err(anyhow::Error::from)?;
    let token = state.upload_signer.sign_token(
        &format!("{ATTACHMENTS}/{key}"),
        max_size,
        now_millis() / 1000 + UPLOAD_TOKEN_LIFETIME,
    );
    let headers = BTreeMap::from([
        ("Authorization", format!("Bearer {token}")),
        (
            "Upload-Metadata",
            format!("filename {}", crate::base64::encode(&key)),
        ),
    ]);
    Ok(Json(UploadForm {
        cdn: CDN,
        signed_upload_location: format!("{}{CDN3_PATH}/{ATTACHMENTS}", state.config.public_url()),
        key,
        headers,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::test_util::TestServer;
    use axum::http::Method;

    #[test]
    fn keys_are_url_safe() {
        let key = generate_key();
        assert_eq!(key.len(), 20);
        assert!(crate::files::is_valid_name(&format!("attachments/{key}")));
        assert_ne!(key, generate_key());
    }

    #[tokio::test]
    async fn upload_form() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let form = |length: &str| {
            let server = &server;
            let path = format!("/v4/attachments/form/upload{length}");
            let auth = account.auth.clone();
            async move { server.json(Method::GET, &path, Some(&auth), None).await }
        };

        let (status, body) = form("?uploadLength=1000").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["cdn"], 3);
        let key = body["key"].as_str().unwrap();
        assert_eq!(
            body["signedUploadLocation"],
            format!("{}/cdn3/attachments", server.state.config.public_url())
        );
        assert_eq!(
            body["headers"]["Upload-Metadata"],
            format!("filename {}", crate::base64::encode(key))
        );
        let token = body["headers"]["Authorization"]
            .as_str()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap();
        let policy = server
            .state
            .upload_signer
            .verify_token(token, now_millis() / 1000)
            .unwrap();
        assert_eq!(policy.key, format!("attachments/{key}"));
        assert_eq!(policy.max_size, 1000);

        assert_eq!(form("").await.0, StatusCode::BAD_REQUEST);
        assert_eq!(form("?uploadLength=0").await.0, StatusCode::BAD_REQUEST);
        let too_large = format!("?uploadLength={}", MAX_ATTACHMENT_SIZE + 1);
        assert_eq!(form(&too_large).await.0, StatusCode::PAYLOAD_TOO_LARGE);

        let (status, _) = server
            .get("/v4/attachments/form/upload?uploadLength=1")
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
