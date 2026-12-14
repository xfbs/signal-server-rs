//! A minimal CDN for uploaded files (`/cdn0`).
//!
//! Clients download avatars from a CDN and upload them with a pre-signed form.
//! This module plays the part of that CDN: it accepts form uploads that carry a
//! policy signed by this server, and serves the stored files to anyone, since
//! they are encrypted by the clients.

use super::{ApiError, ApiResult, AppState, now_millis};
use crate::files::is_valid_name;
use axum::Router;
use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use serde::Serialize;

/// Path prefix of the CDN routes, which clients use as their CDN 0 URL.
pub const CDN_PATH: &str = "/cdn0";

/// Largest upload the CDN accepts, in bytes.
pub const MAX_UPLOAD_SIZE: usize = 10 * 1024 * 1024;

/// Room for the form fields around the file.
const FORM_OVERHEAD: usize = 64 * 1024;

/// Routes for the CDN.
pub fn router() -> Router<AppState> {
    Router::new()
        .route(CDN_PATH, post(upload))
        .route(&format!("{CDN_PATH}/{{*name}}"), get(download))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD_SIZE + FORM_OVERHEAD))
}

/// Form with which a client uploads one file to the CDN, in the JSON form
/// clients expect.
#[derive(Debug, Serialize)]
pub(super) struct UploadForm {
    key: String,
    credential: String,
    acl: String,
    algorithm: String,
    date: String,
    policy: String,
    signature: String,
}

impl UploadForm {
    /// Creates a form for writing `key` with at most `max_size` bytes.
    pub(super) fn new(state: &AppState, key: String, max_size: usize) -> Self {
        let now = now_millis() / 1000;
        let signed = state.upload_signer.sign(&key, max_size, now);
        Self {
            key,
            credential: "signal-server-rs".to_owned(),
            acl: "private".to_owned(),
            algorithm: crate::upload::ALGORITHM.to_owned(),
            date: now.to_string(),
            policy: signed.policy,
            signature: signed.signature,
        }
    }
}

/// Stores the file of an upload form, after checking the form's policy.
async fn upload(State(state): State<AppState>, mut form: Multipart) -> ApiResult<StatusCode> {
    let mut key: Option<String> = None;
    let mut policy: Option<String> = None;
    let mut signature: Option<String> = None;
    while let Some(mut field) = form
        .next_field()
        .await
        .map_err(|_| ApiError::bad_request())?
    {
        let name = field.name().unwrap_or_default().to_owned();
        if name == "file" {
            // The file comes last, so the policy is known by now.
            let (Some(key), Some(policy), Some(signature)) = (&key, &policy, &signature) else {
                return Err(ApiError::bad_request());
            };
            let policy = state
                .upload_signer
                .verify(policy, signature, now_millis() / 1000)
                .filter(|policy| policy.key == *key)
                .ok_or_else(ApiError::forbidden)?;
            let mut contents = Vec::new();
            while let Some(chunk) = field.chunk().await.map_err(|_| ApiError::bad_request())? {
                contents.extend_from_slice(&chunk);
                if contents.len() > policy.max_size {
                    return Err(ApiError::status(StatusCode::PAYLOAD_TOO_LARGE));
                }
            }
            if contents.is_empty() {
                return Err(ApiError::bad_request());
            }
            state.files.put(&policy.key, &contents).await?;
            return Ok(StatusCode::NO_CONTENT);
        }
        let value = field.text().await.map_err(|_| ApiError::bad_request())?;
        match name.as_str() {
            "key" => key = Some(value),
            "policy" => policy = Some(value),
            "x-amz-signature" => signature = Some(value),
            _ => {}
        }
    }
    Err(ApiError::bad_request())
}

async fn download(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> ApiResult<impl IntoResponse> {
    if !is_valid_name(&name) {
        return Err(ApiError::not_found());
    }
    let contents = state
        .files
        .get(&name)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok((
        [(header::CONTENT_TYPE, "application/octet-stream")],
        contents,
    ))
}

#[cfg(test)]
mod tests {
    use super::super::test_util::TestServer;
    use super::*;
    use axum::body::Body;
    use axum::http::Request;

    const BOUNDARY: &str = "boundary";

    /// Builds a multipart form body from fields and a trailing file.
    fn form(fields: &[(&str, &str)], file: Option<&[u8]>) -> Vec<u8> {
        let mut body = Vec::new();
        for (name, value) in fields {
            body.extend_from_slice(
                format!(
                    "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
                )
                .as_bytes(),
            );
        }
        if let Some(file) = file {
            body.extend_from_slice(
                format!(
                    "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                )
                .as_bytes(),
            );
            body.extend_from_slice(file);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
        body
    }

    async fn post_form(server: &TestServer, body: Vec<u8>) -> StatusCode {
        let request = Request::post(CDN_PATH)
            .header(
                "content-type",
                format!("multipart/form-data; boundary={BOUNDARY}"),
            )
            .body(Body::from(body))
            .unwrap();
        server.send(request).await.0
    }

    #[tokio::test]
    async fn upload_and_download() {
        let server = TestServer::new().await;
        let key = "profiles/abc";
        let signed = server
            .state
            .upload_signer
            .sign(key, 10, now_millis() / 1000);
        let fields = [
            ("acl", "private"),
            ("key", key),
            ("policy", signed.policy.as_str()),
            ("x-amz-signature", signed.signature.as_str()),
        ];

        assert_eq!(
            server.get(&format!("{CDN_PATH}/{key}")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            post_form(&server, form(&fields, Some(b"avatar"))).await,
            StatusCode::NO_CONTENT
        );
        let (status, body) = server.get(&format!("{CDN_PATH}/{key}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "avatar");
    }

    #[tokio::test]
    async fn rejects_invalid_uploads() {
        let server = TestServer::new().await;
        let now = now_millis() / 1000;
        let signed = server.state.upload_signer.sign("profiles/abc", 10, now);
        let upload = async |key: &str, signature: &str, file: Option<&[u8]>| {
            let fields = [
                ("key", key),
                ("policy", signed.policy.as_str()),
                ("x-amz-signature", signature),
            ];
            post_form(&server, form(&fields, file)).await
        };

        let status = upload("profiles/other", &signed.signature, Some(b"x")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            upload("profiles/abc", "00", Some(b"x")).await,
            StatusCode::FORBIDDEN
        );
        let large = [0u8; 11];
        assert_eq!(
            upload("profiles/abc", &signed.signature, Some(&large)).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            upload("profiles/abc", &signed.signature, Some(b"")).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            upload("profiles/abc", &signed.signature, None).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            post_form(&server, form(&[], Some(b"x"))).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            server.get(&format!("{CDN_PATH}/profiles/abc")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            server.get(&format!("{CDN_PATH}/../db.sqlite")).await.0,
            StatusCode::NOT_FOUND
        );
    }
}
