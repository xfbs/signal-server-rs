//! Resumable attachment uploads and downloads (`/cdn3`).
//!
//! Clients upload attachments to CDN 3 with the tus protocol: a `POST` starts
//! an upload, `PATCH` requests append to it, and a `HEAD` request tells how
//! much has arrived, so that an interrupted upload can resume. Each request
//! carries a bearer token from the attachment upload form, which names the
//! object and limits its size. Finished attachments are served to anyone, as
//! clients encrypt them.

use super::attachments::UPLOAD_TOKEN_LIFETIME;
use super::{ApiError, ApiResult, AppState, now_millis};
use crate::files::is_valid_name;
use crate::upload::Policy;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{head, post};
use futures_util::StreamExt;
use std::time::{Duration, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

/// Path prefix of the routes, which clients use as their CDN 3 URL.
pub const CDN3_PATH: &str = "/cdn3";

/// Directory of finished attachments, which is also the path below
/// [`CDN3_PATH`] that clients upload to and download from.
pub const ATTACHMENTS: &str = "attachments";

/// Directory of uploads in progress.
pub const UPLOADS: &str = "uploads";

/// The tus protocol version this server speaks.
const TUS_VERSION: &str = "1.0.0";

/// Content type of `PATCH` bodies and of uploads that carry data.
const OFFSET_CONTENT_TYPE: &str = "application/offset+octet-stream";

/// Size of the chunks a download is read in.
const READ_CHUNK_SIZE: usize = 64 * 1024;

const TUS_RESUMABLE: HeaderName = HeaderName::from_static("tus-resumable");
const TUS_VERSION_HEADER: HeaderName = HeaderName::from_static("tus-version");
const TUS_EXTENSION: HeaderName = HeaderName::from_static("tus-extension");
const UPLOAD_OFFSET: HeaderName = HeaderName::from_static("upload-offset");
const UPLOAD_LENGTH: HeaderName = HeaderName::from_static("upload-length");
const UPLOAD_DEFER_LENGTH: HeaderName = HeaderName::from_static("upload-defer-length");
const UPLOAD_METADATA: HeaderName = HeaderName::from_static("upload-metadata");

/// Routes for attachment uploads and downloads.
pub fn router() -> Router<AppState> {
    let base = format!("{CDN3_PATH}/{ATTACHMENTS}");
    Router::new()
        .route(&base, post(create).options(options))
        .route(
            &format!("{base}/{{key}}"),
            head(status).patch(append).get(download),
        )
        // Bodies are streamed to disk and limited by the upload's length.
        .layer(DefaultBodyLimit::disable())
}

/// Object names of a finished attachment and of its upload in progress.
fn names(key: &str) -> Option<(String, String)> {
    let name = format!("{ATTACHMENTS}/{key}");
    is_valid_name(&name).then(|| (name, format!("{UPLOADS}/{key}")))
}

/// Progress of an upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    /// Not started.
    Missing,
    /// Started, with the declared length and the bytes received so far.
    Partial { length: Option<u64>, offset: u64 },
    /// Finished, with its length.
    Complete { length: u64 },
}

async fn progress(state: &AppState, name: &str, upload_name: &str) -> anyhow::Result<Progress> {
    if let Some(upload) = state.db.upload(name).await? {
        let offset = state.files.size(upload_name).await?.unwrap_or(0);
        return Ok(Progress::Partial {
            length: upload.length,
            offset,
        });
    }
    Ok(match state.files.size(name).await? {
        Some(length) => Progress::Complete { length },
        None => Progress::Missing,
    })
}

/// Checks the bearer token of a request and returns its policy.
fn authorize(state: &AppState, headers: &HeaderMap) -> ApiResult<Policy> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(ApiError::unauthorized)?;
    state
        .upload_signer
        .verify_token(token, now_millis() / 1000)
        .ok_or_else(ApiError::unauthorized)
}

/// Checks the token of a request for an existing upload of `name`.
fn authorize_for(state: &AppState, headers: &HeaderMap, name: &str) -> ApiResult<Policy> {
    let policy = authorize(state, headers)?;
    if policy.key == name {
        Ok(policy)
    } else {
        Err(ApiError::forbidden())
    }
}

/// Rejects requests for another protocol version.
fn check_version(headers: &HeaderMap) -> Result<(), Response> {
    match headers.get(&TUS_RESUMABLE) {
        Some(version) if version != TUS_VERSION => Err((
            StatusCode::PRECONDITION_FAILED,
            [(TUS_VERSION_HEADER, TUS_VERSION)],
        )
            .into_response()),
        _ => Ok(()),
    }
}

fn header_number(headers: &HeaderMap, name: &HeaderName) -> ApiResult<Option<u64>> {
    headers
        .get(name)
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|value| value.parse().ok())
                .ok_or_else(ApiError::bad_request)
        })
        .transpose()
}

fn has_offset_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value == OFFSET_CONTENT_TYPE)
}

/// Returns the `filename` entry of an `Upload-Metadata` header, which lists
/// comma separated keys with base64 encoded values.
fn metadata_filename(headers: &HeaderMap) -> Option<String> {
    let metadata = headers.get(&UPLOAD_METADATA)?.to_str().ok()?;
    metadata.split(',').find_map(|pair| {
        let (key, value) = pair.trim().split_once(' ')?;
        (key == "filename")
            .then(|| crate::base64::decode(value.trim()).ok())
            .flatten()
            .and_then(|bytes| String::from_utf8(bytes).ok())
    })
}

/// Response headers that report the offset of an upload.
fn offset_headers(offset: u64) -> [(HeaderName, HeaderValue); 2] {
    [
        (TUS_RESUMABLE, HeaderValue::from_static(TUS_VERSION)),
        (UPLOAD_OFFSET, HeaderValue::from(offset)),
    ]
}

/// Describes what the server supports.
async fn options() -> impl IntoResponse {
    (
        StatusCode::NO_CONTENT,
        [
            (TUS_RESUMABLE, TUS_VERSION),
            (TUS_VERSION_HEADER, TUS_VERSION),
            (
                TUS_EXTENSION,
                "creation,creation-with-upload,creation-defer-length",
            ),
        ],
    )
}

/// Starts an upload, optionally with its first bytes.
async fn create(State(state): State<AppState>, headers: HeaderMap, body: Body) -> Response {
    if let Err(response) = check_version(&headers) {
        return response;
    }
    create_upload(state, headers, body)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn create_upload(state: AppState, headers: HeaderMap, body: Body) -> ApiResult<Response> {
    let policy = authorize(&state, &headers)?;
    let key = policy
        .key
        .strip_prefix(&format!("{ATTACHMENTS}/"))
        .ok_or_else(ApiError::forbidden)?;
    let (name, upload_name) = names(key).ok_or_else(ApiError::forbidden)?;
    if metadata_filename(&headers).as_deref() != Some(key) {
        return Err(ApiError::bad_request());
    }
    let length = match header_number(&headers, &UPLOAD_LENGTH)? {
        Some(length) => Some(length),
        None if headers
            .get(&UPLOAD_DEFER_LENGTH)
            .is_some_and(|value| value == "1") =>
        {
            None
        }
        None => return Err(ApiError::bad_request()),
    };
    if length.is_some_and(|length| length > policy.max_size as u64) {
        return Err(ApiError::status(StatusCode::PAYLOAD_TOO_LARGE));
    }

    let _lock = state
        .upload_locks
        .try_lock(&name)
        .ok_or_else(|| ApiError::status(StatusCode::CONFLICT))?;
    if state.files.size(&name).await?.is_some()
        || !state.db.create_upload(&name, length, now_millis()).await?
    {
        return Err(ApiError::status(StatusCode::CONFLICT));
    }
    state.files.open_append(&upload_name).await?;

    let mut offset = 0;
    if has_offset_content_type(&headers) {
        offset = receive(&state, &upload_name, 0, length, &policy, body).await?;
        if length == Some(offset) {
            finish(&state, &name, &upload_name).await?;
        }
    }
    let location = format!(
        "{}{CDN3_PATH}/{ATTACHMENTS}/{key}",
        state.config.public_url()
    );
    let location = HeaderValue::from_str(&location).map_err(anyhow::Error::from)?;
    Ok((
        StatusCode::CREATED,
        [(header::LOCATION, location)],
        offset_headers(offset),
    )
        .into_response())
}

/// Reports the progress of an upload. Without a token, reports the size of
/// a finished attachment instead, like a `HEAD` request for a download.
async fn status(
    State(state): State<AppState>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let (name, upload_name) = names(&key).ok_or_else(ApiError::not_found)?;
    if !headers.contains_key(header::AUTHORIZATION) {
        let length = state
            .files
            .size(&name)
            .await?
            .ok_or_else(ApiError::not_found)?;
        return Ok([(header::CONTENT_LENGTH, length)].into_response());
    }
    authorize_for(&state, &headers, &name)?;
    let (offset, length) = match progress(&state, &name, &upload_name).await? {
        Progress::Missing => return Err(ApiError::not_found()),
        Progress::Partial { length, offset } => (offset, length),
        Progress::Complete { length } => (length, Some(length)),
    };
    let length_header = match length {
        Some(length) => (UPLOAD_LENGTH, HeaderValue::from(length)),
        None => (UPLOAD_DEFER_LENGTH, HeaderValue::from_static("1")),
    };
    Ok((
        [
            length_header,
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        offset_headers(offset),
    )
        .into_response())
}

/// Appends to an upload at the offset the client names.
async fn append(
    State(state): State<AppState>,
    Path(key): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if let Err(response) = check_version(&headers) {
        return response;
    }
    append_upload(state, key, headers, body)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn append_upload(
    state: AppState,
    key: String,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Response> {
    let (name, upload_name) = names(&key).ok_or_else(ApiError::not_found)?;
    let policy = authorize_for(&state, &headers, &name)?;
    if !has_offset_content_type(&headers) {
        return Err(ApiError::status(StatusCode::UNSUPPORTED_MEDIA_TYPE));
    }
    let requested = header_number(&headers, &UPLOAD_OFFSET)?.ok_or_else(ApiError::bad_request)?;
    let declared = header_number(&headers, &UPLOAD_LENGTH)?;

    let _lock = state
        .upload_locks
        .try_lock(&name)
        .ok_or_else(|| ApiError::status(StatusCode::CONFLICT))?;
    let (mut length, offset) = match progress(&state, &name, &upload_name).await? {
        Progress::Missing => return Err(ApiError::not_found()),
        Progress::Complete { length } if requested == length => {
            return Ok((StatusCode::NO_CONTENT, offset_headers(length)).into_response());
        }
        Progress::Complete { .. } => return Err(ApiError::status(StatusCode::CONFLICT)),
        Progress::Partial { length, offset } => (length, offset),
    };
    if requested != offset {
        return Err(ApiError::status(StatusCode::CONFLICT));
    }
    match (length, declared) {
        (None, Some(declared)) => {
            if declared > policy.max_size as u64 || declared < offset {
                return Err(ApiError::status(StatusCode::PAYLOAD_TOO_LARGE));
            }
            state.db.set_upload_length(&name, declared).await?;
            length = Some(declared);
        }
        (Some(length), Some(declared)) if length != declared => {
            return Err(ApiError::bad_request());
        }
        _ => {}
    }

    let offset = receive(&state, &upload_name, offset, length, &policy, body).await?;
    if length == Some(offset) {
        finish(&state, &name, &upload_name).await?;
    }
    Ok((StatusCode::NO_CONTENT, offset_headers(offset)).into_response())
}

/// Appends a request body to an upload that has `offset` bytes, and returns
/// the new offset.
///
/// If the client goes away, the bytes that arrived are kept so that the upload
/// can resume. A body that would grow the upload past its length or the
/// token's limit is discarded.
async fn receive(
    state: &AppState,
    upload_name: &str,
    offset: u64,
    length: Option<u64>,
    policy: &Policy,
    body: Body,
) -> ApiResult<u64> {
    let limit = length.unwrap_or(policy.max_size as u64);
    let mut file = state.files.open_append(upload_name).await?;
    let mut stream = body.into_data_stream();
    let mut received = offset;
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            break;
        };
        received += chunk.len() as u64;
        if received > limit {
            drop(file);
            state.files.truncate(upload_name, offset).await?;
            return Err(ApiError::status(StatusCode::PAYLOAD_TOO_LARGE));
        }
        file.write_all(&chunk).await.map_err(anyhow::Error::from)?;
    }
    file.flush().await.map_err(anyhow::Error::from)?;
    Ok(received)
}

/// Moves a complete upload to its final place.
async fn finish(state: &AppState, name: &str, upload_name: &str) -> anyhow::Result<()> {
    state.files.rename(upload_name, name).await?;
    state.db.delete_upload(name).await?;
    Ok(())
}

/// How long finished attachments are kept, in milliseconds.
pub const ATTACHMENT_RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// Deletes attachments older than [`ATTACHMENT_RETENTION_MS`] and uploads
/// that started too long ago to be completed with their token. `now` is in
/// milliseconds since the epoch.
pub async fn collect_garbage(state: &AppState, now: i64) -> anyhow::Result<()> {
    let upload_cutoff = now - (UPLOAD_TOKEN_LIFETIME + 60) * 1000;
    for name in state.db.uploads_started_before(upload_cutoff).await? {
        let Some(key) = name.strip_prefix(&format!("{ATTACHMENTS}/")) else {
            continue;
        };
        if let Some((_, upload_name)) = names(key) {
            state.files.delete(&upload_name).await?;
        }
        state.db.delete_upload(&name).await?;
        tracing::debug!(name, "abandoned upload deleted");
    }

    let cutoff = UNIX_EPOCH + Duration::from_millis(u64::try_from(now - ATTACHMENT_RETENTION_MS)?);
    let deleted = state.files.delete_older_than(ATTACHMENTS, cutoff).await?;
    if !deleted.is_empty() {
        tracing::info!(count = deleted.len(), "expired attachments deleted");
    }
    Ok(())
}

/// Serves a finished attachment, or the part of it that a `Range` header asks
/// for.
async fn download(
    State(state): State<AppState>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let (name, _) = names(&key).ok_or_else(ApiError::not_found)?;
    let mut file = state
        .files
        .open(&name)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let size = file.metadata().await.map_err(anyhow::Error::from)?.len();
    let range = match headers.get(header::RANGE) {
        None => None,
        Some(value) => match value
            .to_str()
            .ok()
            .and_then(|value| parse_range(value, size))
        {
            Some(range) => Some(range),
            None => {
                return Ok((
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    [(header::CONTENT_RANGE, format!("bytes */{size}"))],
                )
                    .into_response());
            }
        },
    };
    let (start, end) = range.unwrap_or((0, size));
    file.seek(std::io::SeekFrom::Start(start))
        .await
        .map_err(anyhow::Error::from)?;
    let body = Body::from_stream(read_chunks(file, end - start));
    let mut response = (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            ),
            (header::ACCEPT_RANGES, HeaderValue::from_static("bytes")),
            (header::CONTENT_LENGTH, HeaderValue::from(end - start)),
        ],
        body,
    )
        .into_response();
    if range.is_some() {
        *response.status_mut() = StatusCode::PARTIAL_CONTENT;
        let content_range = format!("bytes {start}-{}/{size}", end - 1);
        response.headers_mut().insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&content_range).map_err(anyhow::Error::from)?,
        );
    }
    Ok(response)
}

/// Streams `remaining` bytes from `file` in chunks.
fn read_chunks(
    file: tokio::fs::File,
    remaining: u64,
) -> impl futures_util::Stream<Item = std::io::Result<Bytes>> {
    futures_util::stream::unfold((file, remaining), |(mut file, remaining)| async move {
        if remaining == 0 {
            return None;
        }
        let mut buffer =
            vec![0; READ_CHUNK_SIZE.min(usize::try_from(remaining).unwrap_or(usize::MAX))];
        match file.read(&mut buffer).await {
            Ok(0) => None,
            Ok(read) => {
                buffer.truncate(read);
                Some((Ok(Bytes::from(buffer)), (file, remaining - read as u64)))
            }
            Err(error) => Some((Err(error), (file, 0))),
        }
    })
}

/// Parses a single byte range of a `Range` header for a file of `size`
/// bytes, and returns its start and exclusive end. Returns `None` for ranges
/// that are malformed or outside the file.
fn parse_range(header: &str, size: u64) -> Option<(u64, u64)> {
    let spec = header.trim().strip_prefix("bytes=")?;
    let (first, last) = spec.split_once('-')?;
    let (start, end) = match (first.trim(), last.trim()) {
        ("", suffix) => {
            let suffix: u64 = suffix.parse().ok()?;
            (size.saturating_sub(suffix), size)
        }
        (first, "") => (first.parse().ok()?, size),
        (first, last) => {
            let last: u64 = last.parse().ok()?;
            (first.parse().ok()?, last.saturating_add(1).min(size))
        }
    };
    (start < end).then_some((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::test_util::TestServer;
    use axum::http::{Method, Request};
    use proptest::prelude::*;

    const KEY: &str = "abcdefghijklmnopqrst";

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-", 10), Some((0, 10)));
        assert_eq!(parse_range("bytes=2-4", 10), Some((2, 5)));
        assert_eq!(parse_range("bytes=5-100", 10), Some((5, 10)));
        assert_eq!(parse_range("bytes=-3", 10), Some((7, 10)));
        assert_eq!(parse_range("bytes=-30", 10), Some((0, 10)));
        assert_eq!(parse_range("bytes=10-", 10), None);
        assert_eq!(parse_range("bytes=4-2", 10), None);
        assert_eq!(parse_range("bytes=0-1,3-4", 10), None);
        assert_eq!(parse_range("items=0-1", 10), None);
        assert_eq!(parse_range("bytes=-0", 10), None);
    }

    proptest! {
        #[test]
        fn ranges_stay_inside_file(header in "bytes=[0-9]{0,3}-[0-9]{0,3}", size in 0u64..1000) {
            if let Some((start, end)) = parse_range(&header, size) {
                prop_assert!(start < end);
                prop_assert!(end <= size);
            }
        }
    }

    #[test]
    fn filename_metadata() {
        let mut headers = HeaderMap::new();
        assert_eq!(metadata_filename(&headers), None);
        let encoded = crate::base64::encode("key");
        headers.insert(
            UPLOAD_METADATA,
            format!("other abc, filename {encoded}").parse().unwrap(),
        );
        assert_eq!(metadata_filename(&headers).as_deref(), Some("key"));
    }

    fn token(server: &TestServer, key: &str, max_size: usize) -> String {
        let expiration = now_millis() / 1000 + 60;
        let name = format!("{ATTACHMENTS}/{key}");
        server
            .state
            .upload_signer
            .sign_token(&name, max_size, expiration)
    }

    /// Sends a tus request and returns the status and response headers.
    async fn send(
        server: &TestServer,
        method: Method,
        path: &str,
        headers: &[(&str, String)],
        body: &[u8],
    ) -> (StatusCode, HeaderMap) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("tus-resumable", TUS_VERSION);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let request = request.body(Body::from(body.to_vec())).unwrap();
        let response = crate::api::router(server.state.clone())
            .oneshot(request)
            .await
            .unwrap();
        (response.status(), response.headers().clone())
    }

    async fn create_upload(
        server: &TestServer,
        token: &str,
        length: &str,
        body: &[u8],
    ) -> (StatusCode, HeaderMap) {
        let mut headers = vec![
            ("authorization", format!("Bearer {token}")),
            (
                "upload-metadata",
                format!("filename {}", crate::base64::encode(KEY)),
            ),
            ("upload-length", length.to_owned()),
        ];
        if !body.is_empty() {
            headers.push(("content-type", OFFSET_CONTENT_TYPE.to_owned()));
        }
        send(server, Method::POST, "/cdn3/attachments", &headers, body).await
    }

    async fn patch(
        server: &TestServer,
        token: &str,
        offset: u64,
        body: &[u8],
    ) -> (StatusCode, HeaderMap) {
        let headers = [
            ("authorization", format!("Bearer {token}")),
            ("upload-offset", offset.to_string()),
            ("content-type", OFFSET_CONTENT_TYPE.to_owned()),
        ];
        send(
            server,
            Method::PATCH,
            &format!("/cdn3/attachments/{KEY}"),
            &headers,
            body,
        )
        .await
    }

    async fn head_offset(server: &TestServer, token: &str) -> (StatusCode, Option<String>) {
        let headers = [("authorization", format!("Bearer {token}"))];
        let (status, headers) = send(
            server,
            Method::HEAD,
            &format!("/cdn3/attachments/{KEY}"),
            &headers,
            b"",
        )
        .await;
        let offset = headers
            .get("upload-offset")
            .map(|value| value.to_str().unwrap().to_owned());
        (status, offset)
    }

    async fn download(server: &TestServer, range: Option<&str>) -> (StatusCode, Vec<u8>) {
        let mut request = Request::get(format!("/cdn3/attachments/{KEY}"));
        if let Some(range) = range {
            request = request.header("range", range);
        }
        server.send(request.body(Body::empty()).unwrap()).await
    }

    use tower::ServiceExt;

    #[tokio::test]
    async fn upload_in_pieces_and_download() {
        let server = TestServer::new().await;
        let token = token(&server, KEY, 100);

        let (status, headers) = create_upload(&server, &token, "10", b"").await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            headers["location"],
            format!(
                "{}/cdn3/attachments/{KEY}",
                server.state.config.public_url()
            )
        );
        assert_eq!(headers["upload-offset"], "0");

        assert_eq!(
            patch(&server, &token, 0, b"hello").await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            head_offset(&server, &token).await,
            (StatusCode::OK, Some("5".into()))
        );
        assert_eq!(download(&server, None).await.0, StatusCode::NOT_FOUND);

        // A stale offset conflicts, and the right one completes the upload.
        assert_eq!(
            patch(&server, &token, 0, b"world").await.0,
            StatusCode::CONFLICT
        );
        let (status, headers) = patch(&server, &token, 5, b"world").await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(headers["upload-offset"], "10");

        assert_eq!(
            download(&server, None).await,
            (StatusCode::OK, b"helloworld".to_vec())
        );
        assert_eq!(
            download(&server, Some("bytes=5-")).await,
            (StatusCode::PARTIAL_CONTENT, b"world".to_vec())
        );
        assert_eq!(
            download(&server, Some("bytes=20-")).await.0,
            StatusCode::RANGE_NOT_SATISFIABLE
        );
        assert_eq!(
            head_offset(&server, &token).await,
            (StatusCode::OK, Some("10".into()))
        );

        // Repeating the last piece is harmless, and the upload cannot restart.
        assert_eq!(
            patch(&server, &token, 10, b"").await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            create_upload(&server, &token, "10", b"").await.0,
            StatusCode::CONFLICT
        );
    }

    #[tokio::test]
    async fn create_with_data_and_deferred_length() {
        let server = TestServer::new().await;
        let token = token(&server, KEY, 100);
        let (status, headers) = create_upload(&server, &token, "4", b"data").await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(headers["upload-offset"], "4");
        assert_eq!(
            download(&server, None).await,
            (StatusCode::OK, b"data".to_vec())
        );

        let other = "zyxwvutsrqponmlkjihg";
        let token = server.state.upload_signer.sign_token(
            &format!("{ATTACHMENTS}/{other}"),
            100,
            now_millis() / 1000 + 60,
        );
        let headers = [
            ("authorization", format!("Bearer {token}")),
            (
                "upload-metadata",
                format!("filename {}", crate::base64::encode(other)),
            ),
            ("upload-defer-length", "1".to_owned()),
        ];
        let (status, _) = send(&server, Method::POST, "/cdn3/attachments", &headers, b"").await;
        assert_eq!(status, StatusCode::CREATED);
        let headers = [
            ("authorization", format!("Bearer {token}")),
            ("upload-offset", "0".to_owned()),
            ("upload-length", "3".to_owned()),
            ("content-type", OFFSET_CONTENT_TYPE.to_owned()),
        ];
        let path = format!("/cdn3/attachments/{other}");
        let (status, _) = send(&server, Method::PATCH, &path, &headers, b"abc").await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, body) = server
            .send(Request::get(&path).body(Body::empty()).unwrap())
            .await;
        assert_eq!((status, body), (StatusCode::OK, b"abc".to_vec()));
    }

    #[tokio::test]
    async fn garbage_collection() {
        let server = TestServer::new().await;
        let token = token(&server, KEY, 100);
        create_upload(&server, &token, "10", b"part").await;
        let other = "zyxwvutsrqponmlkjihg";
        server
            .state
            .files
            .put(&format!("{ATTACHMENTS}/{other}"), b"done")
            .await
            .unwrap();

        let now = now_millis();
        collect_garbage(&server.state, now).await.unwrap();
        assert_eq!(head_offset(&server, &token).await.0, StatusCode::OK);

        let later = now + (UPLOAD_TOKEN_LIFETIME + 120) * 1000;
        collect_garbage(&server.state, later).await.unwrap();
        let upload_name = format!("{UPLOADS}/{KEY}");
        assert_eq!(server.state.files.size(&upload_name).await.unwrap(), None);
        assert_eq!(
            server
                .state
                .db
                .upload(&format!("{ATTACHMENTS}/{KEY}"))
                .await
                .unwrap(),
            None
        );
        let finished = format!("{ATTACHMENTS}/{other}");
        assert!(server.state.files.size(&finished).await.unwrap().is_some());

        collect_garbage(&server.state, now + ATTACHMENT_RETENTION_MS + 1000)
            .await
            .unwrap();
        assert_eq!(server.state.files.size(&finished).await.unwrap(), None);
    }

    #[tokio::test]
    async fn limits_and_authorization() {
        let server = TestServer::new().await;
        let small = token(&server, KEY, 4);
        assert_eq!(
            create_upload(&server, &small, "5", b"").await.0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            create_upload(&server, "forged.00", "1", b"").await.0,
            StatusCode::UNAUTHORIZED
        );

        // The metadata must name the token's key.
        let other = token(&server, "zyxwvutsrqponmlkjihg", 100);
        assert_eq!(
            create_upload(&server, &other, "1", b"").await.0,
            StatusCode::BAD_REQUEST
        );

        assert_eq!(
            create_upload(&server, &small, "3", b"").await.0,
            StatusCode::CREATED
        );
        assert_eq!(
            patch(&server, &other, 0, b"a").await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            patch(&server, &small, 0, b"abcd").await.0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            head_offset(&server, &small).await,
            (StatusCode::OK, Some("0".into()))
        );

        let headers = [
            ("authorization", format!("Bearer {small}")),
            ("upload-offset", "0".to_owned()),
        ];
        let path = format!("/cdn3/attachments/{KEY}");
        let (status, _) = send(&server, Method::PATCH, &path, &headers, b"a").await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/cdn3/attachments")
            .header("tus-resumable", "0.2.2")
            .body(Body::empty())
            .unwrap();
        request
            .headers_mut()
            .insert("authorization", format!("Bearer {small}").parse().unwrap());
        assert_eq!(
            server.send(request).await.0,
            StatusCode::PRECONDITION_FAILED
        );
    }
}
