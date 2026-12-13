//! Remote configuration for clients (`/v2/config`).
//!
//! Clients read named settings from the server, such as how large attachments
//! and groups may be. The server sends defaults that match its own limits, and
//! the configuration file can change or add entries. Entries whose name starts
//! with a platform, such as `android.`, only go to clients on that platform.

use super::{ApiResult, AppState, AuthenticatedDevice};
use crate::groups::MAX_GROUP_SIZE;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Platforms that can have their own entries.
const PLATFORMS: &[&str] = &["android", "ios", "desktop"];

/// Group size above which clients warn, as in the reference deployment.
const RECOMMENDED_GROUP_SIZE: usize = 151;

/// Routes for remote configuration.
pub fn router() -> Router<AppState> {
    Router::new().route("/v2/config", get(remote_config))
}

/// Entries the server sends unless the configuration file changes them.
pub fn defaults() -> BTreeMap<String, String> {
    [
        (
            "global.attachments.maxBytes",
            super::attachments::MAX_ATTACHMENT_SIZE.to_string(),
        ),
        (
            "global.groupsv2.maxGroupSize",
            RECOMMENDED_GROUP_SIZE.to_string(),
        ),
        (
            "global.groupsv2.groupSizeHardLimit",
            MAX_GROUP_SIZE.to_string(),
        ),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value))
    .collect()
}

/// Checks that an entry name only uses the characters the reference server
/// allows.
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
}

/// The platform of a client, from a user agent such as
/// `Signal-Android/7.0.0 Android/34`.
fn platform(user_agent: &str) -> Option<String> {
    let (name, _) = user_agent.strip_prefix("Signal-")?.split_once('/')?;
    let name = name.to_ascii_lowercase();
    PLATFORMS.contains(&name.as_str()).then_some(name)
}

/// The entries for a client on `platform`.
fn entries(
    overrides: &BTreeMap<String, String>,
    platform: Option<&str>,
) -> BTreeMap<String, String> {
    let mut entries = defaults();
    entries.extend(overrides.clone());
    entries.retain(|name, _| {
        let first = name.split('.').next().unwrap_or_default();
        !PLATFORMS.contains(&first) || Some(first) == platform
    });
    entries
}

#[derive(Serialize)]
struct RemoteConfigResponse {
    config: BTreeMap<String, String>,
}

async fn remote_config(
    State(state): State<AppState>,
    _auth: AuthenticatedDevice,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let platform = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .and_then(platform);
    let config = entries(&state.config.remote_config, platform.as_deref());
    let json = serde_json::to_vec(&config).map_err(anyhow::Error::from)?;
    let etag = format!("\"{}\"", hex::encode(&Sha256::digest(&json)[..8]));
    let etag = HeaderValue::try_from(etag).map_err(anyhow::Error::from)?;
    if headers.get(header::IF_NONE_MATCH) == Some(&etag) {
        return Ok((StatusCode::NOT_MODIFIED, [(header::ETAG, etag)]).into_response());
    }
    Ok((
        [(header::ETAG, etag)],
        Json(RemoteConfigResponse { config }),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::super::test_util::TestServer;
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn parses_platforms() {
        assert_eq!(
            platform("Signal-Android/7.0.0 Android/34").as_deref(),
            Some("android")
        );
        assert_eq!(platform("Signal-iOS/7.1 iOS/17").as_deref(), Some("ios"));
        assert_eq!(platform("Signal-Desktop/7.0.0").as_deref(), Some("desktop"));
        assert_eq!(platform("Signal-Other/1.0"), None);
        assert_eq!(platform("curl/8.0"), None);
    }

    #[test]
    fn validates_names() {
        assert!(is_valid_name("global.attachments.maxBytes"));
        assert!(!is_valid_name(""));
        assert!(!is_valid_name("global.max-bytes"));
    }

    #[test]
    fn filters_platform_entries() {
        let overrides = [
            ("android.feature".to_owned(), "true".to_owned()),
            ("ios.feature".to_owned(), "false".to_owned()),
            ("global.attachments.maxBytes".to_owned(), "5".to_owned()),
        ]
        .into();
        let android = entries(&overrides, Some("android"));
        assert_eq!(android["android.feature"], "true");
        assert!(!android.contains_key("ios.feature"));
        assert_eq!(android["global.attachments.maxBytes"], "5");
        let unknown = entries(&overrides, None);
        assert!(!unknown.contains_key("android.feature"));
        assert_eq!(unknown["global.groupsv2.groupSizeHardLimit"], "1001");
    }

    #[tokio::test]
    async fn serves_config_with_etag() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let request = |etag: Option<&str>| {
            let mut builder = Request::get("/v2/config")
                .header(header::AUTHORIZATION, &account.auth)
                .header(header::USER_AGENT, "Signal-Android/7.0.0");
            if let Some(etag) = etag {
                builder = builder.header(header::IF_NONE_MATCH, etag);
            }
            builder.body(Body::empty()).unwrap()
        };
        let response = super::super::router(server.state.clone())
            .oneshot(request(None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let etag = response.headers()[header::ETAG]
            .to_str()
            .unwrap()
            .to_owned();

        let (status, body) = server.send(request(None)).await;
        assert_eq!(status, StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body["config"]["global.attachments.maxBytes"],
            super::super::attachments::MAX_ATTACHMENT_SIZE.to_string()
        );

        let (status, body) = server.send(request(Some(&etag))).await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());
        let (status, _) = server.send(request(Some("\"other\""))).await;
        assert_eq!(status, StatusCode::OK);

        let unauthenticated = Request::get("/v2/config").body(Body::empty()).unwrap();
        let (status, _) = server.send(unauthenticated).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
