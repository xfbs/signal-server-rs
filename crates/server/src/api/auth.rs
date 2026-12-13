//! Authentication of devices in API requests.

use super::websocket::ConnectionAuth;
use super::{ApiError, ApiResult, AppState, now_millis};
use crate::auth::BasicCredentials;
use crate::db::Account;
use crate::group_send::GroupSendToken;
use crate::identifiers::{DeviceId, IdentityType, ServiceId};
use axum::extract::{FromRequestParts, OptionalFromRequestParts};
use axum::http::request::Parts;
use axum::http::{HeaderMap, header};
use subtle::ConstantTimeEq;
use uuid::Uuid;

/// Header with the target account's unidentified access key.
pub const UNIDENTIFIED_ACCESS_KEY: &str = "unidentified-access-key";

/// Header with a group send endorsement token.
pub const GROUP_SEND_TOKEN: &str = "group-send-token";

/// Checks an unidentified access key against the target account, as the
/// reference server does for requests without account credentials.
///
/// PNIs never accept unidentified access. Accounts with unrestricted
/// unidentified access accept any key.
pub fn unidentified_access_allowed(target: &Account, kind: IdentityType, key: &str) -> bool {
    if kind == IdentityType::Pni {
        return false;
    }
    if target.settings.unrestricted_unidentified_access {
        return true;
    }
    let Ok(key) = crate::base64::decode(key) else {
        return false;
    };
    target
        .settings
        .unidentified_access_key
        .as_ref()
        .is_some_and(|expected| bool::from(expected.as_slice().ct_eq(&key)))
}

/// Reads the group send token header of a request, if there is one.
///
/// A header that does not hold a token is answered with 401, like a token
/// that fails verification.
pub fn group_send_token(headers: &HeaderMap) -> ApiResult<Option<GroupSendToken>> {
    let Some(value) = headers.get(GROUP_SEND_TOKEN) else {
        return Ok(None);
    };
    value
        .to_str()
        .ok()
        .and_then(GroupSendToken::parse)
        .map(Some)
        .ok_or_else(ApiError::unauthorized)
}

/// Checks that a group send token authorizes sending to exactly `recipients`.
pub fn verify_group_send_token(
    state: &AppState,
    token: &GroupSendToken,
    recipients: impl IntoIterator<Item = ServiceId>,
) -> ApiResult<()> {
    let now_seconds = (now_millis() / 1000).try_into().unwrap_or_default();
    if token.verify(&state.keys.zkgroup, recipients, now_seconds) {
        Ok(())
    } else {
        Err(ApiError::unauthorized())
    }
}

/// A device that authenticated the request with its password.
///
/// Using this as a handler argument makes the route require authentication.
/// Requests with missing or wrong credentials are answered with 401.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedDevice {
    /// Account of the device.
    pub aci: Uuid,
    /// The device ID.
    pub device_id: DeviceId,
}

impl FromRequestParts<AppState> for AuthenticatedDevice {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        // Requests sent over an authenticated WebSocket carry the socket's device.
        if let Some(ConnectionAuth(device)) = parts.extensions.get::<ConnectionAuth>() {
            return Ok(*device);
        }
        let credentials = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(BasicCredentials::parse)
            .ok_or_else(ApiError::unauthorized)?;
        let aci = credentials.account().ok_or_else(ApiError::unauthorized)?;
        let device = state
            .db
            .device(aci, credentials.device_id)
            .await?
            .ok_or_else(ApiError::unauthorized)?;
        if !device.auth_token.verify(&credentials.password) {
            return Err(ApiError::unauthorized());
        }
        state
            .db
            .touch_device(aci, device.device_id, now_millis())
            .await?;
        Ok(Self {
            aci,
            device_id: device.device_id,
        })
    }
}

/// Authentication is optional for some routes, such as fetching pre-keys, which
/// also accept other proof of access. A missing `Authorization` header gives
/// `None`, but wrong credentials are still rejected.
impl OptionalFromRequestParts<AppState> for AuthenticatedDevice {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Option<Self>, ApiError> {
        let from_socket = parts.extensions.get::<ConnectionAuth>().is_some();
        if !from_socket && !parts.headers.contains_key(header::AUTHORIZATION) {
            return Ok(None);
        }
        <Self as FromRequestParts<AppState>>::from_request_parts(parts, state)
            .await
            .map(Some)
    }
}
