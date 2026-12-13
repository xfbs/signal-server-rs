//! Authentication of devices in API requests.

use super::{ApiError, AppState, now_millis};
use crate::auth::BasicCredentials;
use crate::identifiers::DeviceId;
use axum::extract::{FromRequestParts, OptionalFromRequestParts};
use axum::http::header;
use axum::http::request::Parts;
use uuid::Uuid;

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
        if !parts.headers.contains_key(header::AUTHORIZATION) {
            return Ok(None);
        }
        <Self as FromRequestParts<AppState>>::from_request_parts(parts, state)
            .await
            .map(Some)
    }
}
