//! Errors returned by API handlers.

use crate::limits::RateLimited;
use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use std::time::Duration;

/// An error response with a status code and an optional JSON body.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    body: Option<serde_json::Value>,
    retry_after: Option<Duration>,
}

impl ApiError {
    /// An error with only a status code.
    pub fn status(status: StatusCode) -> Self {
        Self {
            status,
            body: None,
            retry_after: None,
        }
    }

    /// An error with a status code and a JSON body.
    pub fn with_body(status: StatusCode, body: impl Serialize) -> Self {
        let body = serde_json::to_value(body).ok();
        Self {
            status,
            body,
            retry_after: None,
        }
    }

    /// 400 Bad Request.
    pub fn bad_request() -> Self {
        Self::status(StatusCode::BAD_REQUEST)
    }

    /// 401 Unauthorized.
    pub fn unauthorized() -> Self {
        Self::status(StatusCode::UNAUTHORIZED)
    }

    /// 403 Forbidden.
    pub fn forbidden() -> Self {
        Self::status(StatusCode::FORBIDDEN)
    }

    /// 404 Not Found.
    pub fn not_found() -> Self {
        Self::status(StatusCode::NOT_FOUND)
    }

    /// 422 Unprocessable Entity, used for requests that fail validation.
    pub fn unprocessable() -> Self {
        Self::status(StatusCode::UNPROCESSABLE_ENTITY)
    }

    /// Returns the status code of this error.
    pub fn status_code(&self) -> StatusCode {
        self.status
    }
}

/// 429 Too Many Requests, telling the client when to try again in whole
/// seconds, rounded up.
impl From<RateLimited> for ApiError {
    fn from(limited: RateLimited) -> Self {
        Self {
            retry_after: Some(limited.retry_after),
            ..Self::status(StatusCode::TOO_MANY_REQUESTS)
        }
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        tracing::error!(error = format!("{error:#}"), "internal error");
        Self::status(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = match self.body {
            Some(body) => (self.status, Json(body)).into_response(),
            None => self.status.into_response(),
        };
        if let Some(retry_after) = self.retry_after {
            let seconds = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}

/// Result type for API handlers.
pub type ApiResult<T> = Result<T, ApiError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_only_has_empty_body() {
        let response = ApiError::not_found().into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(response.headers().get("content-type").is_none());
    }

    #[test]
    fn body_is_json() {
        let response =
            ApiError::with_body(StatusCode::CONFLICT, serde_json::json!({"a": 1})).into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(response.headers()["content-type"], "application/json");
    }

    #[test]
    fn rate_limits_round_retry_after_up() {
        let limited = RateLimited {
            retry_after: Duration::from_millis(1500),
        };
        let response = ApiError::from(limited).into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()["retry-after"], "2");
    }

    #[test]
    fn internal_errors_hide_details() {
        let error: ApiError = anyhow::anyhow!("secret detail").into();
        assert_eq!(error.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(error.body.is_none());
    }
}
