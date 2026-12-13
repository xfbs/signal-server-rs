//! Errors returned by API handlers.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

/// An error response with a status code and an optional JSON body.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    body: Option<serde_json::Value>,
}

impl ApiError {
    /// An error with only a status code.
    pub fn status(status: StatusCode) -> Self {
        Self { status, body: None }
    }

    /// An error with a status code and a JSON body.
    pub fn with_body(status: StatusCode, body: impl Serialize) -> Self {
        let body = serde_json::to_value(body).ok();
        Self { status, body }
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

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        tracing::error!(error = format!("{error:#}"), "internal error");
        Self::status(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self.body {
            Some(body) => (self.status, Json(body)).into_response(),
            None => self.status.into_response(),
        }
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
    fn internal_errors_hide_details() {
        let error: ApiError = anyhow::anyhow!("secret detail").into();
        assert_eq!(error.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(error.body.is_none());
    }
}
