//! Encrypted storage of an account's contacts and settings, which the
//! reference implementation serves from its storage service (`/v1/storage`).
//!
//! Devices authenticate with credentials that the server hands out to
//! authenticated devices of the account.

use super::{ApiResult, AppState, AuthenticatedDevice, now_millis};
use crate::external::ExternalCredentials;
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};

/// HKDF info for the key of storage service credentials.
pub const CREDENTIAL_INFO: &[u8] = b"signal-server-rs storage service credentials";

/// Routes for the storage service.
pub fn router() -> Router<AppState> {
    Router::new().route("/v1/storage/auth", get(credentials))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::test_util::TestServer;
    use axum::http::{Method, StatusCode};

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
}
