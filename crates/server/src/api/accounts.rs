//! Account management (`/v1/accounts`).

use super::auth::AuthenticatedDevice;
use super::entities::{AccountAttributes, AccountIdentityResponse};
use super::registration::SIGNAL_AGENT;
use super::{ApiError, ApiResult, AppState, now_millis};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, put};
use axum::{Json, Router};

/// Capability of a device that supports the storage service.
pub(super) const STORAGE_CAPABILITY: &str = "storage";

/// Routes for account management.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/accounts/whoami", get(whoami))
        // Clients send this path with a trailing slash.
        .route("/v1/accounts/attributes", put(set_attributes))
        .route("/v1/accounts/attributes/", put(set_attributes))
        .route("/v1/accounts/me", delete(delete_account))
}

async fn whoami(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
) -> ApiResult<Json<AccountIdentityResponse>> {
    let account = state
        .db
        .account(auth.aci)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let storage_capable = state.db.devices(auth.aci).await?.iter().any(|device| {
        device
            .settings
            .capabilities
            .iter()
            .any(|capability| capability == STORAGE_CAPABILITY)
    });
    Ok(Json(AccountIdentityResponse::new(
        &account,
        storage_capable,
    )))
}

async fn set_attributes(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    headers: HeaderMap,
    Json(attributes): Json<AccountAttributes>,
) -> ApiResult<StatusCode> {
    attributes.validate()?;
    let device = state
        .db
        .device(auth.aci, auth.device_id)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let user_agent = headers
        .get(SIGNAL_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let device_settings =
        attributes.device_settings(device.settings.pni_registration_id, user_agent);
    state
        .db
        .update_attributes(
            auth.aci,
            auth.device_id,
            &attributes.account_settings(),
            &device_settings,
            now_millis(),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_account(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
) -> ApiResult<StatusCode> {
    state.db.delete_account(auth.aci).await?;
    tracing::info!(aci = %auth.aci, "account deleted");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{TestServer, basic_auth};
    use axum::http::{Method, StatusCode};
    use serde_json::{Value, json};

    #[tokio::test]
    async fn whoami_returns_account() {
        let server = TestServer::new().await;
        let account = server.register("+14155550100", "pw").await;
        let auth = basic_auth(account["uuid"].as_str().unwrap(), "pw");
        let (status, body) = server
            .json(Method::GET, "/v1/accounts/whoami", Some(&auth), None)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["uuid"], account["uuid"]);
        assert_eq!(body["pni"], account["pni"]);
        assert_eq!(body["number"], "+14155550100");
        assert_eq!(body["storageCapable"], true);
        assert_eq!(body.get("reregistration"), None);
    }

    #[tokio::test]
    async fn device_suffix_in_username() {
        let server = TestServer::new().await;
        let account = server.register("+14155550100", "pw").await;
        let aci = account["uuid"].as_str().unwrap();
        let (status, _) = server
            .json(
                Method::GET,
                "/v1/accounts/whoami",
                Some(&basic_auth(&format!("{aci}.1"), "pw")),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = server
            .json(
                Method::GET,
                "/v1/accounts/whoami",
                Some(&basic_auth(&format!("{aci}.2"), "pw")),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rejects_bad_credentials() {
        let server = TestServer::new().await;
        let account = server.register("+14155550100", "pw").await;
        let aci = account["uuid"].as_str().unwrap();
        for auth in [
            None,
            Some(basic_auth(aci, "wrong")),
            Some(basic_auth("+14155550100", "pw")),
            Some(basic_auth(&uuid::Uuid::new_v4().to_string(), "pw")),
            Some("Bearer token".to_owned()),
        ] {
            let (status, _) = server
                .json(Method::GET, "/v1/accounts/whoami", auth.as_deref(), None)
                .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{auth:?}");
        }
    }

    #[tokio::test]
    async fn set_attributes() {
        let server = TestServer::new().await;
        let account = server.register("+14155550100", "pw").await;
        let aci = account["uuid"].as_str().unwrap();
        let auth = basic_auth(aci, "pw");
        let attributes = json!({
            "fetchesMessages": true,
            "registrationId": 1,
            "capabilities": {},
            "discoverableByPhoneNumber": false,
            "unrestrictedUnidentifiedAccess": true,
        });
        let (status, body) = server
            .json(
                Method::PUT,
                "/v1/accounts/attributes/",
                Some(&auth),
                Some(attributes),
            )
            .await;
        assert_eq!((status, body), (StatusCode::NO_CONTENT, Value::Null));

        let stored = server
            .state
            .db
            .account(aci.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(!stored.settings.discoverable_by_phone_number);
        assert!(stored.settings.unrestricted_unidentified_access);
        let (_, whoami) = server
            .json(Method::GET, "/v1/accounts/whoami", Some(&auth), None)
            .await;
        assert_eq!(whoami["storageCapable"], false);

        let (status, _) = server
            .json(
                Method::PUT,
                "/v1/accounts/attributes",
                Some(&auth),
                Some(json!({"registrationId": 0})),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn delete_account() {
        let server = TestServer::new().await;
        let account = server.register("+14155550100", "pw").await;
        let auth = basic_auth(account["uuid"].as_str().unwrap(), "pw");
        let (status, _) = server
            .json(Method::DELETE, "/v1/accounts/me", Some(&auth), None)
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _) = server
            .json(Method::GET, "/v1/accounts/whoami", Some(&auth), None)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
