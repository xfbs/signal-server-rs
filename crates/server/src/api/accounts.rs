//! Account management (`/v1/accounts`).

use super::auth::AuthenticatedDevice;
use super::entities::{AccountAttributes, AccountIdentityResponse, MAX_DEVICE_NAME_LEN};
use super::registration::SIGNAL_AGENT;
use super::{ApiError, ApiResult, AppState, ClientIp, now_millis};
use crate::capabilities::Capability;
use crate::identifiers::{DeviceId, ServiceId};
use crate::limits::Limit;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, head, put};
use axum::{Json, Router};
use serde::Deserialize;

/// Routes for account management.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/accounts/whoami", get(whoami))
        // Clients send this path with a trailing slash.
        .route("/v1/accounts/attributes", put(set_attributes))
        .route("/v1/accounts/attributes/", put(set_attributes))
        .route("/v1/accounts/name", put(set_device_name))
        .route("/v1/accounts/name/", put(set_device_name))
        .route("/v1/accounts/me", delete(delete_account))
        .route("/v1/accounts/account/{identifier}", head(account_exists))
}

/// Tells signed out clients whether an ACI or PNI belongs to an account.
async fn account_exists(
    State(state): State<AppState>,
    auth: Option<AuthenticatedDevice>,
    ip: ClientIp,
    Path(identifier): Path<String>,
) -> ApiResult<StatusCode> {
    if auth.is_some() {
        return Err(ApiError::bad_request());
    }
    state.limit(Limit::CheckAccountExistence, ip)?;
    let id: ServiceId = identifier.parse().map_err(|_| ApiError::unprocessable())?;
    match state.db.account_by_service_id(id).await? {
        Some(_) => Ok(StatusCode::OK),
        None => Err(ApiError::not_found()),
    }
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
    let devices = state.db.devices(auth.aci).await?;
    let storage_capable = Capability::Storage.account_has(&devices);
    let username = state.db.username(auth.aci).await?;
    Ok(Json(
        AccountIdentityResponse::new(&account, storage_capable).with_username(username),
    ))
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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceNameRequest {
    #[serde(with = "crate::base64::bytes")]
    device_name: Vec<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceNameQuery {
    device_id: Option<u8>,
}

/// Sets the encrypted name of a device. The primary device can rename any
/// device of the account, and linked devices only themselves.
async fn set_device_name(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Query(query): Query<DeviceNameQuery>,
    Json(request): Json<DeviceNameRequest>,
) -> ApiResult<StatusCode> {
    if request.device_name.is_empty() || request.device_name.len() > MAX_DEVICE_NAME_LEN {
        return Err(ApiError::unprocessable());
    }
    let target = match query.device_id {
        Some(id) => DeviceId::new(id).ok_or_else(ApiError::not_found)?,
        None => auth.device_id,
    };
    if state.db.device(auth.aci, target).await?.is_none() {
        return Err(ApiError::not_found());
    }
    if !auth.device_id.is_primary() && auth.device_id != target {
        return Err(ApiError::forbidden());
    }
    if !state
        .db
        .set_device_name(auth.aci, target, &request.device_name)
        .await?
    {
        return Err(ApiError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_account(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
) -> ApiResult<StatusCode> {
    let avatars = state.db.profile_avatars(auth.aci).await?;
    state.db.delete_account(auth.aci).await?;
    state.hub.disconnect_account(auth.aci);
    super::profiles::delete_avatars(&state, &avatars).await;
    tracing::info!(aci = %auth.aci, "account deleted");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::super::devices::tests::{NUMBER, link_new_device};
    use super::super::test_util::{TestAccount, TestServer, basic_auth};
    use crate::identifiers::DeviceId;
    use axum::http::{Method, StatusCode};
    use serde_json::{Value, json};

    /// Registers an account with a linked device and returns the account and
    /// the linked device's authorization header.
    async fn account_with_linked_device(server: &TestServer) -> (TestAccount, String) {
        let account = server.register_account(NUMBER).await;
        let device = link_new_device(server, &account).await;
        let auth = basic_auth(&format!("{}.{device}", account.aci), "linked");
        (account, auth)
    }

    async fn set_name(server: &TestServer, auth: &str, query: &str, name: &[u8]) -> StatusCode {
        let body = json!({"deviceName": crate::base64::encode(name)});
        let uri = format!("/v1/accounts/name{query}");
        server
            .json(Method::PUT, &uri, Some(auth), Some(body))
            .await
            .0
    }

    async fn device_name(server: &TestServer, account: &TestAccount, id: u8) -> Option<Vec<u8>> {
        let aci = account.aci.parse().unwrap();
        let device = DeviceId::new(id).unwrap();
        let device = server.state.db.device(aci, device).await.unwrap().unwrap();
        device.settings.name
    }

    #[tokio::test]
    async fn devices_rename_themselves() {
        let server = TestServer::new().await;
        let (account, linked) = account_with_linked_device(&server).await;
        let status = set_name(&server, &account.auth, "", b"phone").await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let status = set_name(&server, &linked, "/", b"laptop").await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(device_name(&server, &account, 1).await.unwrap(), b"phone");
        assert_eq!(device_name(&server, &account, 2).await.unwrap(), b"laptop");
    }

    #[tokio::test]
    async fn only_primary_renames_other_devices() {
        let server = TestServer::new().await;
        let (account, linked) = account_with_linked_device(&server).await;
        let status = set_name(&server, &account.auth, "?deviceId=2", b"tablet").await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(device_name(&server, &account, 2).await.unwrap(), b"tablet");

        let status = set_name(&server, &linked, "?deviceId=1", b"mine").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(device_name(&server, &account, 1).await, None);
    }

    #[tokio::test]
    async fn device_name_is_validated() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        for id in [0, 3] {
            let status = set_name(&server, &account.auth, &format!("?deviceId={id}"), b"x").await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
        let status = set_name(&server, &account.auth, "", b"").await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let status = set_name(&server, &account.auth, "", &[0; 226]).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let status = set_name(&server, &account.auth, "", &[0; 225]).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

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

    #[tokio::test]
    async fn account_exists() {
        let server = TestServer::new().await;
        let account = server.register("+14155550100", "pw").await;
        let aci = account["uuid"].as_str().unwrap();
        let pni = account["pni"].as_str().unwrap();
        let auth = basic_auth(aci, "pw");
        let unknown = uuid::Uuid::new_v4();
        let cases = [
            (aci.to_owned(), None, StatusCode::OK),
            (format!("ACI:{aci}"), None, StatusCode::OK),
            (format!("PNI:{pni}"), None, StatusCode::OK),
            (format!("PNI:{aci}"), None, StatusCode::NOT_FOUND),
            (unknown.to_string(), None, StatusCode::NOT_FOUND),
            (
                "nonsense".to_owned(),
                None,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (aci.to_owned(), Some(auth.as_str()), StatusCode::BAD_REQUEST),
        ];
        for (identifier, auth, expected) in cases {
            let uri = format!("/v1/accounts/account/{identifier}");
            let (status, _) = server.json(Method::HEAD, &uri, auth, None).await;
            assert_eq!(status, expected, "{identifier}");
        }
    }

    #[tokio::test]
    async fn account_existence_checks_are_rate_limited() {
        let mut server = TestServer::new().await;
        server.limit_to(crate::limits::Limit::CheckAccountExistence, 2);
        let uri = format!("/v1/accounts/account/{}", uuid::Uuid::new_v4());
        for expected in [
            StatusCode::NOT_FOUND,
            StatusCode::NOT_FOUND,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            let (status, _) = server.json(Method::HEAD, &uri, None, None).await;
            assert_eq!(status, expected);
        }
    }
}
