//! Account management (`/v1/accounts`).

use super::auth::AuthenticatedDevice;
use super::entities::{AccountAttributes, AccountIdentityResponse, MAX_DEVICE_NAME_LEN};
use super::registration::SIGNAL_AGENT;
use super::{ApiError, ApiResult, AppState, ClientIp, now_millis};
use crate::capabilities::Capability;
use crate::dates::format_timestamp;
use crate::db::{Account, Device};
use crate::identifiers::{DeviceId, ServiceId};
use crate::limits::Limit;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, head, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use uuid::Uuid;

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
        .route("/v2/accounts/data_report", get(data_report))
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

/// A report of the data the server keeps about an account, for the user to
/// read.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DataReport {
    report_id: Uuid,
    report_timestamp: String,
    data: DataReportData,
    /// The same report as plain text.
    text: String,
}

#[derive(Debug, Serialize)]
struct DataReportData {
    account: AccountReport,
    devices: Vec<DeviceReport>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountReport {
    phone_number: String,
    /// Always empty, since this server has no badges.
    badges: Vec<serde_json::Value>,
    allow_sealed_sender_from_anyone: bool,
    find_account_by_phone_number: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceReport {
    id: u8,
    last_seen: String,
    user_agent: Option<String>,
}

impl DataReport {
    fn new(report_id: Uuid, now: i64, account: &Account, devices: &[Device]) -> Self {
        let data = DataReportData {
            account: AccountReport {
                phone_number: account.number.to_string(),
                badges: Vec::new(),
                allow_sealed_sender_from_anyone: account.settings.unrestricted_unidentified_access,
                find_account_by_phone_number: account.settings.discoverable_by_phone_number,
            },
            devices: devices
                .iter()
                .map(|device| DeviceReport {
                    id: device.device_id.get(),
                    last_seen: format_timestamp(device.last_seen),
                    user_agent: device.settings.user_agent.clone(),
                })
                .collect(),
        };
        let report_timestamp = format_timestamp(now);
        let text = Self::text(report_id, &report_timestamp, &data);
        Self {
            report_id,
            report_timestamp,
            data,
            text,
        }
    }

    /// Writes the report as plain text, laid out like the reference server's.
    fn text(report_id: Uuid, timestamp: &str, data: &DataReportData) -> String {
        let account = &data.account;
        let mut text = format!("Report ID: {report_id}\nReport timestamp: {timestamp}\n");
        text.push_str("# Account\n");
        let _ = writeln!(text, "Phone number: {}", account.phone_number);
        let _ = writeln!(
            text,
            "Find account by phone number: {}",
            account.find_account_by_phone_number
        );
        let _ = writeln!(
            text,
            "Allow sealed sender from anyone: {}",
            account.allow_sealed_sender_from_anyone
        );
        text.push_str("Badges: None\n");
        text.push_str("\n# Devices\n");
        for device in &data.devices {
            let user_agent = device.user_agent.as_deref().unwrap_or("null");
            let _ = write!(
                text,
                "- ID: {}\n  Last seen: {}\n  User-agent: {user_agent}\n",
                device.id, device.last_seen
            );
        }
        text
    }
}

/// Reports the data the server keeps about the account.
async fn data_report(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
) -> ApiResult<Json<DataReport>> {
    let account = state
        .db
        .account(auth.aci)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let devices = state.db.devices(auth.aci).await?;
    let report = DataReport::new(Uuid::new_v4(), now_millis(), &account, &devices);
    Ok(Json(report))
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
    use uuid::Uuid;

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

    #[tokio::test]
    async fn data_report_text_matches_reference_layout() {
        let server = TestServer::new().await;
        let (account, _) = account_with_linked_device(&server).await;
        let aci = account.aci.parse().unwrap();
        let account = server.state.db.account(aci).await.unwrap().unwrap();
        let mut devices = server.state.db.devices(aci).await.unwrap();
        devices[0].last_seen = 951_782_400_000;
        devices[0].settings.user_agent = Some("test".into());
        devices[1].last_seen = 951_868_800_000;
        devices[1].settings.user_agent = None;
        let report = super::DataReport::new(Uuid::nil(), 951_830_709_999, &account, &devices);
        assert_eq!(
            report.text,
            "Report ID: 00000000-0000-0000-0000-000000000000\n\
             Report timestamp: 2000-02-29T13:25:09Z\n\
             # Account\n\
             Phone number: +14155550100\n\
             Find account by phone number: true\n\
             Allow sealed sender from anyone: false\n\
             Badges: None\n\
             \n\
             # Devices\n\
             - ID: 1\n  Last seen: 2000-02-29T00:00:00Z\n  User-agent: test\n\
             - ID: 2\n  Last seen: 2000-03-01T00:00:00Z\n  User-agent: null\n"
        );
    }

    #[tokio::test]
    async fn data_report_lists_account_and_devices() {
        let server = TestServer::new().await;
        let (account, _) = account_with_linked_device(&server).await;
        let (status, body) = server
            .json(
                Method::GET,
                "/v2/accounts/data_report",
                Some(&account.auth),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body["reportId"].as_str().unwrap().parse::<Uuid>().is_ok());
        assert!(body["reportTimestamp"].as_str().unwrap().ends_with('Z'));
        let data = &body["data"];
        assert_eq!(data["account"]["phoneNumber"], NUMBER);
        assert_eq!(data["account"]["badges"], json!([]));
        assert_eq!(data["account"]["findAccountByPhoneNumber"], true);
        assert_eq!(data["devices"].as_array().unwrap().len(), 2);
        assert_eq!(data["devices"][1]["id"], 2);
        assert!(
            body["text"]
                .as_str()
                .unwrap()
                .contains("# Devices\n- ID: 1\n")
        );
    }
}
