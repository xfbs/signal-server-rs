//! Account registration (`/v1/registration`).

use super::entities::{
    AccountAttributes, AccountIdentityResponse, EcSignedPreKey, IdentityKeyJson, KemSignedPreKey,
};
use super::verification::load_session;
use super::{ApiError, ApiResult, AppState, now_millis};
use crate::auth::{BasicCredentials, SaltedTokenHash};
use crate::capabilities::Capability;
use crate::db::{DeviceKeys, Registration, VerificationSession};
use crate::identifiers::PhoneNumber;
use crate::limits::Limit;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

/// Header carrying the client's user agent string.
pub const SIGNAL_AGENT: &str = "x-signal-agent";

/// Routes for registration.
pub fn router() -> Router<AppState> {
    Router::new().route("/v1/registration", post(register))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegistrationRequest {
    session_id: Option<String>,
    #[serde(default, with = "crate::base64::option")]
    recovery_password: Option<Vec<u8>>,
    #[serde(default, with = "crate::base64::option")]
    receipt_credential_presentation: Option<Vec<u8>>,
    account_attributes: AccountAttributes,
    #[serde(default)]
    skip_device_transfer: bool,
    aci_identity_key: IdentityKeyJson,
    pni_identity_key: Option<IdentityKeyJson>,
    aci_signed_pre_key: EcSignedPreKey,
    pni_signed_pre_key: Option<EcSignedPreKey>,
    aci_pq_last_resort_pre_key: KemSignedPreKey,
    pni_pq_last_resort_pre_key: Option<KemSignedPreKey>,
    apn_token: Option<serde_json::Value>,
    gcm_token: Option<serde_json::Value>,
}

impl RegistrationRequest {
    /// Checks attributes, keys and signatures, as the reference server does
    /// before looking at the session.
    fn validate(&self) -> ApiResult<()> {
        self.account_attributes.validate()?;
        let aci_identity = &self.aci_identity_key.0;
        let aci_valid = self.aci_signed_pre_key.is_valid(aci_identity)
            && self.aci_pq_last_resort_pre_key.is_valid(aci_identity);
        let pni_valid = match (
            &self.pni_identity_key,
            &self.pni_signed_pre_key,
            &self.pni_pq_last_resort_pre_key,
        ) {
            (Some(identity), Some(signed), Some(kem)) => {
                signed.is_valid(&identity.0) && kem.is_valid(&identity.0)
            }
            _ => false,
        };
        let pni_registration_id = self.account_attributes.pni_registration_id.is_some();

        // A device either fetches messages itself, or has exactly one push token.
        let push_tokens =
            usize::from(self.apn_token.is_some()) + usize::from(self.gcm_token.is_some());
        let delivery_valid = if self.account_attributes.fetches_messages {
            push_tokens == 0
        } else {
            push_tokens == 1
        };

        (aci_valid && pni_valid && pni_registration_id && delivery_valid)
            .then_some(())
            .ok_or_else(ApiError::unprocessable)
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountCreationResponse {
    #[serde(flatten)]
    identity: AccountIdentityResponse,
    reregistration: bool,
}

async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RegistrationRequest>,
) -> ApiResult<Json<AccountCreationResponse>> {
    let credentials = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(BasicCredentials::parse)
        .ok_or_else(ApiError::unauthorized)?;
    request.validate()?;

    // Registration without a phone number, and recovery of an account by its ACI,
    // need features this server does not have.
    if request
        .receipt_credential_presentation
        .as_ref()
        .is_some_and(|presentation| !presentation.is_empty())
    {
        return Err(ApiError::unprocessable());
    }
    if credentials.account().is_some() {
        return Err(ApiError::forbidden());
    }

    let number: PhoneNumber = credentials
        .username
        .parse()
        .map_err(|_| ApiError::bad_request())?;
    state.limit(Limit::Registration, &number)?;

    // Registration recovery passwords are not stored, so they never match. Clients
    // fall back to verifying the number with a session.
    let Some(session_id) = request.session_id.as_deref().filter(|id| !id.is_empty()) else {
        return Err(if request.recovery_password.is_some() {
            ApiError::forbidden()
        } else {
            ApiError::unprocessable()
        });
    };
    let session = verified_session(&state, session_id, &number).await?;

    let existing = state.db.account_by_number(&number).await?;
    let (existing_devices, existing_avatars) = match &existing {
        Some(account) => (
            state.db.devices(account.aci).await?,
            state.db.profile_avatars(account.aci).await?,
        ),
        None => (Vec::new(), Vec::new()),
    };
    if !request.skip_device_transfer && Capability::Transfer.account_has(&existing_devices) {
        return Err(ApiError::status(StatusCode::CONFLICT));
    }
    if let Some(account) = &existing {
        super::registration_lock::verify(
            &state,
            account,
            &existing_devices,
            request.account_attributes.registration_lock.as_deref(),
            now_millis(),
        )?;
    }

    let user_agent = headers
        .get(SIGNAL_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let attributes = &request.account_attributes;
    let pni_identity_key = request
        .pni_identity_key
        .as_ref()
        .map(|key| key.0.serialize());
    let pni_signed = request.pni_signed_pre_key.clone();
    let pni_kem = request.pni_pq_last_resort_pre_key.clone();
    let (Some(pni_identity_key), Some(pni_signed), Some(pni_kem), Some(pni_registration_id)) = (
        pni_identity_key,
        pni_signed,
        pni_kem,
        attributes.pni_registration_id,
    ) else {
        return Err(ApiError::unprocessable());
    };

    let registration = Registration {
        number,
        aci_identity_key: request.aci_identity_key.0.serialize().into(),
        pni_identity_key: pni_identity_key.into(),
        settings: attributes.account_settings(),
        auth_token: SaltedTokenHash::generate(&credentials.password, &mut rand::rng()),
        device: attributes.device_settings(pni_registration_id, user_agent),
        keys: DeviceKeys {
            aci_signed_pre_key: request.aci_signed_pre_key.clone().into(),
            pni_signed_pre_key: pni_signed.into(),
            aci_kem_last_resort_key: request.aci_pq_last_resort_pre_key.clone().into(),
            pni_kem_last_resort_key: pni_kem.into(),
        },
    };
    let (account, reregistration) = state.db.register(&registration, now_millis()).await?;
    if reregistration {
        // Devices of the previous owner may not use their open sockets.
        state.hub.disconnect_account(account.aci);
    }
    state.db.delete_verification_session(&session.id).await?;
    super::profiles::delete_avatars(&state, &existing_avatars).await;
    tracing::info!(aci = %account.aci, reregistration, "account registered");

    // As in the reference server, a re-registered account reports the storage
    // capability of the device it replaced.
    let storage_capable = Capability::Storage.account_has(&existing_devices);
    Ok(Json(AccountCreationResponse {
        identity: AccountIdentityResponse::new(&account, storage_capable),
        reregistration,
    }))
}

/// Loads a session that proves ownership of `number`.
///
/// An unknown or unverified session is unauthorized, and a session for
/// another number is a bad request.
pub(super) async fn verified_session(
    state: &AppState,
    session_id: &str,
    number: &PhoneNumber,
) -> ApiResult<VerificationSession> {
    let session =
        load_session(state, session_id)
            .await
            .map_err(|error| match error.status_code() {
                StatusCode::NOT_FOUND => ApiError::unauthorized(),
                _ => ApiError::bad_request(),
            })?;
    if session.number != *number {
        return Err(ApiError::bad_request());
    }
    if !session.verified {
        return Err(ApiError::unauthorized());
    }
    Ok(session)
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{TestServer, basic_auth, registration_body};
    use super::*;
    use crate::identifiers::DeviceId;
    use axum::http::Method;
    use serde_json::{Value, json};

    const NUMBER: &str = "+14155550100";

    async fn register(
        server: &TestServer,
        number: &str,
        password: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        server
            .json(
                Method::POST,
                "/v1/registration",
                Some(&basic_auth(number, password)),
                Some(body),
            )
            .await
    }

    #[tokio::test]
    async fn registers_new_account() {
        let server = TestServer::new().await;
        let session = server.verified_session(NUMBER).await;
        let (status, body) =
            register(&server, NUMBER, "password", registration_body(&session)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["number"], NUMBER);
        assert_eq!(body["reregistration"], false);
        assert_eq!(body["storageCapable"], false);
        assert_eq!(body["usernameHash"], Value::Null);
        assert_eq!(body["entitlements"], json!({"badges": [], "backup": null}));

        let aci = body["uuid"].as_str().unwrap().parse().unwrap();
        let device = server
            .state
            .db
            .device(aci, DeviceId::PRIMARY)
            .await
            .unwrap()
            .unwrap();
        assert!(device.auth_token.verify("password"));

        // The session cannot be used twice.
        let (status, _) = register(&server, NUMBER, "password", registration_body(&session)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn reregistration_keeps_account_identifiers() {
        let server = TestServer::new().await;
        let session = server.verified_session(NUMBER).await;
        let (_, first) = register(&server, NUMBER, "one", registration_body(&session)).await;

        let session = server.verified_session(NUMBER).await;
        let (status, second) = register(&server, NUMBER, "two", registration_body(&session)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(second["reregistration"], true);
        assert_eq!(second["uuid"], first["uuid"]);
        assert_eq!(second["pni"], first["pni"]);
        assert_eq!(
            second["storageCapable"], true,
            "previous device had storage"
        );
    }

    #[tokio::test]
    async fn requires_verified_session_for_same_number() {
        let server = TestServer::new().await;
        let unverified = server.session(NUMBER).await;
        let (status, _) = register(&server, NUMBER, "pw", registration_body(&unverified)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let other = server.verified_session("+14155550199").await;
        let (status, _) = register(&server, NUMBER, "pw", registration_body(&other)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = register(
            &server,
            NUMBER,
            "pw",
            registration_body("AAAAAAAAAAAAAAAAAAAAAA"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn requires_credentials() {
        let server = TestServer::new().await;
        let session = server.verified_session(NUMBER).await;
        let (status, _) = server
            .json(
                Method::POST,
                "/v1/registration",
                None,
                Some(registration_body(&session)),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rejects_bad_signature() {
        let server = TestServer::new().await;
        let session = server.verified_session(NUMBER).await;
        let mut body = registration_body(&session);
        body["aciSignedPreKey"]["signature"] = json!(crate::base64::encode([0u8; 64]));
        let (status, _) = register(&server, NUMBER, "pw", body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn requires_pni_keys() {
        let server = TestServer::new().await;
        let session = server.verified_session(NUMBER).await;
        for field in ["pniIdentityKey", "pniSignedPreKey", "pniPqLastResortPreKey"] {
            let mut body = registration_body(&session);
            body.as_object_mut().unwrap().remove(field);
            let (status, _) = register(&server, NUMBER, "pw", body).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{field}");
        }
    }

    #[tokio::test]
    async fn requires_one_delivery_channel() {
        let server = TestServer::new().await;
        let session = server.verified_session(NUMBER).await;
        let mut body = registration_body(&session);
        body["gcmToken"] = json!({"gcmRegistrationId": "token"});
        let (status, _) = register(&server, NUMBER, "pw", body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn recovery_password_and_aci_recovery_are_refused() {
        let server = TestServer::new().await;
        let mut body = registration_body("");
        body.as_object_mut().unwrap().remove("sessionId");
        body["recoveryPassword"] = json!(crate::base64::encode([1u8; 32]));
        let (status, _) = register(&server, NUMBER, "pw", body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let session = server.verified_session(NUMBER).await;
        let aci = uuid::Uuid::new_v4().to_string();
        let (status, _) = register(&server, &aci, "pw", registration_body(&session)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn device_transfer_conflict() {
        let server = TestServer::new().await;
        let session = server.verified_session(NUMBER).await;
        let mut body = registration_body(&session);
        body["accountAttributes"]["capabilities"] = json!({"transfer": true});
        register(&server, NUMBER, "pw", body).await;

        let session = server.verified_session(NUMBER).await;
        let (status, _) = register(&server, NUMBER, "pw", registration_body(&session)).await;
        assert_eq!(status, StatusCode::CONFLICT);

        let mut body = registration_body(&session);
        body["skipDeviceTransfer"] = json!(true);
        let (status, _) = register(&server, NUMBER, "pw", body).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn registrations_are_rate_limited_per_number() {
        let mut server = TestServer::new().await;
        server.limit_to(crate::limits::Limit::Registration, 1);
        let session = server.verified_session(NUMBER).await;
        let (status, _) = register(&server, NUMBER, "one", registration_body(&session)).await;
        assert_eq!(status, StatusCode::OK);
        let session = server.verified_session(NUMBER).await;
        let (status, _) = register(&server, NUMBER, "two", registration_body(&session)).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }
}
