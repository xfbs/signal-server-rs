//! Phone number verification sessions (`/v1/verification`).

use super::{ApiError, ApiResult, AppState, now_millis};
use crate::db::VerificationSession;
use crate::identifiers::PhoneNumber;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng;
use serde::{Deserialize, Serialize};

/// How long a session stays valid after creation, in milliseconds.
const SESSION_LIFETIME_MS: i64 = 60 * 60 * 1000;

/// Number of wrong codes after which a session stops accepting attempts. The
/// client then has to start a new session.
const MAX_FAILED_ATTEMPTS: u32 = 5;

/// Length of the random session ID, in bytes.
const SESSION_ID_LEN: usize = 16;

/// Routes for verification sessions.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/verification/session", post(create_session))
        .route(
            "/v1/verification/session/{id}",
            get(get_session).patch(update_session),
        )
        .route(
            "/v1/verification/session/{id}/code",
            post(request_code).put(submit_code),
        )
}

/// Push token fields, which this server accepts but does not use.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateSessionRequest {
    push_token: Option<String>,
    push_token_type: Option<PushTokenType>,
}

impl UpdateSessionRequest {
    fn validate(&self) -> ApiResult<()> {
        if self.push_token.is_some() != self.push_token_type.is_some() {
            return Err(ApiError::unprocessable());
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum PushTokenType {
    Apn,
    Fcm,
}

#[derive(Debug, Deserialize)]
struct CreateSessionRequest {
    number: String,
    #[serde(flatten)]
    update: UpdateSessionRequest,
}

#[derive(Debug, Deserialize)]
struct RequestCodeRequest {
    transport: Transport,
    client: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Transport {
    Sms,
    Voice,
}

#[derive(Debug, Deserialize)]
struct SubmitCodeRequest {
    code: String,
}

/// Session metadata returned to the client.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SessionResponse {
    id: String,
    next_sms: Option<u64>,
    next_call: Option<u64>,
    next_verification_attempt: Option<u64>,
    allowed_to_request_code: bool,
    requested_information: Vec<String>,
    verified: bool,
}

impl From<&VerificationSession> for SessionResponse {
    fn from(session: &VerificationSession) -> Self {
        let open = !session.verified;
        let can_submit = open
            && session.code_requested_at.is_some()
            && session.failed_attempts < MAX_FAILED_ATTEMPTS;
        Self {
            id: session.id.clone(),
            next_sms: open.then_some(0),
            next_call: open.then_some(0),
            next_verification_attempt: can_submit.then_some(0),
            allowed_to_request_code: open,
            requested_information: Vec::new(),
            verified: session.verified,
        }
    }
}

/// Decodes and looks up a session, mapping failures to the reference status codes.
pub(super) async fn load_session(state: &AppState, id: &str) -> ApiResult<VerificationSession> {
    if URL_SAFE_NO_PAD.decode(id.trim_end_matches('=')).is_err() {
        return Err(ApiError::unprocessable());
    }
    state
        .db
        .verification_session(id, now_millis())
        .await?
        .ok_or_else(ApiError::not_found)
}

fn conflict(session: &VerificationSession) -> ApiError {
    ApiError::with_body(StatusCode::CONFLICT, SessionResponse::from(session))
}

async fn create_session(
    State(state): State<AppState>,
    Json(request): Json<CreateSessionRequest>,
) -> ApiResult<Json<SessionResponse>> {
    request.update.validate()?;
    let number: PhoneNumber = request
        .number
        .parse()
        .map_err(|_| ApiError::unprocessable())?;

    let mut id = [0u8; SESSION_ID_LEN];
    rand::rng().fill(&mut id);
    let now = now_millis();
    let session = VerificationSession {
        id: URL_SAFE_NO_PAD.encode(id),
        number,
        code: None,
        code_requested_at: None,
        failed_attempts: 0,
        verified: false,
        created_at: now,
        expires_at: now + SESSION_LIFETIME_MS,
    };
    state.db.insert_verification_session(&session).await?;
    Ok(Json((&session).into()))
}

async fn get_session(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<SessionResponse>> {
    let session = load_session(&state, &id).await?;
    Ok(Json((&session).into()))
}

async fn update_session(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(request): Json<UpdateSessionRequest>,
) -> ApiResult<Json<SessionResponse>> {
    request.validate()?;
    let session = load_session(&state, &id).await?;
    Ok(Json((&session).into()))
}

async fn request_code(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(request): Json<RequestCodeRequest>,
) -> ApiResult<Json<SessionResponse>> {
    let mut session = load_session(&state, &id).await?;
    tracing::debug!(transport = ?request.transport, client = request.client, "code requested");
    if session.verified {
        return Err(conflict(&session));
    }
    let issued = state.config.verification.issue_code(&mut rand::rng());
    if issued.is_some() {
        tracing::info!(
            number = %session.number,
            "verification code issued, show it with the verification-codes command"
        );
    }
    session.code = issued;
    session.code_requested_at = Some(now_millis());
    state.db.update_verification_session(&session).await?;
    Ok(Json((&session).into()))
}

async fn submit_code(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(request): Json<SubmitCodeRequest>,
) -> ApiResult<Json<SessionResponse>> {
    if request.code.trim().is_empty() {
        return Err(ApiError::unprocessable());
    }
    let mut session = load_session(&state, &id).await?;
    if session.verified || session.code_requested_at.is_none() {
        return Err(conflict(&session));
    }
    if session.failed_attempts >= MAX_FAILED_ATTEMPTS {
        return Err(ApiError::with_body(
            StatusCode::TOO_MANY_REQUESTS,
            SessionResponse::from(&session),
        ));
    }
    if state
        .config
        .verification
        .check(session.code.as_deref(), &request.code)
    {
        session.verified = true;
    } else {
        session.failed_attempts += 1;
    }
    state.db.update_verification_session(&session).await?;
    Ok(Json((&session).into()))
}

#[cfg(test)]
mod tests {
    use super::super::test_util::TestServer;
    use super::*;
    use crate::verification::VerificationMode;
    use serde_json::{Value, json};

    async fn create(server: &TestServer) -> Value {
        let (status, body) = server
            .post(
                "/v1/verification/session",
                json!({"number": "+14155550100"}),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        body
    }

    async fn request_code(server: &TestServer, id: &str) -> (StatusCode, Value) {
        server
            .post(
                &format!("/v1/verification/session/{id}/code"),
                json!({"transport": "sms", "client": "android-2021-03"}),
            )
            .await
    }

    async fn submit(server: &TestServer, id: &str, code: &str) -> (StatusCode, Value) {
        server
            .put(
                &format!("/v1/verification/session/{id}/code"),
                json!({"code": code}),
            )
            .await
    }

    #[tokio::test]
    async fn create_returns_open_session() {
        let server = TestServer::new().await;
        let body = create(&server).await;
        let id = body["id"].as_str().unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(id).unwrap().len(), SESSION_ID_LEN);
        assert_eq!(
            body,
            json!({
                "id": id,
                "nextSms": 0,
                "nextCall": 0,
                "nextVerificationAttempt": null,
                "allowedToRequestCode": true,
                "requestedInformation": [],
                "verified": false,
            })
        );
    }

    #[tokio::test]
    async fn create_validates_request() {
        let server = TestServer::new().await;
        let (status, _) = server
            .post("/v1/verification/session", json!({"number": "12345"}))
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let (status, _) = server
            .post(
                "/v1/verification/session",
                json!({"number": "+14155550100", "pushToken": "abc"}),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let (status, _) = server
            .post(
                "/v1/verification/session",
                json!({"number": "+14155550100", "pushToken": "abc", "pushTokenType": "fcm"}),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn get_and_patch_session() {
        let server = TestServer::new().await;
        let created = create(&server).await;
        let path = format!(
            "/v1/verification/session/{}",
            created["id"].as_str().unwrap()
        );
        assert_eq!(server.get(&path).await, (StatusCode::OK, created.clone()));
        let (status, body) = server.patch(&path, json!({"captcha": "x"})).await;
        assert_eq!((status, body), (StatusCode::OK, created));
    }

    #[tokio::test]
    async fn unknown_and_malformed_sessions() {
        let server = TestServer::new().await;
        let (status, _) = server
            .get("/v1/verification/session/AAAAAAAAAAAAAAAAAAAAAA")
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = server.get("/v1/verification/session/not%20base64!").await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn verify_with_any_code() {
        let server = TestServer::with_verification(VerificationMode::Any).await;
        let id = create(&server).await["id"].as_str().unwrap().to_owned();

        let (status, body) = submit(&server, &id, "123456").await;
        assert_eq!(status, StatusCode::CONFLICT, "code must be requested first");
        assert_eq!(body["verified"], false);

        let (status, body) = request_code(&server, &id).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["nextVerificationAttempt"], 0);

        let (status, body) = submit(&server, &id, "123456").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["verified"], true);
        assert_eq!(body["allowedToRequestCode"], false);
        assert_eq!(body["nextSms"], Value::Null);

        let (status, _) = submit(&server, &id, "123456").await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _) = request_code(&server, &id).await;
        assert_eq!(status, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn verify_with_admin_code() {
        let server = TestServer::with_verification(VerificationMode::Admin).await;
        let id = create(&server).await["id"].as_str().unwrap().to_owned();
        request_code(&server, &id).await;

        let pending = server
            .state
            .db
            .pending_verification_codes(now_millis())
            .await
            .unwrap();
        let code = pending[0].code.clone().unwrap();

        let (_, body) = submit(&server, &id, "000000x").await;
        assert_eq!(body["verified"], false);
        let (_, body) = submit(&server, &id, &code).await;
        assert_eq!(body["verified"], true);
    }

    #[tokio::test]
    async fn too_many_wrong_codes() {
        let server = TestServer::with_verification(VerificationMode::Fixed {
            code: "111111".into(),
        })
        .await;
        let id = create(&server).await["id"].as_str().unwrap().to_owned();
        request_code(&server, &id).await;
        for _ in 0..MAX_FAILED_ATTEMPTS {
            let (status, _) = submit(&server, &id, "222222").await;
            assert_eq!(status, StatusCode::OK);
        }
        let (status, body) = submit(&server, &id, "111111").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["nextVerificationAttempt"], Value::Null);

        // Requesting a new code does not reset the attempt limit.
        request_code(&server, &id).await;
        let (status, _) = submit(&server, &id, "111111").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn request_code_validates_transport() {
        let server = TestServer::new().await;
        let id = create(&server).await["id"].as_str().unwrap().to_owned();
        let (status, _) = server
            .post(
                &format!("/v1/verification/session/{id}/code"),
                json!({"transport": "pigeon", "client": "ios"}),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
}
