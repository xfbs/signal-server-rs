//! Helpers for testing API handlers against a temporary database.

use super::{AppState, router};
use crate::config::Config;
use crate::db::Database;
use crate::identifiers::ServiceId;
use crate::keys::Secrets;
use crate::verification::VerificationMode;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use libsignal_protocol::IdentityKeyPair;
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde_json::Value;
use tower::ServiceExt;

/// An in-process server with its own temporary data directory.
pub struct TestServer {
    pub state: AppState,
    _dir: tempfile::TempDir,
}

impl TestServer {
    /// Issues a group send token for `recipients` in a group of `members`.
    pub fn group_send_token(&self, members: &[ServiceId], recipients: &[ServiceId]) -> String {
        let now_seconds = (super::now_millis() / 1000) as u64;
        crate::group_send::issue_token(&self.state.keys.zkgroup, members, recipients, now_seconds)
    }

    /// Creates a server that accepts any verification code.
    pub async fn new() -> Self {
        Self::with_verification(VerificationMode::Any).await
    }

    /// Creates a server with the given verification mode.
    pub async fn with_verification(verification: VerificationMode) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        let config = Config {
            public_url: None,
            listen: crate::config::default_listen(),
            data_dir: dir.path().to_owned(),
            verification,
            client_ip_header: None,
            remote_config: Default::default(),
            rate_limits: Default::default(),
            turn: None,
            secrets: Secrets::generate(&mut StdRng::seed_from_u64(0)).unwrap(),
        };
        let state = AppState::new(config, db).unwrap();
        Self { state, _dir: dir }
    }

    /// Lowers `limit` to `capacity` permits that come back after an hour, so
    /// tests can exceed it quickly.
    pub fn limit_to(&mut self, limit: crate::limits::Limit, capacity: u32) {
        let rate = crate::limits::RateLimit {
            capacity,
            regeneration: std::time::Duration::from_secs(60 * 60),
        };
        let overrides = [(limit.name().to_owned(), rate)].into();
        self.state.limiter = crate::limits::RateLimiter::new(&overrides);
    }

    /// Sends a request and returns the status and raw body.
    pub async fn send(&self, request: Request<Body>) -> (StatusCode, Vec<u8>) {
        let response = router(self.state.clone()).oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, body.to_vec())
    }

    /// Sends a request with an optional JSON body and authorization header.
    pub async fn json(
        &self,
        method: Method,
        uri: &str,
        auth: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(auth) = auth {
            builder = builder.header(header::AUTHORIZATION, auth);
        }
        let request = match body {
            Some(body) => builder
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => builder.body(Body::empty()),
        };
        let (status, body) = self.send(request.unwrap()).await;
        let value = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body)
                .unwrap_or(Value::String(String::from_utf8_lossy(&body).into()))
        };
        (status, value)
    }

    pub async fn get(&self, uri: &str) -> (StatusCode, Value) {
        self.json(Method::GET, uri, None, None).await
    }

    pub async fn get_text(&self, uri: &str) -> (StatusCode, String) {
        let (status, body) = self
            .send(Request::get(uri).body(Body::empty()).unwrap())
            .await;
        (status, String::from_utf8(body).unwrap())
    }

    pub async fn post(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        self.json(Method::POST, uri, None, Some(body)).await
    }

    pub async fn put(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        self.json(Method::PUT, uri, None, Some(body)).await
    }

    pub async fn patch(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        self.json(Method::PATCH, uri, None, Some(body)).await
    }
}

/// Builds a Basic `Authorization` header value.
pub fn basic_auth(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        crate::base64::encode(format!("{username}:{password}"))
    )
}

/// Builds a valid registration request body with fresh keys.
pub fn registration_body(session_id: &str) -> Value {
    let mut rng = rand::rng();
    let aci = IdentityKeyPair::generate(&mut rng);
    let pni = IdentityKeyPair::generate(&mut rng);
    registration_body_with_keys(session_id, &aci, &pni)
}

/// Builds a valid registration request body for the given identity keys.
///
/// The ACI keys use IDs 1 and 3, the PNI keys IDs 2 and 4. Registration IDs are
/// 1 for the ACI and 2 for the PNI.
pub fn registration_body_with_keys(
    session_id: &str,
    aci: &IdentityKeyPair,
    pni: &IdentityKeyPair,
) -> Value {
    use crate::api::entities::tests::{signed_ec_key, signed_kem_key};

    let mut rng = rand::rng();
    serde_json::json!({
        "sessionId": session_id,
        "accountAttributes": {
            "fetchesMessages": true,
            "registrationId": 1,
            "pniRegistrationId": 2,
            "capabilities": {"storage": true},
            "unidentifiedAccessKey": crate::base64::encode([7u8; 16]),
        },
        "skipDeviceTransfer": false,
        "aciIdentityKey": crate::base64::encode(aci.identity_key().serialize()),
        "pniIdentityKey": crate::base64::encode(pni.identity_key().serialize()),
        "aciSignedPreKey": signed_ec_key(aci, 1, &mut rng),
        "pniSignedPreKey": signed_ec_key(pni, 2, &mut rng),
        "aciPqLastResortPreKey": signed_kem_key(aci, 3, &mut rng),
        "pniPqLastResortPreKey": signed_kem_key(pni, 4, &mut rng),
    })
}

impl TestServer {
    /// Creates a verification session and returns its ID.
    pub async fn session(&self, number: &str) -> String {
        let (status, body) = self
            .post(
                "/v1/verification/session",
                serde_json::json!({"number": number}),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        body["id"].as_str().unwrap().to_owned()
    }

    /// Creates a verified session, assuming any code is accepted.
    pub async fn verified_session(&self, number: &str) -> String {
        let id = self.session(number).await;
        let path = format!("/v1/verification/session/{id}/code");
        self.post(
            &path,
            serde_json::json!({"transport": "sms", "client": "test"}),
        )
        .await;
        let (_, body) = self.put(&path, serde_json::json!({"code": "1"})).await;
        assert_eq!(body["verified"], true);
        id
    }
}

impl TestServer {
    /// Registers an account and returns the registration response.
    pub async fn register(&self, number: &str, password: &str) -> Value {
        let session = self.verified_session(number).await;
        let (status, body) = self
            .json(
                Method::POST,
                "/v1/registration",
                Some(&basic_auth(number, password)),
                Some(registration_body(&session)),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }
}

/// A registered account with its keys, for tests that act as the client.
pub struct TestAccount {
    /// ACI as a string.
    pub aci: String,
    /// PNI as a string.
    pub pni: String,
    /// Authorization header for the primary device.
    pub auth: String,
    /// ACI identity key pair.
    pub aci_identity: IdentityKeyPair,
    /// PNI identity key pair.
    pub pni_identity: IdentityKeyPair,
}

impl TestServer {
    /// Registers an account and keeps its identity keys.
    pub async fn register_account(&self, number: &str) -> TestAccount {
        let mut rng = rand::rng();
        let aci_identity = IdentityKeyPair::generate(&mut rng);
        let pni_identity = IdentityKeyPair::generate(&mut rng);
        let session = self.verified_session(number).await;
        let body = registration_body_with_keys(&session, &aci_identity, &pni_identity);
        let (status, response) = self
            .json(
                Method::POST,
                "/v1/registration",
                Some(&basic_auth(number, "password")),
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        let aci = response["uuid"].as_str().unwrap().to_owned();
        TestAccount {
            auth: basic_auth(&aci, "password"),
            aci,
            pni: response["pni"].as_str().unwrap().to_owned(),
            aci_identity,
            pni_identity,
        }
    }
}
