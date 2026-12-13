//! Helpers for testing API handlers against a temporary database.

use super::{AppState, router};
use crate::config::Config;
use crate::db::Database;
use crate::keys::Secrets;
use crate::verification::VerificationMode;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt;

/// An in-process server with its own temporary data directory.
pub struct TestServer {
    pub state: AppState,
    _dir: tempfile::TempDir,
}

impl TestServer {
    /// Creates a server that accepts any verification code.
    pub async fn new() -> Self {
        Self::with_verification(VerificationMode::Any).await
    }

    /// Creates a server with the given verification mode.
    pub async fn with_verification(verification: VerificationMode) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path()).await.unwrap();
        let config = Config {
            listen: crate::config::default_listen(),
            data_dir: dir.path().to_owned(),
            verification,
            secrets: Secrets::generate(&mut StdRng::seed_from_u64(0)).unwrap(),
        };
        let state = AppState {
            db,
            config: Arc::new(config),
        };
        Self { state, _dir: dir }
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
