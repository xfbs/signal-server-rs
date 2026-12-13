//! Relays for calls (`/v2/calling/relays`).
//!
//! Clients ask for TURN credentials before a call, so that they can relay the
//! call when they cannot reach each other directly.

use super::{ApiResult, AppState, AuthenticatedDevice};
use crate::limits::Limit;
use crate::turn::TurnCredentials;
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

/// Routes for calling relays.
pub fn router() -> Router<AppState> {
    Router::new().route("/v2/calling/relays", get(relays))
}

#[derive(Debug, Serialize)]
struct RelaysResponse {
    relays: Vec<TurnCredentials>,
}

/// Hands out credentials for the configured TURN server, or no relays if
/// there is none.
async fn relays(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
) -> ApiResult<Json<RelaysResponse>> {
    state.limit(Limit::GetCallingRelays, auth.aci)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let relays = state
        .config
        .turn
        .iter()
        .map(|turn| turn.credentials(now, rand::random()))
        .collect();
    Ok(Json(RelaysResponse { relays }))
}

#[cfg(test)]
mod tests {
    use super::super::test_util::TestServer;
    use crate::limits::Limit;
    use crate::turn::TurnConfig;
    use axum::http::{Method, StatusCode};
    use hmac::{Hmac, KeyInit, Mac};
    use serde_json::{Value, json};
    use sha1::Sha1;
    use std::sync::Arc;
    use std::time::Duration;

    const NUMBER: &str = "+14155550100";

    fn with_turn(server: &mut TestServer) {
        let mut config = (*server.state.config).clone();
        config.turn = Some(TurnConfig {
            secret: "secret".into(),
            urls: vec!["turn:turn.example.com:3478".into()],
            urls_with_ips: Vec::new(),
            hostname: None,
            ttl: Duration::from_secs(600),
        });
        server.state.config = Arc::new(config);
    }

    async fn relays(server: &TestServer, auth: &str) -> (StatusCode, Value) {
        server
            .json(Method::GET, "/v2/calling/relays", Some(auth), None)
            .await
    }

    #[tokio::test]
    async fn hands_out_turn_credentials() {
        let mut server = TestServer::new().await;
        with_turn(&mut server);
        let account = server.register_account(NUMBER).await;
        let (status, body) = relays(&server, &account.auth).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let relay = &body["relays"][0];
        assert_eq!(relay["ttl"], 600);
        assert_eq!(relay["urls"], json!(["turn:turn.example.com:3478"]));
        assert_eq!(relay["urlsWithIps"], json!([]));
        assert_eq!(relay["hostname"], Value::Null);

        // The TURN server can check the password with the shared secret.
        let username = relay["username"].as_str().unwrap();
        let mut mac = Hmac::<Sha1>::new_from_slice(b"secret").unwrap();
        mac.update(username.as_bytes());
        let password = crate::base64::decode(relay["password"].as_str().unwrap()).unwrap();
        mac.verify_slice(&password).unwrap();

        // Credentials of separate requests differ.
        let (_, again) = relays(&server, &account.auth).await;
        assert_ne!(again["relays"][0]["username"], relay["username"]);
    }

    #[tokio::test]
    async fn no_relays_without_turn_server() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        let (status, body) = relays(&server, &account.auth).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"relays": []}));
    }

    #[tokio::test]
    async fn relays_need_authentication_and_are_rate_limited() {
        let mut server = TestServer::new().await;
        let (status, _) = server.get("/v2/calling/relays").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        server.limit_to(Limit::GetCallingRelays, 1);
        let account = server.register_account(NUMBER).await;
        assert_eq!(relays(&server, &account.auth).await.0, StatusCode::OK);
        let (status, _) = relays(&server, &account.auth).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }
}
