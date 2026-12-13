//! Registration lock (`/v1/accounts/registration_lock`).
//!
//! A registration lock keeps others from registering an account's phone number
//! while the account is in use, even if they can verify the number. Clients
//! derive the lock token from the user's PIN. Registering the number, or moving
//! another account to it, then needs the token until none of the account's
//! devices has been seen for a week.
//!
//! The reference server hands out credentials for its secure value recovery
//! service with a failed attempt, so that clients can recover the token from
//! the PIN. This server has no such service. A user who lost all devices has to
//! wait for the lock to expire, or ask the administrator to remove it.

use super::{ApiError, ApiResult, AppState, AuthenticatedDevice};
use crate::auth::SaltedTokenHash;
use crate::db::{Account, Device};
use crate::limits::Limit;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::put;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

/// How long after the account was last seen its registration lock expires,
/// in milliseconds.
pub const LOCK_DURATION_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// Length of a registration lock token, in hex characters.
const TOKEN_LEN: usize = 64;

/// Routes for setting and removing the registration lock.
pub fn router() -> Router<AppState> {
    Router::new().route(
        "/v1/accounts/registration_lock",
        put(set_lock).delete(remove_lock),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetLockRequest {
    registration_lock: String,
}

async fn set_lock(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Json(request): Json<SetLockRequest>,
) -> ApiResult<StatusCode> {
    if request.registration_lock.len() != TOKEN_LEN {
        return Err(ApiError::unprocessable());
    }
    let lock = SaltedTokenHash::generate(&request.registration_lock, &mut rand::rng());
    state
        .db
        .set_registration_lock(auth.aci, Some(&lock))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_lock(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
) -> ApiResult<StatusCode> {
    state.db.set_registration_lock(auth.aci, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Body of a 423 response for a missing or wrong registration lock token.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LockFailure {
    /// Milliseconds until the lock expires.
    time_remaining: i64,
    /// Credentials for secure value recovery, which this server does not have.
    svr2_credentials: Option<()>,
}

/// Milliseconds until the registration lock of an account with `devices`
/// expires, which is zero or less once it has.
fn time_remaining(devices: &[Device], now: i64) -> i64 {
    let last_seen = devices
        .iter()
        .map(|device| device.last_seen)
        .max()
        .unwrap_or(i64::MIN / 2);
    last_seen + LOCK_DURATION_MS - now
}

/// Checks that `token` unlocks the registration lock of `account`, whose
/// phone number someone else proved to own.
///
/// Wrong tokens count against a daily limit per phone number, so the PIN
/// cannot be guessed quickly.
pub(super) fn verify(
    state: &AppState,
    account: &Account,
    devices: &[Device],
    token: Option<&str>,
    now: i64,
) -> ApiResult<()> {
    let Some(lock) = &account.settings.registration_lock else {
        return Ok(());
    };
    let time_remaining = time_remaining(devices, now);
    if time_remaining <= 0 {
        return Ok(());
    }
    let token = token.filter(|token| !token.is_empty());
    if token.is_some() {
        state.limit(Limit::Pin, &account.number)?;
    }
    if token.is_some_and(|token| lock.verify(token)) {
        state.limiter.reset(Limit::Pin, account.number.as_str());
        return Ok(());
    }
    tracing::info!(aci = %account.aci, "registration lock blocked registration");
    Err(ApiError::with_body(
        StatusCode::LOCKED,
        LockFailure {
            time_remaining,
            svr2_credentials: None,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{TestAccount, TestServer, basic_auth, registration_body};
    use super::LOCK_DURATION_MS;
    use crate::limits::Limit;
    use axum::http::{Method, StatusCode};
    use serde_json::{Value, json};

    const NUMBER: &str = "+14155550100";

    fn token() -> String {
        "a".repeat(64)
    }

    /// Registers an account and sets its registration lock.
    async fn locked_account(server: &TestServer) -> TestAccount {
        let account = server.register_account(NUMBER).await;
        let (status, _) = server
            .json(
                Method::PUT,
                "/v1/accounts/registration_lock",
                Some(&account.auth),
                Some(json!({"registrationLock": token()})),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        account
    }

    /// Registers `NUMBER` again with `lock` as the registration lock token.
    async fn reregister(server: &TestServer, lock: Option<&str>) -> (StatusCode, Value) {
        let session = server.verified_session(NUMBER).await;
        let mut body = registration_body(&session);
        if let Some(lock) = lock {
            body["accountAttributes"]["registrationLock"] = json!(lock);
        }
        server
            .json(
                Method::POST,
                "/v1/registration",
                Some(&basic_auth(NUMBER, "new password")),
                Some(body),
            )
            .await
    }

    #[tokio::test]
    async fn lock_blocks_registration_without_token() {
        let server = TestServer::new().await;
        locked_account(&server).await;

        for lock in [None, Some("b".repeat(64))] {
            let (status, body) = reregister(&server, lock.as_deref()).await;
            assert_eq!(status, StatusCode::LOCKED);
            let remaining = body["timeRemaining"].as_i64().unwrap();
            assert!(remaining > 0 && remaining <= LOCK_DURATION_MS);
            assert_eq!(body["svr2Credentials"], Value::Null);
        }
        let (status, body) = reregister(&server, Some(&token())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["reregistration"], true);
    }

    #[tokio::test]
    async fn lock_expires_when_account_is_unused() {
        let server = TestServer::new().await;
        locked_account(&server).await;
        sqlx::query("UPDATE devices SET last_seen = 0")
            .execute(server.state.db.pool())
            .await
            .unwrap();
        let (status, _) = reregister(&server, None).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn wrong_tokens_are_rate_limited() {
        let mut server = TestServer::new().await;
        locked_account(&server).await;
        server.limit_to(Limit::Pin, 1);
        let wrong = "b".repeat(64);
        assert_eq!(
            reregister(&server, Some(&wrong)).await.0,
            StatusCode::LOCKED
        );
        assert_eq!(
            reregister(&server, Some(&wrong)).await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn sets_and_removes_lock() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let aci = account.aci.parse().unwrap();
        let path = "/v1/accounts/registration_lock";

        let (status, _) = server
            .json(
                Method::PUT,
                path,
                Some(&account.auth),
                Some(json!({"registrationLock": "ab"})),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        let token = "a".repeat(64);
        let (status, _) = server
            .json(
                Method::PUT,
                path,
                Some(&account.auth),
                Some(json!({"registrationLock": token})),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let stored = server.state.db.account(aci).await.unwrap().unwrap();
        assert!(stored.settings.registration_lock.unwrap().verify(&token));

        let (status, _) = server
            .json(Method::DELETE, path, Some(&account.auth), None)
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let stored = server.state.db.account(aci).await.unwrap().unwrap();
        assert_eq!(stored.settings.registration_lock, None);
    }
}
