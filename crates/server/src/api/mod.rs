//! HTTP API.
//!
//! Routes follow the reference server's REST API, so that unmodified clients can
//! talk to this server. Each submodule covers one area of the API.

mod accounts;
mod attachments;
mod auth;
mod calling;
mod cdn;
mod certificates;
mod client_ip;
mod devices;
mod entities;
mod error;
mod groups;
mod keys;
mod messages;
mod multi_recipient;
mod numbers;
mod profiles;
mod protobuf;
mod provisioning;
mod receipts;
mod registration;
mod registration_lock;
pub mod remote_config;
mod stickers;
mod storage;
#[cfg(test)]
mod test_util;
mod transfer;
mod tus;
mod usernames;
mod verification;
mod websocket;

pub use auth::AuthenticatedDevice;
pub use client_ip::ClientIp;
pub use error::{ApiError, ApiResult};

use crate::config::Config;
use crate::db::Database;
use crate::delivery::DeliveryHub;
use crate::external::CredentialIssuer;
use crate::files::{FileStore, WriteLocks};
use crate::keys::ServerKeys;
use crate::limits::{Limit, RateLimiter};
use crate::linking::LinkNotifier;
use crate::mailbox::Mailbox;
use crate::provisioning::ProvisioningHub;
use crate::upload::UploadSigner;
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Router, routing::get};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;

/// Shared state available to all request handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    /// Server database.
    pub db: Database,
    /// Server configuration.
    pub config: Arc<Config>,
    /// Connected devices waiting for messages.
    pub hub: DeliveryHub,
    /// Parsed server secrets.
    pub keys: Arc<ServerKeys>,
    /// Uploaded files.
    pub files: FileStore,
    /// Signs upload forms.
    pub upload_signer: UploadSigner,
    /// Devices waiting for a new device to be linked.
    pub links: LinkNotifier,
    /// Open provisioning sockets of new devices.
    pub provisioning: ProvisioningHub,
    /// Uploads that a request is writing to.
    pub upload_locks: WriteLocks,
    /// Issues credentials for the storage service routes.
    pub storage_credentials: CredentialIssuer,
    /// Rate limits shared by all requests.
    pub limiter: RateLimiter,
    /// Requests of new devices to restore account data, by token.
    pub restore_requests: Mailbox<String, transfer::RestoreRequest>,
    /// Where transfer archives for linked devices were uploaded.
    pub transfer_archives: Mailbox<transfer::ArchiveKey, transfer::TransferArchive>,
}

/// Name of the directory below the data directory that holds uploaded files.
pub const FILES_DIR: &str = "files";

impl AppState {
    /// Takes a permit for `key` from the bucket of `limit`, or fails with a
    /// rate limit error.
    pub fn limit(&self, limit: Limit, key: impl std::fmt::Display) -> ApiResult<()> {
        Ok(self.limiter.check(limit, &key.to_string())?)
    }

    /// Creates the state for serving `config` from `db`.
    pub fn new(config: Config, db: Database) -> anyhow::Result<Self> {
        let (restore_requests, transfer_archives) = transfer::mailboxes();
        Ok(Self {
            restore_requests,
            transfer_archives,
            db,
            upload_signer: UploadSigner::derive(&config.secrets.zkgroup),
            storage_credentials: CredentialIssuer::derive(
                &config.secrets.zkgroup,
                storage::CREDENTIAL_INFO,
            ),
            keys: Arc::new(config.secrets.parse()?),
            limiter: RateLimiter::new(&config.rate_limits),
            files: FileStore::new(config.data_dir.join(FILES_DIR)),
            config: Arc::new(config),
            hub: DeliveryHub::default(),
            links: LinkNotifier::default(),
            provisioning: ProvisioningHub::default(),
            upload_locks: WriteLocks::default(),
        })
    }
}

/// Builds the router with all HTTP routes.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .merge(verification::router())
        .merge(registration::router())
        .merge(accounts::router())
        .merge(keys::router())
        .merge(messages::router())
        .merge(multi_recipient::router())
        .merge(websocket::router())
        .merge(certificates::router())
        .merge(cdn::router())
        .merge(profiles::router())
        .merge(devices::router())
        .merge(provisioning::router())
        .merge(tus::router())
        .merge(attachments::router())
        .merge(groups::router())
        .merge(storage::router())
        .merge(usernames::router())
        .merge(numbers::router())
        .merge(remote_config::router())
        .merge(calling::router())
        .merge(stickers::router())
        .merge(registration_lock::router())
        .merge(transfer::router())
        .with_state(state)
}

/// Returns the current time in milliseconds since the Unix epoch.
pub fn now_millis() -> i64 {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
}

/// Health check, which fails if the database does not answer.
async fn health(State(state): State<AppState>) -> (StatusCode, &'static str) {
    match state.db.ping().await {
        Ok(()) => (StatusCode::OK, "ok"),
        Err(error) => {
            tracing::error!(%error, "health check failed");
            (StatusCode::SERVICE_UNAVAILABLE, "database unavailable")
        }
    }
}

/// Binds to the configured address and serves requests until Ctrl-C.
pub async fn serve(config: Config, db: Database) -> anyhow::Result<()> {
    let listener = TcpListener::bind(config.listen).await?;
    serve_on(listener, config, db, shutdown_signal()).await
}

/// Serves requests on `listener` until `shutdown` resolves.
pub async fn serve_on(
    listener: TcpListener,
    config: Config,
    db: Database,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    tracing::info!(address = %listener.local_addr()?, "listening");
    let state = AppState::new(config, db)?;
    let cleanup = tokio::spawn(clean_up_periodically(state.clone()));
    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await;
    cleanup.abort();
    Ok(result?)
}

/// How often expired files are deleted.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Deletes expired attachments and abandoned uploads, and forgets unused rate
/// limit buckets, once at startup and then every [`CLEANUP_INTERVAL`].
async fn clean_up_periodically(state: AppState) {
    let mut interval = tokio::time::interval(CLEANUP_INTERVAL);
    loop {
        interval.tick().await;
        state.limiter.prune();
        state.restore_requests.prune();
        state.transfer_archives.prune();
        if let Err(error) = tus::collect_garbage(&state, now_millis()).await {
            tracing::error!(error = format!("{error:#}"), "cleanup failed");
        }
    }
}

/// Resolves when the process receives Ctrl-C, or on Unix SIGTERM, which
/// service managers and container runtimes send to stop a process.
async fn shutdown_signal() {
    let interrupt = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "failed to listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                terminate.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "failed to listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
    tracing::info!("shutting down");
}

#[cfg(test)]
mod tests {
    use super::test_util::TestServer;
    use super::*;

    #[tokio::test]
    async fn health_returns_ok() {
        let server = TestServer::new().await;
        let (status, body) = server.get_text("/health").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "ok");
    }

    #[tokio::test]
    async fn health_fails_when_database_is_closed() {
        let server = TestServer::new().await;
        server.state.db.close().await;
        let (status, _) = server.get_text("/health").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn unknown_route_is_not_found() {
        let server = TestServer::new().await;
        let (status, _) = server.get_text("/nope").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[test]
    fn now_is_after_2020() {
        assert!(now_millis() > 1_577_836_800_000);
    }
}
