//! In-process server for tests.

use libsignal_protocol::PublicKey;
use signal_server_rs::config::Config;
use signal_server_rs::db::Database;
use signal_server_rs::identifiers::ServiceId;
use signal_server_rs::keys::{PublicValues, Secrets, ServerKeys};
use signal_server_rs::verification::VerificationMode;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// A server running on a random local port, stopped when dropped.
pub struct TestServer {
    address: SocketAddr,
    verification_code: String,
    keys: ServerKeys,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
    _data_dir: tempfile::TempDir,
}

impl TestServer {
    /// Starts a server with fresh secrets and a fixed verification code.
    pub async fn start() -> anyhow::Result<Self> {
        let data_dir = tempfile::tempdir()?;
        let verification_code = "123456".to_owned();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let config = Config {
            public_url: None,
            listen: address,
            data_dir: data_dir.path().to_owned(),
            verification: VerificationMode::Fixed {
                code: verification_code.clone(),
            },
            client_ip_header: None,
            remote_config: Default::default(),
            rate_limits: Default::default(),
            turn: None,
            secrets: Secrets::generate(&mut rand::rng())?,
        };
        let keys = config.secrets.parse()?;
        let db = Database::open(&config.data_dir).await?;
        let (shutdown, stopped) = oneshot::channel();
        let task = tokio::spawn(signal_server_rs::api::serve_on(
            listener,
            config,
            db,
            async {
                let _ = stopped.await;
            },
        ));
        Ok(Self {
            address,
            verification_code,
            keys,
            shutdown: Some(shutdown),
            task: Some(task),
            _data_dir: data_dir,
        })
    }

    /// Base URL of the server, without a trailing slash.
    pub fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    /// The verification code the server accepts.
    pub fn verification_code(&self) -> &str {
        &self.verification_code
    }

    /// Public values that clients are configured with.
    pub fn public_values(&self) -> PublicValues {
        self.keys.public_values()
    }

    /// Public key that sender certificates chain up to.
    pub fn trust_root(&self) -> PublicKey {
        self.keys.trust_root.public_key
    }

    /// Issues a group send token for `recipients` in a group of `members`,
    /// standing in for the group endorsements a real server hands out.
    pub fn group_send_token(&self, members: &[ServiceId], recipients: &[ServiceId]) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        signal_server_rs::group_send::issue_token(
            &self.keys.zkgroup,
            members,
            recipients,
            now.as_secs(),
        )
    }

    /// Stops the server and waits for it to shut down.
    pub async fn stop(mut self) -> anyhow::Result<()> {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        match self.task.take() {
            Some(task) => task.await?,
            None => Ok(()),
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }
}
