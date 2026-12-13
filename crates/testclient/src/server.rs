//! In-process server for tests.

use signal_server_rs::config::Config;
use signal_server_rs::db::Database;
use signal_server_rs::keys::Secrets;
use signal_server_rs::verification::VerificationMode;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// A server running on a random local port, stopped when dropped.
pub struct TestServer {
    address: SocketAddr,
    verification_code: String,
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
            listen: address,
            data_dir: data_dir.path().to_owned(),
            verification: VerificationMode::Fixed {
                code: verification_code.clone(),
            },
            secrets: Secrets::generate(&mut rand::rng())?,
        };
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
