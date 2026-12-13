//! Command-line interface.

use crate::api::now_millis;
use crate::config::{Config, default_listen};
use crate::db::Database;
use crate::keys::Secrets;
use crate::verification::VerificationMode;
use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

/// Self-hostable Signal-compatible server.
#[derive(Parser, Debug)]
#[command(version, about)]
pub struct Cli {
    /// Path to the configuration file.
    #[arg(
        short,
        long,
        env = "SIGNAL_SERVER_CONFIG",
        default_value = "config.toml"
    )]
    pub config: PathBuf,

    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands of the server binary.
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the server.
    Serve,

    /// Generate server secrets and write a new configuration file.
    Init {
        /// Directory holding the database and stored files.
        #[arg(long, default_value = "data")]
        data_dir: PathBuf,

        /// Address the HTTP server listens on.
        #[arg(long, default_value_t = default_listen())]
        listen: SocketAddr,

        /// URL under which clients reach the server, if it differs from the
        /// listen address, as behind a reverse proxy.
        #[arg(long)]
        public_url: Option<String>,
    },

    /// Print the public values that clients must be configured with.
    PublicValues,

    /// List verification codes waiting to be passed on to users.
    ///
    /// Only used with the `admin` verification mode.
    VerificationCodes,
}

impl Cli {
    /// Runs the selected subcommand.
    pub async fn run(self) -> anyhow::Result<()> {
        // Ignore the error when a subscriber is already set, as happens in tests.
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
            )
            .try_init();

        match self.command {
            Command::Serve => {
                let config = Config::load(&self.config)?;
                let db = Database::open(&config.data_dir).await?;
                let result = crate::api::serve(config, db.clone()).await;
                db.close().await;
                result
            }
            Command::Init {
                data_dir,
                listen,
                public_url,
            } => {
                let config = Config {
                    listen,
                    public_url,
                    data_dir,
                    verification: VerificationMode::default(),
                    client_ip_header: None,
                    remote_config: Default::default(),
                    rate_limits: Default::default(),
                    secrets: Secrets::generate(&mut rand::rng())?,
                };
                config.write_new(&self.config)?;
                println!("wrote {}", self.config.display());
                println!("{}", config.secrets.parse()?.public_values());
                Ok(())
            }
            Command::VerificationCodes => {
                let config = Config::load(&self.config)?;
                let db = Database::open(&config.data_dir).await?;
                let sessions = db.pending_verification_codes(now_millis()).await?;
                db.close().await;
                for session in sessions {
                    println!("{}\t{}", session.number, session.code.unwrap_or_default());
                }
                Ok(())
            }
            Command::PublicValues => {
                let config = Config::load(&self.config)?;
                println!("{}", config.secrets.parse()?.public_values());
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_serve_with_config() {
        let cli = Cli::try_parse_from(["signal-server-rs", "-c", "/etc/s.toml", "serve"]).unwrap();
        assert_eq!(cli.config, PathBuf::from("/etc/s.toml"));
        assert!(matches!(cli.command, Command::Serve));
    }

    #[test]
    fn parses_init_defaults() {
        let cli = Cli::try_parse_from(["signal-server-rs", "init"]).unwrap();
        let Command::Init {
            data_dir,
            listen,
            public_url,
        } = cli.command
        else {
            panic!("expected init");
        };
        assert_eq!(data_dir, PathBuf::from("data"));
        assert_eq!(listen, default_listen());
        assert_eq!(public_url, None);
    }

    #[tokio::test]
    async fn init_writes_loadable_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let path_arg = path.to_str().unwrap();
        let cli = Cli::try_parse_from(["signal-server-rs", "-c", path_arg, "init"]).unwrap();
        cli.run().await.unwrap();
        Config::load(&path).unwrap().secrets.parse().unwrap();

        let cli = Cli::try_parse_from(["signal-server-rs", "-c", path_arg, "init"]).unwrap();
        assert!(cli.run().await.is_err());
    }
}
