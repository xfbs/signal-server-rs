//! Command-line interface.

use crate::config::Config;
use crate::db::Database;
use clap::{Parser, Subcommand};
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
}

impl Cli {
    /// Runs the selected subcommand.
    pub async fn run(self) -> anyhow::Result<()> {
        tracing_subscriber::fmt()
            .with_env_filter(
                EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
            )
            .init();

        match self.command {
            Command::Serve => {
                let config = Config::load(&self.config)?;
                let db = Database::open(&config.data_dir).await?;
                let result = crate::http::serve(&config, db.clone()).await;
                db.close().await;
                result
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
}
