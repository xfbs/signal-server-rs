//! Command-line interface.

use crate::api::{FILES_DIR, now_millis};
use crate::config::{Config, default_listen};
use crate::db::Database;
use crate::files::FileStore;
use crate::keys::Secrets;
use crate::verification::VerificationMode;
use anyhow::{Context, bail};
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

    /// Inspect and delete accounts.
    Accounts {
        #[command(subcommand)]
        command: AccountsCommand,
    },
}

/// Subcommands for managing accounts.
#[derive(Subcommand, Debug)]
pub enum AccountsCommand {
    /// List accounts with their ACI, phone number, number of devices,
    /// creation date and last activity.
    List,

    /// Show an account and its devices.
    Show {
        /// ACI or phone number of the account.
        account: String,
    },

    /// Remove the registration lock of an account.
    ///
    /// This lets someone who verifies the account's phone number register it
    /// again, for example a user who lost all devices and cannot wait for the
    /// lock to expire.
    Unlock {
        /// ACI or phone number of the account.
        account: String,
    },

    /// Delete an account with its devices, messages and profiles.
    ///
    /// Devices that are connected to a running server keep their open
    /// connection until they reconnect, but can no longer act as the account.
    Delete {
        /// ACI or phone number of the account.
        account: String,

        /// Confirm the deletion, which cannot be undone.
        #[arg(long)]
        yes: bool,
    },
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
                    turn: None,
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
            Command::Accounts { command } => {
                let config = Config::load(&self.config)?;
                let db = Database::open(&config.data_dir).await?;
                let result = run_accounts(&config, &db, command).await;
                db.close().await;
                print!("{}", result?);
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

/// Runs an accounts subcommand and returns its output.
async fn run_accounts(
    config: &Config,
    db: &Database,
    command: AccountsCommand,
) -> anyhow::Result<String> {
    let find = |reference: String| async move {
        crate::admin::find_account(db, &reference)
            .await?
            .with_context(|| format!("no account {reference}"))
    };
    match command {
        AccountsCommand::List => crate::admin::list_accounts(db).await,
        AccountsCommand::Show { account } => {
            crate::admin::show_account(db, &find(account).await?).await
        }
        AccountsCommand::Unlock { account } => {
            let account = find(account).await?;
            db.set_registration_lock(account.aci, None).await?;
            Ok(format!(
                "removed the registration lock of {} ({})\n",
                account.aci, account.number
            ))
        }
        AccountsCommand::Delete { account, yes } => {
            let account = find(account).await?;
            if !yes {
                bail!(
                    "deleting {} ({}) cannot be undone, pass --yes to confirm",
                    account.aci,
                    account.number
                );
            }
            let files = FileStore::new(config.data_dir.join(FILES_DIR));
            crate::admin::delete_account(db, &files, &account).await?;
            Ok(format!("deleted {} ({})\n", account.aci, account.number))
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

    #[tokio::test]
    async fn deletes_accounts_only_when_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let path_arg = path.to_str().unwrap();
        let data_arg = dir.path().join("data");
        let data_arg = data_arg.to_str().unwrap();
        let cli = |args: &[&str]| {
            let mut all = vec!["signal-server-rs", "-c", path_arg];
            all.extend_from_slice(args);
            Cli::try_parse_from(all).unwrap()
        };
        cli(&["init", "--data-dir", data_arg]).run().await.unwrap();
        let config = Config::load(&path).unwrap();
        let db = Database::open(&config.data_dir).await.unwrap();
        db.register(&crate::db::test_registration("+14155550100", "pw"), 0)
            .await
            .unwrap();

        let run = |args: &[&str]| {
            let Command::Accounts { command } = cli(args).command else {
                panic!("expected accounts");
            };
            run_accounts(&config, &db, command)
        };
        let lock = crate::auth::SaltedTokenHash::generate("token", &mut rand::rng());
        let aci = db
            .accounts()
            .await
            .unwrap()
            .first()
            .map(|account| account.aci)
            .unwrap();
        db.set_registration_lock(aci, Some(&lock)).await.unwrap();
        run(&["accounts", "unlock", "+14155550100"]).await.unwrap();
        let account = db.account(aci).await.unwrap().unwrap();
        assert_eq!(account.settings.registration_lock, None);

        assert!(run(&["accounts", "delete", "+14155550100"]).await.is_err());
        assert_eq!(run(&["accounts", "list"]).await.unwrap().lines().count(), 1);
        let output = run(&["accounts", "delete", "+14155550100", "--yes"])
            .await
            .unwrap();
        assert!(output.starts_with("deleted "));
        assert_eq!(run(&["accounts", "list"]).await.unwrap(), "");
        assert!(run(&["accounts", "show", "+14155550100"]).await.is_err());
    }
}
