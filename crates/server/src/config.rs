//! Server configuration, loaded from a single TOML file.

use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Top-level server configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address the HTTP server listens on.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,

    /// Directory holding the database and stored files.
    pub data_dir: PathBuf,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8080))
}

impl Config {
    /// Parses a configuration from TOML text.
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(text)?)
    }

    /// Reads and parses the configuration file at `path`.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config file {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parsing config file {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_config() {
        let config = Config::parse(r#"data_dir = "/var/lib/signal""#).unwrap();
        assert_eq!(config.listen, default_listen());
        assert_eq!(config.data_dir, PathBuf::from("/var/lib/signal"));
    }

    #[test]
    fn parses_listen_address() {
        let config = Config::parse(
            r#"
            listen = "0.0.0.0:443"
            data_dir = "data"
            "#,
        )
        .unwrap();
        assert_eq!(config.listen, "0.0.0.0:443".parse().unwrap());
    }

    #[test]
    fn rejects_unknown_fields() {
        assert!(Config::parse("data_dir = \"d\"\nlisten_port = 1").is_err());
    }

    #[test]
    fn requires_data_dir() {
        assert!(Config::parse("").is_err());
    }

    #[test]
    fn roundtrips_through_toml() {
        let config = Config {
            listen: "[::1]:9000".parse().unwrap(),
            data_dir: "data".into(),
        };
        let text = toml::to_string(&config).unwrap();
        assert_eq!(Config::parse(&text).unwrap(), config);
    }

    #[test]
    fn loads_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "data_dir = \"d\"").unwrap();
        assert_eq!(Config::load(&path).unwrap().data_dir, PathBuf::from("d"));
        assert!(Config::load(&dir.path().join("missing.toml")).is_err());
    }
}
