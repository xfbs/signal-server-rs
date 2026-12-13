//! Long-lived server secrets.
//!
//! The server holds three secrets. The zkgroup server secret parameters are used
//! to issue anonymous credentials for profiles and groups. The sealed sender trust
//! root signs the server certificate, and the server certificate key signs the
//! short-lived sender certificates that clients attach to sealed sender messages.
//! Clients need the matching public values, which [`ServerKeys::public_values`]
//! returns.

use anyhow::{Context, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use libsignal_protocol::{KeyPair, PrivateKey, ServerCertificate};
use rand::{CryptoRng, Rng};
use serde::{Deserialize, Serialize};
use zkgroup::{RANDOMNESS_LEN, ServerPublicParams, ServerSecretParams};

/// Key ID of the generated server certificate.
const SERVER_CERTIFICATE_ID: u32 = 1;

/// Serialized server secrets, as stored in the configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secrets {
    /// zkgroup server secret parameters.
    #[serde(with = "base64_bytes")]
    pub zkgroup: Vec<u8>,

    /// Private key of the sealed sender trust root. Only needed to issue a new
    /// server certificate.
    #[serde(with = "base64_bytes")]
    pub trust_root: Vec<u8>,

    /// Sealed sender server certificate, signed by the trust root.
    #[serde(with = "base64_bytes")]
    pub server_certificate: Vec<u8>,

    /// Private key matching the server certificate.
    #[serde(with = "base64_bytes")]
    pub server_certificate_key: Vec<u8>,
}

/// Parsed and validated server secrets.
pub struct ServerKeys {
    /// zkgroup server secret parameters.
    pub zkgroup: ServerSecretParams,
    /// Sealed sender trust root.
    pub trust_root: KeyPair,
    /// Sealed sender server certificate.
    pub server_certificate: ServerCertificate,
    /// Private key matching the server certificate.
    pub server_certificate_key: PrivateKey,
}

/// Public values that clients must be configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicValues {
    /// Base64 serialized zkgroup server public parameters.
    pub zkgroup: String,
    /// Base64 serialized sealed sender trust root public key.
    pub trust_root: String,
}

impl Secrets {
    /// Generates a fresh set of secrets.
    pub fn generate<R: Rng + CryptoRng>(rng: &mut R) -> anyhow::Result<Self> {
        let mut randomness = [0u8; RANDOMNESS_LEN];
        rng.fill_bytes(&mut randomness);
        let zkgroup = ServerSecretParams::generate(randomness);

        let trust_root = KeyPair::generate(rng);
        let certificate_key = KeyPair::generate(rng);
        let certificate = ServerCertificate::new(
            SERVER_CERTIFICATE_ID,
            certificate_key.public_key,
            &trust_root.private_key,
            rng,
        )?;

        Ok(Self {
            zkgroup: zkgroup::serialize(&zkgroup),
            trust_root: trust_root.private_key.serialize(),
            server_certificate: certificate.serialized()?.to_vec(),
            server_certificate_key: certificate_key.private_key.serialize(),
        })
    }

    /// Parses the secrets and checks that they are consistent with each other.
    pub fn parse(&self) -> anyhow::Result<ServerKeys> {
        let zkgroup = zkgroup::deserialize::<ServerSecretParams>(&self.zkgroup)
            .context("invalid zkgroup server secret")?;
        let trust_root = KeyPair::try_from(
            PrivateKey::deserialize(&self.trust_root).context("invalid trust root key")?,
        )
        .context("invalid trust root key")?;
        let server_certificate = ServerCertificate::deserialize(&self.server_certificate)
            .context("invalid server certificate")?;
        let server_certificate_key = PrivateKey::deserialize(&self.server_certificate_key)
            .context("invalid server certificate key")?;

        ensure!(
            server_certificate.validate(&trust_root.public_key)?,
            "server certificate is not signed by the trust root"
        );
        ensure!(
            server_certificate.public_key()? == server_certificate_key.public_key()?,
            "server certificate key does not match the server certificate"
        );

        Ok(ServerKeys {
            zkgroup,
            trust_root,
            server_certificate,
            server_certificate_key,
        })
    }
}

impl std::fmt::Display for PublicValues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "zkgroup server public params: {}", self.zkgroup)?;
        write!(f, "sealed sender trust root: {}", self.trust_root)
    }
}

impl ServerKeys {
    /// Returns the public values that clients need to talk to this server.
    pub fn public_values(&self) -> PublicValues {
        let public_params: ServerPublicParams = self.zkgroup.get_public_params();
        PublicValues {
            zkgroup: BASE64.encode(zkgroup::serialize(&public_params)),
            trust_root: BASE64.encode(self.trust_root.public_key.serialize()),
        }
    }
}

/// Serde helper that stores bytes as a base64 string.
mod base64_bytes {
    use super::BASE64;
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        BASE64.decode(text).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libsignal_protocol::PublicKey;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    fn secrets() -> Secrets {
        Secrets::generate(&mut StdRng::seed_from_u64(1)).unwrap()
    }

    #[test]
    fn generated_secrets_parse() {
        let keys = secrets().parse().unwrap();
        assert_eq!(
            keys.server_certificate.key_id().unwrap(),
            SERVER_CERTIFICATE_ID
        );
    }

    #[test]
    fn generation_is_random() {
        let mut rng = rand::rng();
        let a = Secrets::generate(&mut rng).unwrap();
        let b = Secrets::generate(&mut rng).unwrap();
        assert_ne!(a.zkgroup, b.zkgroup);
        assert_ne!(a.trust_root, b.trust_root);
    }

    #[test]
    fn rejects_certificate_from_other_trust_root() {
        let mut a = secrets();
        let b = Secrets::generate(&mut StdRng::seed_from_u64(2)).unwrap();
        a.trust_root = b.trust_root;
        let error = a.parse().err().unwrap().to_string();
        assert!(error.contains("not signed by the trust root"), "{error}");
    }

    #[test]
    fn rejects_mismatched_certificate_key() {
        let mut a = secrets();
        let b = Secrets::generate(&mut StdRng::seed_from_u64(2)).unwrap();
        a.server_certificate_key = b.server_certificate_key;
        let error = a.parse().err().unwrap().to_string();
        assert!(error.contains("does not match"), "{error}");
    }

    #[test]
    fn rejects_corrupt_zkgroup_secret() {
        let mut a = secrets();
        a.zkgroup.truncate(10);
        assert!(a.parse().is_err());
    }

    #[test]
    fn roundtrips_through_toml() {
        let secrets = secrets();
        let text = toml::to_string(&secrets).unwrap();
        assert_eq!(toml::from_str::<Secrets>(&text).unwrap(), secrets);
    }

    #[test]
    fn public_values_match_secrets() {
        let keys = secrets().parse().unwrap();
        let public = keys.public_values();
        let trust_root =
            PublicKey::deserialize(&BASE64.decode(&public.trust_root).unwrap()).unwrap();
        assert_eq!(trust_root, keys.trust_root.public_key);
        let params: ServerPublicParams =
            zkgroup::deserialize(&BASE64.decode(&public.zkgroup).unwrap()).unwrap();
        assert_eq!(
            zkgroup::serialize(&params),
            zkgroup::serialize(&keys.zkgroup.get_public_params())
        );
    }
}
