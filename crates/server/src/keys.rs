//! Long-lived server secrets.
//!
//! The zkgroup server secret parameters are used to issue anonymous credentials
//! for profiles and groups, and the calling parameters to issue credentials for
//! call links. The sealed sender trust root signs the server certificate, and the
//! server certificate key signs the short-lived sender certificates that clients
//! attach to sealed sender messages. Clients need the matching public values,
//! which [`ServerKeys::public_values`] returns.

use anyhow::{Context, ensure};
use libsignal_protocol::{KeyPair, PrivateKey, ServerCertificate};
use rand::{CryptoRng, Rng};
use serde::{Deserialize, Serialize};
use zkgroup::generic_server_params::{
    GenericServerSecretParams, GenericServerSecretParamsStandard,
};
use zkgroup::{RANDOMNESS_LEN, ServerPublicParams, ServerSecretParams};

/// Key ID of the generated server certificate.
const SERVER_CERTIFICATE_ID: u32 = 1;

/// Serialized server secrets, as stored in the configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secrets {
    /// zkgroup server secret parameters.
    #[serde(with = "crate::base64::bytes")]
    pub zkgroup: Vec<u8>,

    /// zkgroup generic server secret parameters for call link credentials.
    #[serde(with = "crate::base64::bytes")]
    pub calling: Vec<u8>,

    /// Private key of the sealed sender trust root. Only needed to issue a new
    /// server certificate.
    #[serde(with = "crate::base64::bytes")]
    pub trust_root: Vec<u8>,

    /// Sealed sender server certificate, signed by the trust root.
    #[serde(with = "crate::base64::bytes")]
    pub server_certificate: Vec<u8>,

    /// Private key matching the server certificate.
    #[serde(with = "crate::base64::bytes")]
    pub server_certificate_key: Vec<u8>,
}

/// Parsed and validated server secrets.
#[derive(Clone)]
pub struct ServerKeys {
    /// zkgroup server secret parameters.
    pub zkgroup: ServerSecretParams,
    /// zkgroup generic server secret parameters for call link credentials.
    pub calling: GenericServerSecretParams,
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
    /// Base64 serialized zkgroup generic server public parameters for calling.
    pub calling: String,
    /// Base64 serialized sealed sender trust root public key.
    pub trust_root: String,
}

impl Secrets {
    /// Generates a fresh set of secrets.
    pub fn generate<R: Rng + CryptoRng>(rng: &mut R) -> anyhow::Result<Self> {
        let mut randomness = [0u8; RANDOMNESS_LEN];
        rng.fill_bytes(&mut randomness);
        let zkgroup = ServerSecretParams::generate(randomness);
        rng.fill_bytes(&mut randomness);
        let calling = GenericServerSecretParamsStandard::generate(randomness);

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
            calling: zkgroup::serialize(&calling),
            trust_root: trust_root.private_key.serialize(),
            server_certificate: certificate.serialized()?.to_vec(),
            server_certificate_key: certificate_key.private_key.serialize(),
        })
    }

    /// Parses the secrets and checks that they are consistent with each other.
    pub fn parse(&self) -> anyhow::Result<ServerKeys> {
        let zkgroup = zkgroup::deserialize::<ServerSecretParams>(&self.zkgroup)
            .context("invalid zkgroup server secret")?;
        let calling = GenericServerSecretParams::try_from(self.calling.as_slice())
            .ok()
            .context("invalid calling server secret")?;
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
            calling,
            trust_root,
            server_certificate,
            server_certificate_key,
        })
    }
}

impl std::fmt::Debug for ServerKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerKeys").finish_non_exhaustive()
    }
}

impl std::fmt::Display for PublicValues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "zkgroup server public params: {}", self.zkgroup)?;
        writeln!(f, "calling server public params: {}", self.calling)?;
        write!(f, "sealed sender trust root: {}", self.trust_root)
    }
}

impl ServerKeys {
    /// Returns the public values that clients need to talk to this server.
    pub fn public_values(&self) -> PublicValues {
        let public_params: ServerPublicParams = self.zkgroup.get_public_params();
        PublicValues {
            zkgroup: crate::base64::encode(zkgroup::serialize(&public_params)),
            calling: crate::base64::encode(zkgroup::serialize(&self.calling.get_public_params())),
            trust_root: crate::base64::encode(self.trust_root.public_key.serialize()),
        }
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
        assert_ne!(a.calling, b.calling);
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
    fn rejects_corrupt_calling_secret() {
        let mut a = secrets();
        a.calling.truncate(10);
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
            PublicKey::deserialize(&crate::base64::decode(&public.trust_root).unwrap()).unwrap();
        assert_eq!(trust_root, keys.trust_root.public_key);
        let params: ServerPublicParams =
            zkgroup::deserialize(&crate::base64::decode(&public.zkgroup).unwrap()).unwrap();
        assert_eq!(
            zkgroup::serialize(&params),
            zkgroup::serialize(&keys.zkgroup.get_public_params())
        );
        let calling = crate::base64::decode(&public.calling).unwrap();
        assert_eq!(
            calling,
            zkgroup::serialize(&keys.calling.get_public_params())
        );
        assert!(
            zkgroup::generic_server_params::GenericServerPublicParams::try_from(calling.as_slice())
                .is_ok()
        );
    }
}
