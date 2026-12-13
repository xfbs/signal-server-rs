//! HTTP client for the server's REST API.

use anyhow::{Context, bail};
use libsignal_protocol::{
    GenericSignedPreKey, IdentityKeyPair, InMemSignalProtocolStore, KeyPair, KyberPreKeyId,
    KyberPreKeyRecord, KyberPreKeyStore, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore,
    Timestamp, kem,
};
use rand::Rng;
use reqwest::{Method, RequestBuilder, StatusCode};
use serde_json::{Value, json};
use signal_server_rs::base64;
use uuid::Uuid;

/// Keys and protocol state of one identity (ACI or PNI) of a device.
pub struct Identity {
    /// libsignal store holding the identity key, pre-keys and sessions.
    pub store: InMemSignalProtocolStore,
    /// Identity key pair.
    pub key_pair: IdentityKeyPair,
    /// Registration ID for this identity.
    pub registration_id: u32,
    /// Signed EC pre-key uploaded at registration.
    pub signed_pre_key: SignedPreKeyRecord,
    /// Kyber last resort key uploaded at registration.
    pub kem_last_resort_key: KyberPreKeyRecord,
}

impl Identity {
    /// Generates an identity with a signed pre-key and a Kyber last resort key.
    pub async fn generate(signed_pre_key_id: u32, kem_key_id: u32) -> anyhow::Result<Self> {
        let mut rng = rand::rng();
        let key_pair = IdentityKeyPair::generate(&mut rng);
        let registration_id = rng.random_range(1..=0x3FFF);
        let now = Timestamp::from_epoch_millis(0);

        let signed_key_pair = KeyPair::generate(&mut rng);
        let signature = key_pair
            .private_key()
            .calculate_signature(&signed_key_pair.public_key.serialize(), &mut rng)?;
        let signed_pre_key = SignedPreKeyRecord::new(
            SignedPreKeyId::from(signed_pre_key_id),
            now,
            &signed_key_pair,
            &signature,
        );
        let kem_last_resort_key = KyberPreKeyRecord::generate(
            kem::KeyType::Kyber1024,
            KyberPreKeyId::from(kem_key_id),
            key_pair.private_key(),
        )?;

        let mut store = InMemSignalProtocolStore::new(key_pair, registration_id)?;
        store
            .save_signed_pre_key(signed_pre_key.id()?, &signed_pre_key)
            .await?;
        store
            .save_kyber_pre_key(kem_last_resort_key.id()?, &kem_last_resort_key)
            .await?;
        Ok(Self {
            store,
            key_pair,
            registration_id,
            signed_pre_key,
            kem_last_resort_key,
        })
    }

    fn identity_key_json(&self) -> Value {
        json!(base64::encode(self.key_pair.identity_key().serialize()))
    }

    fn signed_pre_key_json(&self) -> anyhow::Result<Value> {
        Ok(json!({
            "keyId": u32::from(self.signed_pre_key.id()?),
            "publicKey": base64::encode(self.signed_pre_key.public_key()?.serialize()),
            "signature": base64::encode(self.signed_pre_key.signature()?),
        }))
    }

    fn kem_last_resort_key_json(&self) -> anyhow::Result<Value> {
        Ok(json!({
            "keyId": u32::from(self.kem_last_resort_key.id()?),
            "publicKey": base64::encode(self.kem_last_resort_key.public_key()?.serialize()),
            "signature": base64::encode(self.kem_last_resort_key.signature()?),
        }))
    }
}

/// A registered account, as seen from its primary device.
pub struct Account {
    /// Account identifier.
    pub aci: Uuid,
    /// Phone number identifier.
    pub pni: Uuid,
    /// Phone number.
    pub number: String,
    /// Device password.
    pub password: String,
    /// ACI keys and protocol state.
    pub aci_identity: Identity,
    /// PNI keys and protocol state.
    pub pni_identity: Identity,
}

impl Account {
    /// Username for Basic auth: the ACI, which implies the primary device.
    pub fn username(&self) -> String {
        self.aci.to_string()
    }
}

/// Client for a server's REST API.
#[derive(Debug, Clone)]
pub struct Client {
    http: reqwest::Client,
    base_url: String,
}

impl Client {
    /// Creates a client for the server at `base_url`.
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            http: reqwest::Client::new(),
            base_url: base_url.into(),
        }
    }

    /// Starts a request to `path` on the server.
    pub fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.http
            .request(method, format!("{}{path}", self.base_url))
    }

    /// Starts a request authenticated as the primary device of `account`.
    pub fn authenticated(&self, account: &Account, method: Method, path: &str) -> RequestBuilder {
        self.request(method, path)
            .basic_auth(account.username(), Some(&account.password))
    }

    /// Creates a verification session for `number` and verifies it with `code`.
    pub async fn verify_number(&self, number: &str, code: &str) -> anyhow::Result<String> {
        let session = expect_json(
            self.request(Method::POST, "/v1/verification/session")
                .json(&json!({"number": number})),
        )
        .await?;
        let id = session["id"]
            .as_str()
            .context("session without ID")?
            .to_owned();
        let path = format!("/v1/verification/session/{id}/code");
        expect_json(
            self.request(Method::POST, &path)
                .json(&json!({"transport": "sms", "client": "testclient"})),
        )
        .await?;
        let session = expect_json(
            self.request(Method::PUT, &path)
                .json(&json!({"code": code})),
        )
        .await?;
        if session["verified"] != true {
            bail!("session not verified: {session}");
        }
        Ok(id)
    }

    /// Verifies `number` with `code` and registers a new account for it.
    pub async fn register(&self, number: &str, code: &str) -> anyhow::Result<Account> {
        let session_id = self.verify_number(number, code).await?;
        let aci_identity = Identity::generate(1, 2).await?;
        let pni_identity = Identity::generate(3, 4).await?;
        let password = base64::encode(rand::random::<[u8; 18]>());
        let body = json!({
            "sessionId": session_id,
            "accountAttributes": {
                "fetchesMessages": true,
                "registrationId": aci_identity.registration_id,
                "pniRegistrationId": pni_identity.registration_id,
                "capabilities": {"storage": true},
                "unidentifiedAccessKey": base64::encode(rand::random::<[u8; 16]>()),
            },
            "skipDeviceTransfer": true,
            "aciIdentityKey": aci_identity.identity_key_json(),
            "pniIdentityKey": pni_identity.identity_key_json(),
            "aciSignedPreKey": aci_identity.signed_pre_key_json()?,
            "pniSignedPreKey": pni_identity.signed_pre_key_json()?,
            "aciPqLastResortPreKey": aci_identity.kem_last_resort_key_json()?,
            "pniPqLastResortPreKey": pni_identity.kem_last_resort_key_json()?,
        });
        let response = expect_json(
            self.request(Method::POST, "/v1/registration")
                .basic_auth(number, Some(&password))
                .json(&body),
        )
        .await?;
        Ok(Account {
            aci: parse_uuid(&response["uuid"])?,
            pni: parse_uuid(&response["pni"])?,
            number: number.to_owned(),
            password,
            aci_identity,
            pni_identity,
        })
    }

    /// Fetches the account's own identifiers.
    pub async fn whoami(&self, account: &Account) -> anyhow::Result<Value> {
        expect_json(self.authenticated(account, Method::GET, "/v1/accounts/whoami")).await
    }

    /// Deletes the account.
    pub async fn delete_account(&self, account: &Account) -> anyhow::Result<()> {
        let response = self
            .authenticated(account, Method::DELETE, "/v1/accounts/me")
            .send()
            .await?;
        expect_status(response.status(), StatusCode::NO_CONTENT)
    }
}

fn parse_uuid(value: &Value) -> anyhow::Result<Uuid> {
    Ok(value.as_str().context("expected a UUID string")?.parse()?)
}

fn expect_status(actual: StatusCode, expected: StatusCode) -> anyhow::Result<()> {
    if actual != expected {
        bail!("expected status {expected}, got {actual}");
    }
    Ok(())
}

/// Sends a request and parses a successful JSON response.
async fn expect_json(request: RequestBuilder) -> anyhow::Result<Value> {
    let response = request.send().await?;
    let status = response.status();
    let body = response.text().await?;
    if !status.is_success() {
        bail!("request failed with {status}: {body}");
    }
    Ok(serde_json::from_str(&body)?)
}
