//! HTTP client for the server's REST API.

use anyhow::{Context, bail};
use libsignal_protocol::{
    CiphertextMessage, CiphertextMessageType, PreKeySignalMessage, ProtocolAddress,
    SealedSenderDecryptionResult, SenderCertificate, SignalMessage, message_decrypt,
    message_encrypt, process_prekey_bundle, sealed_sender_decrypt, sealed_sender_encrypt,
};
use libsignal_protocol::{
    DeviceId, GenericSignedPreKey, IdentityKey, IdentityKeyPair, InMemSignalProtocolStore, KeyPair,
    KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyBundle, PreKeyId, PreKeyRecord,
    PreKeyStore, PublicKey, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore, Timestamp, kem,
};
use rand::Rng;
use reqwest::{Method, RequestBuilder, StatusCode};
use serde_json::{Value, json};
use signal_proto::textsecure::{Envelope, envelope};
use signal_server_rs::base64;
use std::time::SystemTime;
use uuid::Uuid;
use zkgroup::profiles::ProfileKey;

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
        let key_pair = IdentityKeyPair::generate(&mut rand::rng());
        Self::with_key_pair(key_pair, signed_pre_key_id, kem_key_id).await
    }

    /// Creates the state of another device sharing the identity `key_pair`, with
    /// its own registration ID and pre-keys.
    pub async fn with_key_pair(
        key_pair: IdentityKeyPair,
        signed_pre_key_id: u32,
        kem_key_id: u32,
    ) -> anyhow::Result<Self> {
        let mut rng = rand::rng();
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

    /// Generates `count` one-time EC and Kyber pre-keys with IDs starting at
    /// `first_id`, saves them in the store and returns them as an upload body.
    pub async fn generate_one_time_keys(
        &mut self,
        first_id: u32,
        count: u32,
    ) -> anyhow::Result<Value> {
        let mut rng = rand::rng();
        let mut ec_keys = Vec::new();
        let mut kem_keys = Vec::new();
        for id in first_id..first_id + count {
            let key_pair = KeyPair::generate(&mut rng);
            let record = PreKeyRecord::new(PreKeyId::from(id), &key_pair);
            self.store.save_pre_key(PreKeyId::from(id), &record).await?;
            ec_keys.push(json!({
                "keyId": id,
                "publicKey": base64::encode(key_pair.public_key.serialize()),
            }));

            let record = KyberPreKeyRecord::generate(
                kem::KeyType::Kyber1024,
                KyberPreKeyId::from(id),
                self.key_pair.private_key(),
            )?;
            self.store
                .save_kyber_pre_key(KyberPreKeyId::from(id), &record)
                .await?;
            kem_keys.push(json!({
                "keyId": id,
                "publicKey": base64::encode(record.public_key()?.serialize()),
                "signature": base64::encode(record.signature()?),
            }));
        }
        Ok(json!({"preKeys": ec_keys, "pqPreKeys": kem_keys}))
    }

    /// The identity key as sent in requests.
    pub fn identity_key_json(&self) -> Value {
        json!(base64::encode(self.key_pair.identity_key().serialize()))
    }

    /// The signed EC pre-key as sent in requests.
    pub fn signed_pre_key_json(&self) -> anyhow::Result<Value> {
        Ok(json!({
            "keyId": u32::from(self.signed_pre_key.id()?),
            "publicKey": base64::encode(self.signed_pre_key.public_key()?.serialize()),
            "signature": base64::encode(self.signed_pre_key.signature()?),
        }))
    }

    /// The Kyber last resort key as sent in requests.
    pub fn kem_last_resort_key_json(&self) -> anyhow::Result<Value> {
        Ok(json!({
            "keyId": u32::from(self.kem_last_resort_key.id()?),
            "publicKey": base64::encode(self.kem_last_resort_key.public_key()?.serialize()),
            "signature": base64::encode(self.kem_last_resort_key.signature()?),
        }))
    }
}

/// A registered account, as seen from one of its devices.
pub struct Account {
    /// Account identifier.
    pub aci: Uuid,
    /// Phone number identifier.
    pub pni: Uuid,
    /// ID of the device this account state belongs to.
    pub device_id: u8,
    /// Phone number.
    pub number: String,
    /// Device password.
    pub password: String,
    /// Key with which the account encrypts its profile, shared with contacts.
    pub profile_key: ProfileKey,
    /// Key that lets others send sealed sender messages to this account,
    /// derived from the profile key.
    pub access_key: [u8; 16],
    /// ACI keys and protocol state.
    pub aci_identity: Identity,
    /// PNI keys and protocol state.
    pub pni_identity: Identity,
}

impl Account {
    /// Hex encoded profile version of the current profile key.
    pub fn profile_version(&self) -> String {
        let version = self
            .profile_key
            .get_profile_key_version(libsignal_protocol::Aci::from(self.aci));
        String::from_utf8_lossy(&version.hex_bytes()).into_owned()
    }

    /// Username for Basic auth: the ACI for the primary device, followed by the
    /// device ID for linked devices.
    pub fn username(&self) -> String {
        if self.device_id == 1 {
            self.aci.to_string()
        } else {
            format!("{}.{}", self.aci, self.device_id)
        }
    }

    /// Protocol address of this device.
    pub fn address(&self) -> ProtocolAddress {
        ProtocolAddress::new(
            self.aci.to_string(),
            DeviceId::new(self.device_id).expect("valid device ID"),
        )
    }

    /// Starts a session with `remote` from a fetched pre-key bundle.
    pub async fn start_session(
        &mut self,
        remote: &ProtocolAddress,
        bundle: &PreKeyBundle,
    ) -> anyhow::Result<()> {
        let local = self.address();
        let store = &mut self.aci_identity.store;
        process_prekey_bundle(
            remote,
            &local,
            &mut store.session_store,
            &mut store.identity_store,
            bundle,
            SystemTime::now(),
            &mut rand::rng(),
        )
        .await?;
        Ok(())
    }

    /// Encrypts `plaintext` for `remote` and returns a message entry for a send
    /// request, with the envelope type that matches the ciphertext.
    pub async fn encrypt(
        &mut self,
        remote: &ProtocolAddress,
        registration_id: u32,
        plaintext: &[u8],
    ) -> anyhow::Result<Value> {
        let local = self.address();
        let store = &mut self.aci_identity.store;
        let ciphertext = message_encrypt(
            plaintext,
            remote,
            &local,
            &mut store.session_store,
            &mut store.identity_store,
            SystemTime::now(),
            &mut rand::rng(),
        )
        .await?;
        let envelope_type = match ciphertext.message_type() {
            CiphertextMessageType::PreKey => 3,
            CiphertextMessageType::Whisper => 1,
            other => bail!("unexpected ciphertext type {other:?}"),
        };
        Ok(json!({
            "type": envelope_type,
            "destinationDeviceId": u32::from(remote.device_id()),
            "destinationRegistrationId": registration_id,
            "content": base64::encode(ciphertext.serialize()),
        }))
    }

    /// Encrypts `plaintext` for `remote` as a sealed sender message and returns
    /// a message entry for a send request.
    pub async fn sealed_encrypt(
        &mut self,
        remote: &ProtocolAddress,
        registration_id: u32,
        certificate: &SenderCertificate,
        plaintext: &[u8],
    ) -> anyhow::Result<Value> {
        let store = &mut self.aci_identity.store;
        let ciphertext = sealed_sender_encrypt(
            remote,
            certificate,
            plaintext,
            &mut store.session_store,
            &mut store.identity_store,
            SystemTime::now(),
            &mut rand::rng(),
        )
        .await?;
        Ok(json!({
            "type": envelope::Type::UnidentifiedSender as i32,
            "destinationDeviceId": u32::from(remote.device_id()),
            "destinationRegistrationId": registration_id,
            "content": base64::encode(ciphertext),
        }))
    }

    /// Decrypts a sealed sender envelope that holds a one-to-one message,
    /// checking the sender certificate against `trust_root`.
    pub async fn sealed_decrypt(
        &mut self,
        envelope: &Envelope,
        trust_root: &PublicKey,
    ) -> anyhow::Result<SealedSenderDecryptionResult> {
        if envelope.r#type() != envelope::Type::UnidentifiedSender {
            bail!("unexpected envelope type {:?}", envelope.r#type());
        }
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?;
        let store = &mut self.aci_identity.store;
        Ok(sealed_sender_decrypt(
            envelope.content(),
            trust_root,
            Timestamp::from_epoch_millis(u64::try_from(now.as_millis())?),
            None,
            self.aci.to_string(),
            DeviceId::new(self.device_id)?,
            &mut store.identity_store,
            &mut store.session_store,
            &mut store.pre_key_store,
            &store.signed_pre_key_store,
            &mut store.kyber_pre_key_store,
        )
        .await?)
    }

    /// Decrypts an envelope from an identified sender.
    pub async fn decrypt(&mut self, envelope: &Envelope) -> anyhow::Result<Vec<u8>> {
        let source = Uuid::from_slice(envelope.source_service_id())?;
        let device = u8::try_from(envelope.source_device())?;
        let remote = ProtocolAddress::new(source.to_string(), DeviceId::new(device)?);
        let ciphertext = match envelope.r#type() {
            envelope::Type::PrekeyBundle => CiphertextMessage::PreKeySignalMessage(
                PreKeySignalMessage::try_from(envelope.content())?,
            ),
            envelope::Type::Ciphertext => {
                CiphertextMessage::SignalMessage(SignalMessage::try_from(envelope.content())?)
            }
            other => bail!("unexpected envelope type {other:?}"),
        };
        let local = self.address();
        let store = &mut self.aci_identity.store;
        Ok(message_decrypt(
            &ciphertext,
            &remote,
            &local,
            &mut store.session_store,
            &mut store.identity_store,
            &mut store.pre_key_store,
            &store.signed_pre_key_store,
            &mut store.kyber_pre_key_store,
            &mut rand::rng(),
        )
        .await?)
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
        let profile_key = ProfileKey::generate(rand::random());
        let access_key = profile_key.derive_access_key();
        let body = json!({
            "sessionId": session_id,
            "accountAttributes": {
                "fetchesMessages": true,
                "registrationId": aci_identity.registration_id,
                "pniRegistrationId": pni_identity.registration_id,
                "capabilities": {"storage": true},
                "unidentifiedAccessKey": base64::encode(access_key),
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
            device_id: 1,
            number: number.to_owned(),
            password,
            profile_key,
            access_key,
            aci_identity,
            pni_identity,
        })
    }

    /// Fetches the account's own identifiers.
    pub async fn whoami(&self, account: &Account) -> anyhow::Result<Value> {
        expect_json(self.authenticated(account, Method::GET, "/v1/accounts/whoami")).await
    }

    /// Generates one-time pre-keys for an identity and uploads them.
    ///
    /// `identity` is `aci` or `pni`.
    pub async fn upload_one_time_keys(
        &self,
        account: &mut Account,
        identity: &str,
        first_id: u32,
        count: u32,
    ) -> anyhow::Result<()> {
        let keys = match identity {
            "aci" => &mut account.aci_identity,
            "pni" => &mut account.pni_identity,
            _ => bail!("unknown identity {identity}"),
        };
        let body = keys.generate_one_time_keys(first_id, count).await?;
        let path = format!("/v2/keys?identity={identity}");
        let response = self
            .authenticated(account, Method::PUT, &path)
            .json(&body)
            .send()
            .await?;
        expect_status(response.status(), StatusCode::NO_CONTENT)
    }

    /// Returns the number of one-time EC and Kyber pre-keys stored for an identity.
    pub async fn pre_key_counts(
        &self,
        account: &Account,
        identity: &str,
    ) -> anyhow::Result<(u64, u64)> {
        let path = format!("/v2/keys?identity={identity}");
        let body = expect_json(self.authenticated(account, Method::GET, &path)).await?;
        let count = |field: &str| body[field].as_u64().context("missing count");
        Ok((count("count")?, count("pqCount")?))
    }

    /// Fetches pre-key bundles for `target` (a service ID string) and `device`
    /// (a device ID or `*`), authenticated as `account`.
    pub async fn fetch_pre_key_bundles(
        &self,
        account: &Account,
        target: &str,
        device: &str,
    ) -> anyhow::Result<Vec<PreKeyBundle>> {
        let path = format!("/v2/keys/{target}/{device}");
        let body = expect_json(self.authenticated(account, Method::GET, &path)).await?;
        let identity_key = IdentityKey::decode(&decode_field(&body["identityKey"])?)?;
        let devices = body["devices"].as_array().context("missing devices")?;
        devices
            .iter()
            .map(|device| parse_bundle(device, identity_key))
            .collect()
    }

    /// Opens a WebSocket authenticated as the primary device of `account`.
    pub async fn connect(&self, account: &Account) -> anyhow::Result<crate::Socket> {
        crate::Socket::connect(
            &self.base_url,
            Some((&account.username(), &account.password)),
        )
        .await
    }

    /// Opens a provisioning WebSocket, as a device that wants to be linked.
    pub async fn connect_provisioning(&self) -> anyhow::Result<crate::Socket> {
        crate::Socket::connect_path(&self.base_url, "/v1/websocket/provisioning/", None).await
    }

    /// Asks for a link token as `account`, and returns the token and its
    /// identifier.
    pub async fn link_token(&self, account: &Account) -> anyhow::Result<(String, String)> {
        let body =
            expect_json(self.authenticated(account, Method::GET, "/v1/devices/provisioning/code"))
                .await?;
        let field = |name: &str| {
            body[name]
                .as_str()
                .map(str::to_owned)
                .with_context(|| format!("missing {name}"))
        };
        Ok((field("verificationCode")?, field("tokenIdentifier")?))
    }

    /// Sends a provisioning message to a provisioning address as `account`.
    pub async fn send_provisioning(
        &self,
        account: &Account,
        address: &str,
        message: &[u8],
    ) -> anyhow::Result<StatusCode> {
        let path = format!("/v1/provisioning/{address}");
        let response = self
            .authenticated(account, Method::PUT, &path)
            .json(&json!({"body": base64::encode(message)}))
            .send()
            .await?;
        Ok(response.status())
    }

    /// Links a new device to the account of `primary` with a link token, and
    /// returns the account state of the new device.
    ///
    /// A real client learns the identity keys and profile key from the
    /// provisioning message. Here they are copied from the primary device.
    pub async fn link_device(&self, primary: &Account, token: &str) -> anyhow::Result<Account> {
        let aci_identity = Identity::with_key_pair(primary.aci_identity.key_pair, 21, 22).await?;
        let pni_identity = Identity::with_key_pair(primary.pni_identity.key_pair, 23, 24).await?;
        let password = base64::encode(rand::random::<[u8; 18]>());
        let body = json!({
            "verificationCode": token,
            "accountAttributes": {
                "fetchesMessages": true,
                "registrationId": aci_identity.registration_id,
                "pniRegistrationId": pni_identity.registration_id,
                "name": base64::encode(b"linked device"),
                "capabilities": {"storage": true},
            },
            "aciSignedPreKey": aci_identity.signed_pre_key_json()?,
            "pniSignedPreKey": pni_identity.signed_pre_key_json()?,
            "aciPqLastResortPreKey": aci_identity.kem_last_resort_key_json()?,
            "pniPqLastResortPreKey": pni_identity.kem_last_resort_key_json()?,
        });
        let response = expect_json(
            self.request(Method::PUT, "/v1/devices/link")
                .basic_auth(&primary.number, Some(&password))
                .json(&body),
        )
        .await?;
        let device_id = response["deviceId"].as_u64().context("missing device ID")?;
        Ok(Account {
            aci: parse_uuid(&response["uuid"])?,
            pni: parse_uuid(&response["pni"])?,
            device_id: u8::try_from(device_id)?,
            number: primary.number.clone(),
            password,
            profile_key: primary.profile_key,
            access_key: primary.access_key,
            aci_identity,
            pni_identity,
        })
    }

    /// Waits for a device to be linked with the token named by `identifier`,
    /// and returns the status code with the device information.
    pub async fn wait_for_linked_device(
        &self,
        account: &Account,
        identifier: &str,
        timeout_seconds: u32,
    ) -> anyhow::Result<(StatusCode, Value)> {
        let path =
            format!("/v1/devices/wait_for_linked_device/{identifier}?timeout={timeout_seconds}");
        send_for_json(self.authenticated(account, Method::GET, &path)).await
    }

    /// Lists the devices of the account.
    pub async fn devices(&self, account: &Account) -> anyhow::Result<Value> {
        expect_json(self.authenticated(account, Method::GET, "/v1/devices")).await
    }

    /// Removes a device from the account.
    pub async fn remove_device(&self, account: &Account, device_id: u8) -> anyhow::Result<()> {
        let path = format!("/v1/devices/{device_id}");
        let response = self
            .authenticated(account, Method::DELETE, &path)
            .send()
            .await?;
        expect_status(response.status(), StatusCode::NO_CONTENT)
    }

    /// Asks for an attachment upload form for `length` bytes.
    pub async fn attachment_form(&self, account: &Account, length: usize) -> anyhow::Result<Value> {
        let path = format!("/v4/attachments/form/upload?uploadLength={length}");
        expect_json(self.authenticated(account, Method::GET, &path)).await
    }

    /// Starts a tus upload of `length` bytes with an attachment upload form,
    /// and returns the upload's location.
    pub async fn start_upload(&self, form: &Value, length: usize) -> anyhow::Result<String> {
        let location = form["signedUploadLocation"]
            .as_str()
            .context("missing upload location")?;
        let response = self
            .with_form_headers(self.http.post(location), form)?
            .header("Tus-Resumable", "1.0.0")
            .header("Upload-Length", length)
            .send()
            .await?;
        expect_status(response.status(), StatusCode::CREATED)?;
        Ok(response
            .headers()
            .get("location")
            .context("missing location")?
            .to_str()?
            .to_owned())
    }

    /// Appends `bytes` to a tus upload at `offset`, and returns the new offset.
    pub async fn append_upload(
        &self,
        form: &Value,
        location: &str,
        offset: usize,
        bytes: Vec<u8>,
    ) -> anyhow::Result<u64> {
        let response = self
            .with_form_headers(self.http.patch(location), form)?
            .header("Tus-Resumable", "1.0.0")
            .header("Upload-Offset", offset)
            .header("Content-Type", "application/offset+octet-stream")
            .body(bytes)
            .send()
            .await?;
        expect_status(response.status(), StatusCode::NO_CONTENT)?;
        upload_offset(&response)
    }

    /// Asks how many bytes of a tus upload the server has.
    pub async fn upload_offset(&self, form: &Value, location: &str) -> anyhow::Result<u64> {
        let response = self
            .with_form_headers(self.http.head(location), form)?
            .header("Tus-Resumable", "1.0.0")
            .send()
            .await?;
        expect_status(response.status(), StatusCode::OK)?;
        upload_offset(&response)
    }

    fn with_form_headers(
        &self,
        mut request: RequestBuilder,
        form: &Value,
    ) -> anyhow::Result<RequestBuilder> {
        let headers = form["headers"].as_object().context("missing headers")?;
        for (name, value) in headers {
            request = request.header(name, value.as_str().context("header is not a string")?);
        }
        Ok(request)
    }

    /// Downloads an attachment from CDN 3, starting at byte `offset`.
    pub async fn download_attachment(&self, key: &str, offset: usize) -> anyhow::Result<Vec<u8>> {
        let mut request = self.request(Method::GET, &format!("/cdn3/attachments/{key}"));
        if offset > 0 {
            request = request.header("Range", format!("bytes={offset}-"));
        }
        let response = request.send().await?;
        if !response.status().is_success() {
            bail!("download failed with {}", response.status());
        }
        Ok(response.bytes().await?.to_vec())
    }

    /// Opens an unauthenticated WebSocket.
    pub async fn connect_unauthenticated(&self) -> anyhow::Result<crate::Socket> {
        crate::Socket::connect(&self.base_url, None).await
    }

    /// Sends a message list to `destination` (a service ID string) as `account`
    /// and returns the status code and response body.
    pub async fn send_messages(
        &self,
        account: &Account,
        destination: &str,
        body: &Value,
    ) -> anyhow::Result<(StatusCode, Value)> {
        let path = format!("/v1/messages/{destination}");
        send_for_json(self.authenticated(account, Method::PUT, &path).json(body)).await
    }

    /// Fetches a sender certificate for sealed sender messages from `account`.
    pub async fn delivery_certificate(
        &self,
        account: &Account,
    ) -> anyhow::Result<SenderCertificate> {
        let path = "/v1/certificate/delivery";
        let body = expect_json(self.authenticated(account, Method::GET, path)).await?;
        Ok(SenderCertificate::deserialize(&decode_field(
            &body["certificate"],
        )?)?)
    }

    /// Sends a sealed sender message list to `destination` (a service ID
    /// string) without credentials, authorized by the recipient's access key.
    pub async fn send_sealed(
        &self,
        destination: &str,
        access_key: &[u8; 16],
        body: &Value,
    ) -> anyhow::Result<(StatusCode, Value)> {
        let path = format!("/v1/messages/{destination}");
        let request = self
            .request(Method::PUT, &path)
            .header("unidentified-access-key", base64::encode(access_key))
            .json(body);
        send_for_json(request).await
    }

    /// Sends a sealed sender v2 message to all of its recipients, authorized by
    /// a group send token.
    pub async fn send_multi_recipient(
        &self,
        token: &str,
        message: Vec<u8>,
    ) -> anyhow::Result<(StatusCode, Value)> {
        let request = self
            .request(Method::PUT, "/v1/messages/multi_recipient")
            .header("content-type", "application/vnd.signal-messenger.mrm")
            .header("group-send-token", token)
            .body(message);
        send_for_json(request).await
    }

    /// Sets the account's profile for its current profile key, with placeholder
    /// ciphertexts of the right sizes. Returns the avatar upload form if
    /// `avatar` is set.
    pub async fn set_profile(&self, account: &Account, avatar: bool) -> anyhow::Result<Value> {
        let commitment = account
            .profile_key
            .get_commitment(libsignal_protocol::Aci::from(account.aci));
        let body = json!({
            "commitment": base64::encode(zkgroup::serialize(&commitment)),
            "version": account.profile_version(),
            "name": base64::encode([1u8; 81]),
            "about": base64::encode([2u8; 156]),
            "aboutEmoji": base64::encode([3u8; 60]),
            "avatar": avatar,
            "sameAvatar": false,
        });
        let response = self
            .authenticated(account, Method::PUT, "/v1/profile")
            .json(&body)
            .send()
            .await?;
        let status = response.status();
        let text = response.text().await?;
        if !status.is_success() {
            bail!("setting profile failed with {status}: {text}");
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    /// Uploads a file to the CDN with a form from the server, the way clients
    /// upload to S3.
    pub async fn upload_with_form(&self, form: &Value, contents: Vec<u8>) -> anyhow::Result<()> {
        let field = |name: &str| -> anyhow::Result<String> {
            Ok(form[name]
                .as_str()
                .context("missing form field")?
                .to_owned())
        };
        let multipart = reqwest::multipart::Form::new()
            .text("acl", field("acl")?)
            .text("key", field("key")?)
            .text("policy", field("policy")?)
            .text("Content-Type", "application/octet-stream")
            .text("x-amz-algorithm", field("algorithm")?)
            .text("x-amz-credential", field("credential")?)
            .text("x-amz-date", field("date")?)
            .text("x-amz-signature", field("signature")?)
            .part("file", reqwest::multipart::Part::bytes(contents));
        let response = self
            .request(Method::POST, "/cdn0")
            .multipart(multipart)
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            bail!("upload failed with {status}: {}", response.text().await?);
        }
        Ok(())
    }

    /// Downloads a file from the CDN.
    pub async fn download(&self, name: &str) -> anyhow::Result<Vec<u8>> {
        let response = self
            .request(Method::GET, &format!("/cdn0/{name}"))
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            bail!("download failed with {status}");
        }
        Ok(response.bytes().await?.to_vec())
    }

    /// Fetches the profile at `path` without credentials, with the access key
    /// of the profile's owner.
    pub async fn fetch_profile(&self, path: &str, access_key: &[u8; 16]) -> anyhow::Result<Value> {
        expect_json(
            self.request(Method::GET, path)
                .header("unidentified-access-key", base64::encode(access_key)),
        )
        .await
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

fn decode_field(value: &Value) -> anyhow::Result<Vec<u8>> {
    let text = value.as_str().context("expected a base64 string")?;
    Ok(base64::decode(text)?)
}

fn key_id(value: &Value) -> anyhow::Result<u32> {
    let id = value["keyId"].as_u64().context("missing key ID")?;
    Ok(u32::try_from(id)?)
}

/// Builds a libsignal pre-key bundle from one device entry of a key response.
fn parse_bundle(device: &Value, identity_key: IdentityKey) -> anyhow::Result<PreKeyBundle> {
    let device_id = u8::try_from(device["deviceId"].as_u64().context("missing device ID")?)?;
    let registration_id = u32::try_from(
        device["registrationId"]
            .as_u64()
            .context("missing registration ID")?,
    )?;
    let pre_key = match &device["preKey"] {
        Value::Null => None,
        key => Some((
            PreKeyId::from(key_id(key)?),
            PublicKey::deserialize(&decode_field(&key["publicKey"])?)?,
        )),
    };
    let signed = &device["signedPreKey"];
    let kyber = &device["pqPreKey"];
    Ok(PreKeyBundle::new(
        registration_id,
        DeviceId::new(device_id)?,
        pre_key,
        SignedPreKeyId::from(key_id(signed)?),
        PublicKey::deserialize(&decode_field(&signed["publicKey"])?)?,
        decode_field(&signed["signature"])?,
        KyberPreKeyId::from(key_id(kyber)?),
        kem::PublicKey::deserialize(&decode_field(&kyber["publicKey"])?)?,
        decode_field(&kyber["signature"])?,
        identity_key,
    )?)
}

fn upload_offset(response: &reqwest::Response) -> anyhow::Result<u64> {
    Ok(response
        .headers()
        .get("upload-offset")
        .context("missing upload offset")?
        .to_str()?
        .parse()?)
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
/// Sends a request and returns its status code with the JSON body, or null if
/// the body is not JSON.
async fn send_for_json(request: RequestBuilder) -> anyhow::Result<(StatusCode, Value)> {
    let response = request.send().await?;
    let status = response.status();
    let text = response.text().await?;
    Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
}

async fn expect_json(request: RequestBuilder) -> anyhow::Result<Value> {
    let response = request.send().await?;
    let status = response.status();
    let body = response.text().await?;
    if !status.is_success() {
        bail!("request failed with {status}: {body}");
    }
    Ok(serde_json::from_str(&body)?)
}
