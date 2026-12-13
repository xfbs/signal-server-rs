//! Group requests, made the way clients make them.
//!
//! A member fetches auth credentials from the server once, and then
//! authenticates each group request with a fresh presentation, so that the
//! server cannot link requests to the account. Members add others with
//! presentations of their profile key credentials.

use crate::{Account, Client};
use anyhow::Context;
use libsignal_protocol::{Aci, Pni};
use reqwest::header::HeaderMap;
use reqwest::{Method, StatusCode};
use signal_proto::Message;
use signal_server_rs::base64;
use std::time::{SystemTime, UNIX_EPOCH};
use zkgroup::auth::{AuthCredentialWithPni, AuthCredentialWithPniResponse};
use zkgroup::groups::GroupSecretParams;
use zkgroup::profiles::ExpiringProfileKeyCredential;
use zkgroup::{RANDOMNESS_LEN, ServerPublicParams, Timestamp};

/// Seconds in a day.
const DAY: u64 = 24 * 60 * 60;

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn randomness() -> [u8; RANDOMNESS_LEN] {
    rand::random()
}

/// A response to a group request.
pub struct GroupReply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl GroupReply {
    /// Decodes a successful protobuf response.
    pub fn decode<M: Message + Default>(&self) -> anyhow::Result<M> {
        anyhow::ensure!(
            self.status.is_success(),
            "group request failed with {}",
            self.status
        );
        Ok(M::decode(self.body.as_slice())?)
    }
}

impl Client {
    /// Fetches today's group auth credential for `account`.
    pub async fn group_auth_credential(
        &self,
        account: &Account,
        public: &ServerPublicParams,
    ) -> anyhow::Result<AuthCredentialWithPni> {
        let today = now_seconds() / DAY * DAY;
        let path = format!(
            "/v1/certificate/auth/group?redemptionStartSeconds={today}&redemptionEndSeconds={today}"
        );
        let response = self
            .authenticated(account, Method::GET, &path)
            .send()
            .await?
            .error_for_status()?;
        let body: serde_json::Value = response.json().await?;
        let credential = body["credentials"][0]["credential"]
            .as_str()
            .context("missing credential")?;
        let response = AuthCredentialWithPniResponse::new(&base64::decode(credential)?)
            .map_err(|_| anyhow::anyhow!("invalid auth credential response"))?;
        response
            .receive(
                public,
                Aci::from(account.aci),
                Pni::from(account.pni),
                Timestamp::from_epoch_seconds(today),
            )
            .map_err(|_| anyhow::anyhow!("auth credential does not verify"))
    }

    /// Fetches a credential for the profile key of `target`, which the
    /// requester knows, as needed to add `target` to a group.
    pub async fn profile_key_credential(
        &self,
        target: &Account,
        public: &ServerPublicParams,
    ) -> anyhow::Result<ExpiringProfileKeyCredential> {
        let aci = Aci::from(target.aci);
        let context = public.create_profile_key_credential_request_context(
            randomness(),
            aci,
            target.profile_key,
        );
        let request = hex(&zkgroup::serialize(&context.get_request()));
        let path = format!(
            "/v1/profile/{}/{}/{request}?credentialType=expiringProfileKey",
            target.aci,
            target.profile_version()
        );
        let profile = self.fetch_profile(&path, &target.access_key).await?;
        let credential = profile["credential"]
            .as_str()
            .context("missing credential")?;
        let response = zkgroup::deserialize(&base64::decode(credential)?)?;
        public
            .receive_expiring_profile_key_credential(
                &context,
                &response,
                Timestamp::from_epoch_seconds(now_seconds()),
            )
            .map_err(|_| anyhow::anyhow!("profile key credential does not verify"))
    }
}

/// One member's view of a group: the group's secret parameters and the
/// member's auth credential.
pub struct GroupMember<'a> {
    pub client: &'a Client,
    pub public: ServerPublicParams,
    pub group: GroupSecretParams,
    pub credential: AuthCredentialWithPni,
}

impl GroupMember<'_> {
    /// Presents a profile key credential for this group.
    pub fn presentation(&self, credential: ExpiringProfileKeyCredential) -> Vec<u8> {
        zkgroup::serialize(
            &self
                .public
                .create_expiring_profile_key_credential_presentation(
                    randomness(),
                    self.group,
                    credential,
                ),
        )
    }

    /// Encrypts a service ID for this group, as it appears in member lists.
    pub fn encrypt(&self, service_id: libsignal_protocol::ServiceId) -> Vec<u8> {
        zkgroup::serialize(&self.group.encrypt_service_id(service_id))
    }

    /// Sends a group request with a protobuf body.
    pub async fn request(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> anyhow::Result<GroupReply> {
        let presentation = self
            .credential
            .present(&self.public, &self.group, randomness());
        let username = hex(&zkgroup::serialize(&self.group.get_public_params()));
        let password = hex(&zkgroup::serialize(&presentation));
        let mut request = self
            .client
            .request(method, path)
            .basic_auth(username, Some(password))
            .header("content-type", "application/x-protobuf")
            .body(body);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = request.send().await?;
        Ok(GroupReply {
            status: response.status(),
            headers: response.headers().clone(),
            body: response.bytes().await?.to_vec(),
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
