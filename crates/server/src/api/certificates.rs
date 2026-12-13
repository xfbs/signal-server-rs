//! Certificates (`/v1/certificate`).
//!
//! Sealed sender messages hide the sender from the server. The recipient learns
//! who sent a message from a sender certificate inside the encrypted envelope.
//! The server issues these certificates to authenticated devices, signed with
//! the server certificate, which is in turn signed by the trust root that
//! clients are configured with.

use super::auth::AuthenticatedDevice;
use super::{ApiError, ApiResult, AppState, now_millis};
use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use libsignal_protocol::{IdentityKey, SenderCertificate, Timestamp};
use serde::{Deserialize, Serialize};

/// How long a sender certificate is valid, in milliseconds.
const SENDER_CERTIFICATE_LIFETIME_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Routes for certificates.
pub fn router() -> Router<AppState> {
    Router::new().route("/v1/certificate/delivery", get(delivery_certificate))
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeliveryQuery {
    #[serde(default = "default_true", rename = "includeE164")]
    include_e164: bool,
}

#[derive(Debug, Serialize)]
struct DeliveryCertificate {
    #[serde(with = "crate::base64::bytes")]
    certificate: Vec<u8>,
}

async fn delivery_certificate(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Query(query): Query<DeliveryQuery>,
) -> ApiResult<Json<DeliveryCertificate>> {
    let account = state
        .db
        .account(auth.aci)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    let identity_key = IdentityKey::decode(&account.aci_identity_key)
        .map_err(|error| anyhow::anyhow!("stored identity key is invalid: {error}"))?;
    let expiration = u64::try_from(now_millis()).unwrap_or(0) + SENDER_CERTIFICATE_LIFETIME_MS;
    let keys = &state.keys;
    let certificate = SenderCertificate::new(
        account.aci.to_string(),
        query.include_e164.then(|| account.number.to_string()),
        *identity_key.public_key(),
        libsignal_protocol::DeviceId::new(auth.device_id.get())
            .map_err(|error| anyhow::anyhow!("invalid device ID: {error}"))?,
        Timestamp::from_epoch_millis(expiration),
        keys.server_certificate.clone(),
        &keys.server_certificate_key,
        &mut rand::rng(),
    )
    .map_err(anyhow::Error::from)?;
    Ok(Json(DeliveryCertificate {
        certificate: certificate
            .serialized()
            .map_err(anyhow::Error::from)?
            .to_vec(),
    }))
}

#[cfg(test)]
mod tests {
    use super::super::test_util::TestServer;
    use axum::http::{Method, StatusCode};
    use libsignal_protocol::{SenderCertificate, Timestamp};

    async fn fetch(server: &TestServer, auth: &str, query: &str) -> SenderCertificate {
        let path = format!("/v1/certificate/delivery{query}");
        let (status, body) = server.json(Method::GET, &path, Some(auth), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let bytes = crate::base64::decode(body["certificate"].as_str().unwrap()).unwrap();
        SenderCertificate::deserialize(&bytes).unwrap()
    }

    #[tokio::test]
    async fn certificate_is_valid_for_trust_root() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let certificate = fetch(&server, &account.auth, "").await;

        let trust_root = server.state.keys.trust_root.public_key;
        let now = Timestamp::from_epoch_millis(super::now_millis() as u64);
        assert!(certificate.validate(&trust_root, now).unwrap());
        let later = now.add_millis(super::SENDER_CERTIFICATE_LIFETIME_MS + 1);
        assert!(!certificate.validate(&trust_root, later).unwrap());

        assert_eq!(certificate.sender_uuid().unwrap(), account.aci);
        assert_eq!(certificate.sender_e164().unwrap(), Some("+14155550100"));
        assert_eq!(u32::from(certificate.sender_device_id().unwrap()), 1);
        assert_eq!(
            certificate.key().unwrap(),
            *account.aci_identity.identity_key().public_key()
        );
    }

    #[tokio::test]
    async fn certificate_without_phone_number() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let certificate = fetch(&server, &account.auth, "?includeE164=false").await;
        assert_eq!(certificate.sender_e164().unwrap(), None);
    }

    #[tokio::test]
    async fn requires_authentication() {
        let server = TestServer::new().await;
        let (status, _) = server.get("/v1/certificate/delivery").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
