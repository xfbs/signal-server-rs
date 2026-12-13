//! Certificates (`/v1/certificate`).
//!
//! Sealed sender messages hide the sender from the server. The recipient learns
//! who sent a message from a sender certificate inside the encrypted envelope.
//! The server issues these certificates to authenticated devices, signed with
//! the server certificate, which is in turn signed by the trust root that
//! clients are configured with.
//!
//! Group auth credentials let a client prove group membership to the groups
//! service without revealing its identity. The server issues one per day of the
//! requested range, together with call link credentials for the same days.

use super::auth::AuthenticatedDevice;
use super::{ApiError, ApiResult, AppState, now_millis};
use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use libsignal_protocol::{Aci, IdentityKey, Pni, SenderCertificate, Timestamp};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zkgroup::auth::AuthCredentialWithPniZkcResponse;
use zkgroup::call_links::CallLinkAuthCredentialResponse;

/// How long a sender certificate is valid, in milliseconds.
const SENDER_CERTIFICATE_LIFETIME_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Seconds in a day.
const DAY: i64 = 24 * 60 * 60;

/// Longest span of days that group credentials can be requested for, in
/// seconds.
const MAX_REDEMPTION_SPAN: i64 = 7 * DAY;

/// Routes for certificates.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/certificate/delivery", get(delivery_certificate))
        .route("/v1/certificate/auth/group", get(group_credentials))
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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupCredentialsQuery {
    #[serde(default)]
    redemption_start_seconds: i64,
    #[serde(default)]
    redemption_end_seconds: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GroupCredentials {
    credentials: Vec<Credential>,
    call_link_auth_credentials: Vec<Credential>,
    pni: Uuid,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Credential {
    #[serde(with = "crate::base64::bytes")]
    credential: Vec<u8>,
    redemption_time: i64,
}

/// Lists the days, as Unix times in seconds, from `start` to `end` inclusive.
///
/// Both bounds must be at the start of a day. The range may begin yesterday
/// at the earliest, must end at most eight days after today and may span at
/// most seven days, as in the reference server.
fn redemption_days(now: i64, start: i64, end: i64) -> Option<Vec<i64>> {
    let today = now.div_euclid(DAY) * DAY;
    let valid = start <= end
        && start % DAY == 0
        && end % DAY == 0
        && start >= today - DAY
        && end <= today + MAX_REDEMPTION_SPAN + DAY
        && end - start <= MAX_REDEMPTION_SPAN;
    valid.then(|| (start..=end).step_by(DAY as usize).collect())
}

async fn group_credentials(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Query(query): Query<GroupCredentialsQuery>,
) -> ApiResult<Json<GroupCredentials>> {
    let days = redemption_days(
        now_millis() / 1000,
        query.redemption_start_seconds,
        query.redemption_end_seconds,
    )
    .ok_or_else(ApiError::bad_request)?;
    let account = state
        .db
        .account(auth.aci)
        .await?
        .ok_or_else(ApiError::unauthorized)?;

    let aci = Aci::from(account.aci);
    let pni = Pni::from(account.pni);
    let mut rng = rand::rng();
    let mut randomness = [0u8; zkgroup::RANDOMNESS_LEN];
    let mut credentials = Vec::new();
    let mut call_link_auth_credentials = Vec::new();
    for day in days {
        let redemption_time = zkgroup::Timestamp::from_epoch_seconds(
            u64::try_from(day).map_err(anyhow::Error::from)?,
        );
        rng.fill_bytes(&mut randomness);
        let credential = AuthCredentialWithPniZkcResponse::issue_credential(
            aci,
            pni,
            redemption_time,
            &state.keys.zkgroup,
            randomness,
        );
        credentials.push(Credential {
            credential: zkgroup::serialize(&credential),
            redemption_time: day,
        });
        rng.fill_bytes(&mut randomness);
        let credential = CallLinkAuthCredentialResponse::issue_credential(
            aci,
            redemption_time,
            &state.keys.calling,
            randomness,
        );
        call_link_auth_credentials.push(Credential {
            credential: zkgroup::serialize(&credential),
            redemption_time: day,
        });
    }
    Ok(Json(GroupCredentials {
        credentials,
        call_link_auth_credentials,
        pni: account.pni,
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

    mod group {
        use super::super::super::test_util::TestServer;
        use super::super::{DAY, redemption_days};
        use axum::http::{Method, StatusCode};
        use libsignal_protocol::{Aci, Pni};
        use proptest::prelude::*;
        use zkgroup::auth::AuthCredentialWithPniResponse;
        use zkgroup::call_links::CallLinkAuthCredentialResponse;

        const NOW: i64 = 1_700_000_000;
        const TODAY: i64 = NOW - NOW % DAY;

        #[test]
        fn redemption_range_bounds() {
            assert_eq!(redemption_days(NOW, TODAY, TODAY), Some(vec![TODAY]));
            assert_eq!(
                redemption_days(NOW, TODAY - DAY, TODAY + DAY)
                    .unwrap()
                    .len(),
                3
            );
            let full = redemption_days(NOW, TODAY + DAY, TODAY + 8 * DAY).unwrap();
            assert_eq!(full.len(), 8);
            assert_eq!(full.last(), Some(&(TODAY + 8 * DAY)));

            for (start, end) in [
                (TODAY + DAY, TODAY),
                (TODAY + 1, TODAY + DAY),
                (TODAY, TODAY + DAY + 1),
                (TODAY - 2 * DAY, TODAY),
                (TODAY + 2 * DAY, TODAY + 9 * DAY),
                (TODAY - DAY, TODAY + 7 * DAY),
                (0, 0),
            ] {
                assert_eq!(redemption_days(NOW, start, end), None, "{start} {end}");
            }
        }

        proptest! {
            #[test]
            fn redemption_days_are_aligned(
                now in 0i64..4_000_000_000,
                start in -2i64..10,
                length in 0i64..10,
            ) {
                let today = now - now % DAY;
                let start = today + start * DAY;
                let end = start + length * DAY;
                if let Some(days) = redemption_days(now, start, end) {
                    prop_assert_eq!(days.len() as i64, length + 1);
                    prop_assert!(days.iter().all(|day| day % DAY == 0));
                    prop_assert!(length <= 7);
                }
            }
        }

        #[tokio::test]
        async fn issues_credentials_for_each_day() {
            let server = TestServer::new().await;
            let account = server.register_account("+14155550100").await;
            let now = super::super::now_millis() / 1000;
            let today = now - now % DAY;
            let end = today + 7 * DAY;
            let path = format!(
                "/v1/certificate/auth/group?redemptionStartSeconds={today}&redemptionEndSeconds={end}"
            );
            let (status, body) = server
                .json(Method::GET, &path, Some(&account.auth), None)
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["pni"], account.pni);

            let aci = Aci::from_uuid_bytes(*account.aci.parse::<uuid::Uuid>().unwrap().as_bytes());
            let pni = Pni::from_uuid_bytes(*account.pni.parse::<uuid::Uuid>().unwrap().as_bytes());
            let public = server.state.keys.zkgroup.get_public_params();
            let calling = server.state.keys.calling.get_public_params();
            let credentials = body["credentials"].as_array().unwrap();
            let call_links = body["callLinkAuthCredentials"].as_array().unwrap();
            assert_eq!(credentials.len(), 8);
            assert_eq!(call_links.len(), 8);
            for (index, (credential, call_link)) in credentials.iter().zip(call_links).enumerate() {
                let day = today + index as i64 * DAY;
                assert_eq!(credential["redemptionTime"], day);
                assert_eq!(call_link["redemptionTime"], day);
                let time = zkgroup::Timestamp::from_epoch_seconds(day as u64);

                let bytes = crate::base64::decode(credential["credential"].as_str().unwrap());
                let AuthCredentialWithPniResponse::Zkc(response) =
                    AuthCredentialWithPniResponse::new(&bytes.unwrap()).unwrap();
                response.receive(aci, pni, time, &public).unwrap();

                let bytes = crate::base64::decode(call_link["credential"].as_str().unwrap());
                let response: CallLinkAuthCredentialResponse =
                    zkgroup::deserialize(&bytes.unwrap()).unwrap();
                response.receive(aci, time, &calling).unwrap();
            }
        }

        #[tokio::test]
        async fn rejects_invalid_ranges() {
            let server = TestServer::new().await;
            let account = server.register_account("+14155550100").await;
            for query in ["", "?redemptionStartSeconds=1&redemptionEndSeconds=2"] {
                let path = format!("/v1/certificate/auth/group{query}");
                let (status, _) = server
                    .json(Method::GET, &path, Some(&account.auth), None)
                    .await;
                assert_eq!(status, StatusCode::BAD_REQUEST);
            }
            let (status, _) = server.get("/v1/certificate/auth/group").await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
    }
}
