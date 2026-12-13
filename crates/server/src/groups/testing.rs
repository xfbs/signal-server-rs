//! Client side of group credentials, for tests.

use libsignal_protocol::{Aci, Pni};
use rand::RngCore;
use zkgroup::auth::AuthCredentialWithPniZkcResponse;
use zkgroup::groups::GroupSecretParams;
use zkgroup::profiles::ProfileKey;
use zkgroup::{RANDOMNESS_LEN, ServerSecretParams, Timestamp};

/// Seconds in a day.
const DAY: u64 = 24 * 60 * 60;

pub fn randomness() -> [u8; RANDOMNESS_LEN] {
    let mut randomness = [0u8; RANDOMNESS_LEN];
    rand::rng().fill_bytes(&mut randomness);
    randomness
}

/// A user with an ACI, a PNI and a profile key.
#[derive(Clone, Copy)]
pub struct TestUser {
    pub aci: Aci,
    pub pni: Pni,
    pub profile_key: ProfileKey,
}

impl TestUser {
    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        Self {
            aci: Aci::from(uuid::Uuid::new_v4()),
            pni: Pni::from(uuid::Uuid::new_v4()),
            profile_key: ProfileKey::create(bytes),
        }
    }

    /// Returns the user's ACI, encrypted for `group`.
    pub fn encrypted_aci(&self, group: &GroupSecretParams) -> Vec<u8> {
        zkgroup::serialize(&group.encrypt_service_id(self.aci.into()))
    }

    /// Returns the user's PNI, encrypted for `group`.
    pub fn encrypted_pni(&self, group: &GroupSecretParams) -> Vec<u8> {
        zkgroup::serialize(&group.encrypt_service_id(self.pni.into()))
    }

    /// Returns the hex encoded username and password with which the user
    /// authenticates for `group` at `now_seconds`.
    pub fn auth(
        &self,
        params: &ServerSecretParams,
        group: &GroupSecretParams,
        now_seconds: u64,
    ) -> (String, String) {
        let public = params.get_public_params();
        let redemption = Timestamp::from_epoch_seconds(now_seconds / DAY * DAY);
        let credential = AuthCredentialWithPniZkcResponse::issue_credential(
            self.aci,
            self.pni,
            redemption,
            params,
            randomness(),
        )
        .receive(self.aci, self.pni, redemption, &public)
        .unwrap();
        let presentation = credential.present(&public, group, randomness());
        (
            hex::encode(zkgroup::serialize(&group.get_public_params())),
            hex::encode(zkgroup::serialize(&presentation)),
        )
    }

    /// Returns a profile key credential presentation for `group`, valid at
    /// `now_seconds`.
    pub fn profile_key_presentation(
        &self,
        params: &ServerSecretParams,
        group: &GroupSecretParams,
        now_seconds: u64,
    ) -> Vec<u8> {
        let public = params.get_public_params();
        let context = public.create_profile_key_credential_request_context(
            randomness(),
            self.aci,
            self.profile_key,
        );
        let expiration = Timestamp::from_epoch_seconds(now_seconds / DAY * DAY + 7 * DAY);
        let response = params
            .issue_expiring_profile_key_credential(
                randomness(),
                &context.get_request(),
                self.aci,
                self.profile_key.get_commitment(self.aci),
                expiration,
            )
            .unwrap();
        let now = Timestamp::from_epoch_seconds(now_seconds);
        let credential = public
            .receive_expiring_profile_key_credential(&context, &response, now)
            .unwrap();
        zkgroup::serialize(&public.create_expiring_profile_key_credential_presentation(
            randomness(),
            *group,
            credential,
        ))
    }
}
