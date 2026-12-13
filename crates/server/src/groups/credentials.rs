//! The zkgroup side of groups: checking presentations, signing changes and
//! issuing endorsements.

use super::{GROUP_ID_SIZE, Group, GroupUser};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zkgroup::auth::AnyAuthCredentialPresentation;
use zkgroup::groups::{
    GroupPublicParams, GroupSendDerivedKeyPair, GroupSendEndorsementsResponse, UuidCiphertext,
};
use zkgroup::profiles::AnyProfileKeyCredentialPresentation;
use zkgroup::{RANDOMNESS_LEN, ServerSecretParams, Timestamp};

/// Seconds in a day.
const DAY: u64 = 24 * 60 * 60;

/// Shortest lifetime of issued send endorsements, in seconds.
pub const MIN_ENDORSEMENT_LIFETIME: u64 = 6 * 60 * 60;

/// The encrypted identity and profile key that a profile key credential
/// presentation proves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presented {
    /// The member's ACI, encrypted with the group's key.
    pub user_id: Vec<u8>,
    /// The member's profile key, encrypted with the group's key.
    pub profile_key: Vec<u8>,
}

/// Checks profile key credential presentations.
///
/// Clients prove that the encrypted profile key they put into a group belongs to
/// the encrypted user ID next to it, with a credential issued by this server.
pub trait Credentials {
    /// Returns what `presentation` proves for the group with the serialized
    /// public parameters `public_key`, or `None` if it is invalid.
    fn profile_key(&self, public_key: &[u8], presentation: &[u8]) -> Option<Presented>;
}

/// Checks presentations with the server's zkgroup secret parameters.
pub struct ZkCredentials<'a> {
    params: &'a ServerSecretParams,
    now: Timestamp,
}

impl<'a> ZkCredentials<'a> {
    /// Creates a checker for presentations at `now_seconds`, a Unix time.
    pub fn new(params: &'a ServerSecretParams, now_seconds: u64) -> Self {
        Self {
            params,
            now: Timestamp::from_epoch_seconds(now_seconds),
        }
    }
}

impl Credentials for ZkCredentials<'_> {
    fn profile_key(&self, public_key: &[u8], presentation: &[u8]) -> Option<Presented> {
        // Parsing a presentation reads its first byte without checking.
        if presentation.is_empty() {
            return None;
        }
        let public_params: GroupPublicParams = zkgroup::deserialize(public_key).ok()?;
        let presentation = AnyProfileKeyCredentialPresentation::new(presentation).ok()?;
        self.params
            .verify_profile_key_credential_presentation(public_params, &presentation, self.now)
            .ok()?;
        Some(Presented {
            user_id: zkgroup::serialize(&presentation.get_uuid_ciphertext()),
            profile_key: zkgroup::serialize(&presentation.get_profile_key_ciphertext()),
        })
    }
}

/// Identifies a user from the hex encoded group public parameters and auth
/// credential presentation they send as username and password.
pub fn authenticate(
    params: &ServerSecretParams,
    username: &str,
    password: &str,
    now_seconds: u64,
) -> Option<GroupUser> {
    let public_params: GroupPublicParams =
        zkgroup::deserialize(&hex::decode(username).ok()?).ok()?;
    let presentation = AnyAuthCredentialPresentation::new(&hex::decode(password).ok()?).ok()?;
    params
        .verify_auth_credential_presentation(
            public_params,
            &presentation,
            Timestamp::from_epoch_seconds(now_seconds),
        )
        .ok()?;
    Some(GroupUser {
        aci: zkgroup::serialize(&presentation.get_aci_ciphertext()),
        pni: Some(zkgroup::serialize(&presentation.get_pni_ciphertext())),
        public_key: zkgroup::serialize(&public_params),
        group_id: public_params.get_group_identifier(),
    })
}

/// Signs the serialized actions of a group change.
pub fn sign_change(params: &ServerSecretParams, actions: &[u8]) -> Vec<u8> {
    params.sign(randomness(), actions).to_vec()
}

/// Returns when send endorsements issued at `now_seconds` expire.
///
/// Clients only accept expirations on a day boundary. The endorsements last for
/// at least [`MIN_ENDORSEMENT_LIFETIME`].
pub fn endorsement_expiration(now_seconds: u64) -> u64 {
    let expiration = (now_seconds + DAY) / DAY * DAY;
    if expiration - now_seconds < MIN_ENDORSEMENT_LIFETIME {
        expiration + DAY
    } else {
        expiration
    }
}

/// Issues serialized send endorsements for the full members of `group`.
pub fn send_endorsements(params: &ServerSecretParams, group: &Group, now_seconds: u64) -> Vec<u8> {
    let expiration = Timestamp::from_epoch_seconds(endorsement_expiration(now_seconds));
    let key_pair = GroupSendDerivedKeyPair::for_expiration(expiration, params);
    // Stored members were checked when they were added.
    let members = group
        .members
        .iter()
        .filter_map(|member| zkgroup::deserialize::<UuidCiphertext>(&member.user_id).ok());
    zkgroup::serialize(&GroupSendEndorsementsResponse::issue(
        members,
        &key_pair,
        randomness(),
    ))
}

/// HKDF info for the key of external group credentials.
const EXTERNAL_KEY_INFO: &[u8] = b"signal-server-rs external group credential key";

/// Creates the token with which a member proves membership to a calling
/// server.
///
/// The token names a hash of the member's encrypted user ID, the group, the
/// time, and whether the member may start calls. It is authenticated with a key
/// derived from `secret`, which the calling server must share.
pub fn external_credential(
    secret: &[u8],
    user_id: &[u8],
    group_id: &[u8; GROUP_ID_SIZE],
    can_start_call: bool,
    now_seconds: u64,
) -> String {
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(None, secret)
        .expand(EXTERNAL_KEY_INFO, &mut key)
        .expect("32 bytes is a valid HKDF output length");
    let data = format!(
        "2:{}:{}:{}:{}",
        hex::encode(Sha256::digest(user_id)),
        hex::encode(group_id),
        now_seconds,
        u8::from(can_start_call),
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).expect("HMAC accepts any key size");
    mac.update(data.as_bytes());
    let tag = mac.finalize().into_bytes();
    format!("{data}:{}", hex::encode(&tag[..10]))
}

fn randomness() -> [u8; RANDOMNESS_LEN] {
    let mut randomness = [0u8; RANDOMNESS_LEN];
    rand::rng().fill_bytes(&mut randomness);
    randomness
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::testing::{TestUser, randomness};
    use zkgroup::groups::GroupSecretParams;

    const NOW: u64 = 1_700_000_000;

    fn setup() -> (ServerSecretParams, GroupSecretParams, TestUser) {
        (
            ServerSecretParams::generate(randomness()),
            GroupSecretParams::generate(randomness()),
            TestUser::random(),
        )
    }

    #[test]
    fn authenticates_with_auth_credential() {
        let (params, group, alice) = setup();
        let (username, password) = alice.auth(&params, &group, NOW);
        let user = authenticate(&params, &username, &password, NOW).unwrap();
        assert_eq!(user.aci, alice.encrypted_aci(&group));
        assert_eq!(user.pni, Some(alice.encrypted_pni(&group)));
        assert_eq!(user.group_id, group.get_group_identifier());
        assert_eq!(
            user.public_key,
            zkgroup::serialize(&group.get_public_params())
        );

        // Credentials are valid for a few days around their redemption time.
        assert!(authenticate(&params, &username, &password, NOW + 4 * DAY).is_none());
        let other = ServerSecretParams::generate(randomness());
        assert!(authenticate(&other, &username, &password, NOW).is_none());
        let other_group = GroupSecretParams::generate(randomness());
        let other_username = hex::encode(zkgroup::serialize(&other_group.get_public_params()));
        assert!(authenticate(&params, &other_username, &password, NOW).is_none());
        assert!(authenticate(&params, "zz", &password, NOW).is_none());
        assert!(authenticate(&params, &username, "", NOW).is_none());
    }

    #[test]
    fn checks_profile_key_presentations() {
        let (params, group, alice) = setup();
        let presentation = alice.profile_key_presentation(&params, &group, NOW);
        let public_key = zkgroup::serialize(&group.get_public_params());
        let credentials = ZkCredentials::new(&params, NOW);
        let presented = credentials.profile_key(&public_key, &presentation).unwrap();
        assert_eq!(presented.user_id, alice.encrypted_aci(&group));
        let expected_key = group.encrypt_profile_key(alice.profile_key, alice.aci);
        assert_eq!(presented.profile_key, zkgroup::serialize(&expected_key));

        let other_group = GroupSecretParams::generate(randomness());
        let other_key = zkgroup::serialize(&other_group.get_public_params());
        assert!(credentials.profile_key(&other_key, &presentation).is_none());
        assert!(credentials.profile_key(&public_key, &[]).is_none());
        assert!(credentials.profile_key(&public_key, &[9, 9]).is_none());
        let expired = ZkCredentials::new(&params, NOW + 30 * DAY);
        assert!(expired.profile_key(&public_key, &presentation).is_none());
    }

    #[test]
    fn signs_changes() {
        let params = ServerSecretParams::generate(randomness());
        let signature = sign_change(&params, b"actions");
        let signature: zkgroup::NotarySignatureBytes = signature.try_into().unwrap();
        let public = params.get_public_params();
        assert!(public.verify_signature(b"actions", signature).is_ok());
        assert!(public.verify_signature(b"other", signature).is_err());
    }

    #[test]
    fn endorsement_expiration_is_day_aligned() {
        let midnight = NOW / DAY * DAY;
        assert_eq!(endorsement_expiration(midnight), midnight + DAY);
        assert_eq!(endorsement_expiration(midnight + 17 * 3600), midnight + DAY);
        assert_eq!(
            endorsement_expiration(midnight + 19 * 3600),
            midnight + 2 * DAY
        );
    }

    #[test]
    fn issues_endorsements_for_members() {
        let (params, group, alice) = setup();
        let bob = TestUser::random();
        let stored = Group {
            members: [alice, bob]
                .iter()
                .map(|user| super::super::Member {
                    user_id: user.encrypted_aci(&group),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let bytes = send_endorsements(&params, &stored, NOW);
        let response: GroupSendEndorsementsResponse = zkgroup::deserialize(&bytes).unwrap();
        assert_eq!(
            response.expiration().epoch_seconds(),
            endorsement_expiration(NOW)
        );
        let received = response
            .receive_with_service_ids_single_threaded(
                [alice.aci.into(), bob.aci.into()],
                Timestamp::from_epoch_seconds(NOW),
                &group,
                params.get_public_params(),
            )
            .unwrap();
        assert_eq!(received.len(), 2);
    }

    #[test]
    fn external_credential_format() {
        let token = external_credential(b"secret", b"user", &[1; GROUP_ID_SIZE], true, NOW);
        let parts: Vec<&str> = token.split(':').collect();
        assert_eq!(parts.len(), 6);
        assert_eq!(parts[0], "2");
        assert_eq!(parts[1], hex::encode(Sha256::digest(b"user")));
        assert_eq!(parts[2], hex::encode([1; GROUP_ID_SIZE]));
        assert_eq!(parts[3], NOW.to_string());
        assert_eq!(parts[4], "1");
        assert_eq!(parts[5].len(), 20);
        let other = external_credential(b"other", b"user", &[1; GROUP_ID_SIZE], true, NOW);
        assert_ne!(token, other);
    }
}
