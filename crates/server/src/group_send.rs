//! Group send endorsement tokens.
//!
//! Members of a group receive endorsements from the server for the other
//! members. A client combines the endorsements for the recipients of a message
//! into a token, which authorizes sending to exactly those recipients without
//! revealing the sender. The server checks tokens with its zkgroup secret
//! parameters and keeps no state about them.

use crate::identifiers::ServiceId;
use zkgroup::groups::{GroupSendDerivedKeyPair, GroupSendFullToken};
use zkgroup::{ServerSecretParams, Timestamp};

/// A group send token as presented by a client.
#[derive(Clone)]
pub struct GroupSendToken(GroupSendFullToken);

impl GroupSendToken {
    /// Parses a token from its base64 header value.
    pub fn parse(header: &str) -> Option<Self> {
        let bytes = crate::base64::decode(header).ok()?;
        zkgroup::deserialize(&bytes).ok().map(Self)
    }

    /// Checks that the token authorizes sending to exactly `recipients` at
    /// `now_seconds`, a Unix time in seconds.
    pub fn verify(
        &self,
        params: &ServerSecretParams,
        recipients: impl IntoIterator<Item = ServiceId>,
        now_seconds: u64,
    ) -> bool {
        let expiration = self.0.expiration();
        let now = Timestamp::from_epoch_seconds(now_seconds);
        if now > expiration {
            return false;
        }
        let key_pair = GroupSendDerivedKeyPair::for_expiration(expiration, params);
        self.0
            .verify(recipients.into_iter().map(Into::into), now, &key_pair)
            .is_ok()
    }
}

impl std::fmt::Debug for GroupSendToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupSendToken")
            .field("expiration", &self.0.expiration().epoch_seconds())
            .finish_non_exhaustive()
    }
}

/// Issues a token the way a group member would obtain one, for tests.
///
/// The server issues endorsements for every member of a group, and the client
/// combines those for `recipients` into a token. `members` must contain all
/// recipients.
#[cfg(any(test, feature = "test-util"))]
pub fn issue_token(
    params: &ServerSecretParams,
    members: &[ServiceId],
    recipients: &[ServiceId],
    now_seconds: u64,
) -> String {
    use rand::RngCore;
    use zkgroup::groups::{GroupSecretParams, GroupSendEndorsement, GroupSendEndorsementsResponse};

    let mut rng = rand::rng();
    let mut randomness = [0u8; zkgroup::RANDOMNESS_LEN];
    let now = Timestamp::from_epoch_seconds(now_seconds);

    rng.fill_bytes(&mut randomness);
    let group = GroupSecretParams::generate(randomness);
    let ciphertexts = members
        .iter()
        .map(|&member| group.encrypt_service_id(member.into()));
    let expiration = GroupSendEndorsementsResponse::default_expiration(now);
    let key_pair = GroupSendDerivedKeyPair::for_expiration(expiration, params);
    rng.fill_bytes(&mut randomness);
    let response = GroupSendEndorsementsResponse::issue(ciphertexts, &key_pair, randomness);

    let received = response
        .receive_with_service_ids_single_threaded(
            members.iter().map(|&member| member.into()),
            now,
            &group,
            params.get_public_params(),
        )
        .expect("endorsements are valid");
    let endorsements = members
        .iter()
        .zip(received)
        .filter(|(member, _)| recipients.contains(member))
        .map(|(_, endorsement)| endorsement.decompressed);
    let token = GroupSendEndorsement::combine(endorsements)
        .to_token(group)
        .into_full_token(expiration);
    crate::base64::encode(zkgroup::serialize(&token))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000;

    fn params() -> ServerSecretParams {
        let mut randomness = [0u8; zkgroup::RANDOMNESS_LEN];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut randomness);
        ServerSecretParams::generate(randomness)
    }

    fn members() -> Vec<ServiceId> {
        (1..=3u128)
            .map(|n| ServiceId::aci(uuid::Uuid::from_u128(n)))
            .collect()
    }

    #[test]
    fn verifies_for_recipients() {
        let params = params();
        let members = members();
        let token = issue_token(&params, &members, &members[1..], NOW);
        let token = GroupSendToken::parse(&token).unwrap();
        assert!(token.verify(&params, members[1..].iter().copied(), NOW));
        assert!(token.verify(&params, [members[2], members[1]], NOW));
    }

    #[test]
    fn rejects_other_recipients() {
        let params = params();
        let members = members();
        let token = issue_token(&params, &members, &members[1..], NOW);
        let token = GroupSendToken::parse(&token).unwrap();
        assert!(!token.verify(&params, members.iter().copied(), NOW));
        assert!(!token.verify(&params, [members[1]], NOW));
        assert!(!token.verify(&params, [ServiceId::pni(members[1].uuid), members[2]], NOW));
    }

    #[test]
    fn rejects_other_server() {
        let members = members();
        let token = issue_token(&params(), &members, &members, NOW);
        let token = GroupSendToken::parse(&token).unwrap();
        assert!(!token.verify(&params(), members.iter().copied(), NOW));
    }

    #[test]
    fn rejects_expired() {
        let params = params();
        let members = members();
        let token = issue_token(&params, &members, &members, NOW);
        let token = GroupSendToken::parse(&token).unwrap();
        let expiration = token.0.expiration().epoch_seconds();
        assert!(token.verify(&params, members.iter().copied(), expiration));
        assert!(!token.verify(&params, members.iter().copied(), expiration + 1));
    }

    #[test]
    fn rejects_malformed() {
        assert!(GroupSendToken::parse("").is_none());
        assert!(GroupSendToken::parse("not base64!").is_none());
        assert!(GroupSendToken::parse("AAAA").is_none());
    }
}
