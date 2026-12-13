//! End-to-end tests of groups.

use reqwest::Method;
use serde_json::json;
use signal_proto::Message;
use signal_proto::signal::group_change::Actions;
use signal_proto::signal::group_change::actions::AddMemberAction;
use signal_proto::signal::{
    AccessControl, AvatarUploadAttributes, Group, GroupChangeResponse, GroupChanges, GroupResponse,
    Member, access_control::AccessRequired, member::Role,
};
use std::time::{SystemTime, UNIX_EPOCH};
use testclient::{Client, GroupMember, TestServer};
use zkgroup::groups::{
    GroupMasterKey, GroupSecretParams, GroupSendEndorsement, GroupSendEndorsementsResponse,
    UuidCiphertext,
};
use zkgroup::{ServerPublicParams, Timestamp};

#[tokio::test]
async fn create_group_and_add_member() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let code = server.verification_code().to_owned();
    let alice = client.register("+14155550100", &code).await?;
    let bob = client.register("+14155550101", &code).await?;
    let carol = client.register("+14155550102", &code).await?;
    for account in [&alice, &bob, &carol] {
        client.set_profile(account, false).await?;
    }
    let public: ServerPublicParams = zkgroup::deserialize(&signal_server_rs::base64::decode(
        server.public_values().zkgroup,
    )?)?;

    // Alice creates a group with a new master key, which she would share with
    // the other members in a message.
    let master_key = GroupMasterKey::new(rand::random());
    let group = GroupSecretParams::derive_from_master_key(master_key);
    let alice_view = GroupMember {
        client: &client,
        public: public.clone(),
        group,
        credential: client.group_auth_credential(&alice, &public).await?,
    };

    let form: AvatarUploadAttributes = alice_view
        .request(Method::GET, "/v2/groups/avatar/form", &[], Vec::new())
        .await?
        .decode()?;
    let form_json = json!({
        "key": form.key, "credential": form.credential, "acl": form.acl,
        "algorithm": form.algorithm, "date": form.date, "policy": form.policy,
        "signature": form.signature,
    });
    client
        .upload_with_form(&form_json, b"encrypted avatar".to_vec())
        .await?;

    let member = |credential, role: Role| Member {
        role: role as i32,
        presentation: alice_view.presentation(credential),
        ..Default::default()
    };
    let new_group = Group {
        public_key: zkgroup::serialize(&group.get_public_params()),
        title: b"encrypted title".to_vec(),
        avatar_url: form.key.clone(),
        access_control: Some(AccessControl {
            attributes: AccessRequired::Member as i32,
            members: AccessRequired::Member as i32,
            add_from_invite_link: AccessRequired::Unsatisfiable as i32,
            member_label: 0,
        }),
        members: vec![
            member(
                client.profile_key_credential(&alice, &public).await?,
                Role::Administrator,
            ),
            member(
                client.profile_key_credential(&bob, &public).await?,
                Role::Default,
            ),
        ],
        ..Default::default()
    };
    let created: GroupResponse = alice_view
        .request(Method::PUT, "/v2/groups", &[], new_group.encode_to_vec())
        .await?
        .decode()?;
    assert_eq!(created.group.unwrap().version, 0);

    // Bob derives the same group from the master key and fetches it.
    let bob_view = GroupMember {
        client: &client,
        public: public.clone(),
        group: GroupSecretParams::derive_from_master_key(master_key),
        credential: client.group_auth_credential(&bob, &public).await?,
    };
    let fetched: GroupResponse = bob_view
        .request(Method::GET, "/v2/groups/", &[], Vec::new())
        .await?
        .decode()?;
    let stored = fetched.group.unwrap();
    let members: Vec<libsignal_protocol::ServiceId> = stored
        .members
        .iter()
        .map(|member| {
            let ciphertext: UuidCiphertext = zkgroup::deserialize(&member.user_id).unwrap();
            group.decrypt_service_id(ciphertext).unwrap()
        })
        .collect();
    let alice_aci = libsignal_protocol::ServiceId::from(libsignal_protocol::Aci::from(alice.aci));
    let bob_aci = libsignal_protocol::ServiceId::from(libsignal_protocol::Aci::from(bob.aci));
    assert_eq!(members, [alice_aci, bob_aci]);
    assert_eq!(
        client.download(&stored.avatar_url).await?,
        b"encrypted avatar"
    );

    // The endorsements let Bob fetch Alice's keys without revealing himself.
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let response: GroupSendEndorsementsResponse =
        zkgroup::deserialize(&fetched.group_send_endorsements_response)?;
    let expiration = response.expiration();
    let received = response
        .receive_with_service_ids_single_threaded(
            members.iter().copied(),
            Timestamp::from_epoch_seconds(now),
            &group,
            &public,
        )
        .map_err(|_| anyhow::anyhow!("endorsements do not verify"))?;
    let token = GroupSendEndorsement::combine([received[0].decompressed])
        .to_token(group)
        .into_full_token(expiration);
    let token = signal_server_rs::base64::encode(zkgroup::serialize(&token));
    let response = client
        .request(Method::GET, &format!("/v2/keys/{}/*", alice.aci))
        .header("group-send-token", &token)
        .send()
        .await?;
    assert_eq!(response.status(), 200);

    // Bob adds Carol, whose profile key he knows.
    let add = Actions {
        version: 1,
        add_members: vec![AddMemberAction {
            added: Some(Member {
                role: Role::Default as i32,
                presentation: bob_view
                    .presentation(client.profile_key_credential(&carol, &public).await?),
                ..Default::default()
            }),
            join_from_invite_link: false,
        }],
        ..Default::default()
    };
    let changed: GroupChangeResponse = bob_view
        .request(Method::PATCH, "/v2/groups/", &[], add.encode_to_vec())
        .await?
        .decode()?;
    let change = changed.group_change.unwrap();
    let signature = change.server_signature.as_slice().try_into()?;
    public
        .verify_signature(&change.actions, signature)
        .map_err(|_| anyhow::anyhow!("change signature does not verify"))?;
    let actions = Actions::decode(change.actions.as_slice())?;
    let source: UuidCiphertext = zkgroup::deserialize(&actions.source_user_id)?;
    assert_eq!(group.decrypt_service_id(source)?, bob_aci);

    // Alice catches up from the log.
    let logs: GroupChanges = alice_view
        .request(
            Method::GET,
            "/v2/groups/logs/0?includeFirstState=true",
            &[("cached-send-endorsements", "0")],
            Vec::new(),
        )
        .await?
        .decode()?;
    assert_eq!(logs.group_changes.len(), 2);
    let latest = logs.group_changes[1].group_state.as_ref().unwrap();
    assert_eq!(latest.members.len(), 3);
    assert!(!logs.group_send_endorsements_response.is_empty());

    server.stop().await
}
