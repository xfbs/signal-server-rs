//! End-to-end tests of profiles and avatars.

use rand::RngCore;
use serde_json::Value;
use testclient::{Client, TestServer};
use zkgroup::profiles::ExpiringProfileKeyCredentialResponse;
use zkgroup::{ServerPublicParams, Timestamp};

#[tokio::test]
async fn profile_with_avatar() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let code = server.verification_code().to_owned();
    let alice = client.register("+14155550100", &code).await?;
    client.register("+14155550101", &code).await?;

    // Alice sets her profile and uploads her avatar with the returned form.
    let form = client.set_profile(&alice, true).await?;
    let avatar = form["key"].as_str().unwrap().to_owned();
    client
        .upload_with_form(&form, b"encrypted avatar".to_vec())
        .await?;

    // Bob knows Alice's profile key, so he can derive her version and access
    // key, read her profile without credentials and download the avatar.
    let path = format!("/v1/profile/{}/{}", alice.aci, alice.profile_version());
    let profile = client.fetch_profile(&path, &alice.access_key).await?;
    assert_eq!(profile["avatar"], avatar.as_str());
    assert_ne!(profile["name"], Value::Null);
    assert_eq!(client.download(&avatar).await?, b"encrypted avatar");

    // Bob also gets a credential for Alice's profile key, to add her to groups.
    let public: ServerPublicParams = zkgroup::deserialize(&signal_server_rs::base64::decode(
        server.public_values().zkgroup,
    )?)?;
    let mut randomness = [0u8; zkgroup::RANDOMNESS_LEN];
    rand::rng().fill_bytes(&mut randomness);
    let aci = libsignal_protocol::Aci::from(alice.aci);
    let context =
        public.create_profile_key_credential_request_context(randomness, aci, alice.profile_key);
    let request = hex_encode(&zkgroup::serialize(&context.get_request()));
    let profile = client
        .fetch_profile(
            &format!("{path}/{request}?credentialType=expiringProfileKey"),
            &alice.access_key,
        )
        .await?;
    let credential = signal_server_rs::base64::decode(profile["credential"].as_str().unwrap())?;
    let response: ExpiringProfileKeyCredentialResponse = zkgroup::deserialize(&credential)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    public.receive_expiring_profile_key_credential(
        &context,
        &response,
        Timestamp::from_epoch_seconds(now.as_secs()),
    )?;

    // A wrong access key does not open the profile.
    assert!(client.fetch_profile(&path, &[0; 16]).await.is_err());

    server.stop().await
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
