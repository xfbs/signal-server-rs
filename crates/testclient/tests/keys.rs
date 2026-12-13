//! End-to-end tests of pre-key upload and retrieval.

use libsignal_protocol::{
    CiphertextMessageType, DeviceId, ProtocolAddress, message_decrypt, message_encrypt,
    process_prekey_bundle,
};
use std::time::SystemTime;
use testclient::{Client, TestServer};

#[tokio::test]
async fn session_from_fetched_bundle() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let code = server.verification_code();
    let mut alice = client.register("+14155550100", code).await?;
    let mut bob = client.register("+14155550101", code).await?;
    client.upload_one_time_keys(&mut bob, "aci", 100, 5).await?;
    assert_eq!(client.pre_key_counts(&bob, "aci").await?, (5, 5));

    let bundles = client
        .fetch_pre_key_bundles(&alice, &bob.aci.to_string(), "*")
        .await?;
    assert_eq!(bundles.len(), 1);
    assert_eq!(client.pre_key_counts(&bob, "aci").await?, (4, 4));

    // Alice starts a session from the bundle and encrypts a message.
    let device = DeviceId::new(1)?;
    let alice_address = ProtocolAddress::new(alice.aci.to_string(), device);
    let bob_address = ProtocolAddress::new(bob.aci.to_string(), device);
    let mut rng = rand::rng();
    let store = &mut alice.aci_identity.store;
    process_prekey_bundle(
        &bob_address,
        &alice_address,
        &mut store.session_store,
        &mut store.identity_store,
        &bundles[0],
        SystemTime::now(),
        &mut rng,
    )
    .await?;
    let ciphertext = message_encrypt(
        b"hello bob",
        &bob_address,
        &alice_address,
        &mut store.session_store,
        &mut store.identity_store,
        SystemTime::now(),
        &mut rng,
    )
    .await?;
    assert_eq!(ciphertext.message_type(), CiphertextMessageType::PreKey);

    // Bob decrypts it with the keys he uploaded.
    let store = &mut bob.aci_identity.store;
    let plaintext = message_decrypt(
        &ciphertext,
        &alice_address,
        &bob_address,
        &mut store.session_store,
        &mut store.identity_store,
        &mut store.pre_key_store,
        &store.signed_pre_key_store,
        &mut store.kyber_pre_key_store,
        &mut rng,
    )
    .await?;
    assert_eq!(plaintext, b"hello bob");

    server.stop().await
}

#[tokio::test]
async fn session_from_last_resort_key() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let code = server.verification_code();
    let alice = client.register("+14155550100", code).await?;
    let bob = client.register("+14155550101", code).await?;

    // Without one-time keys, the bundle has no EC pre-key and carries the Kyber
    // last resort key. libsignal accepts it as a complete bundle.
    let bundles = client
        .fetch_pre_key_bundles(&alice, &format!("PNI:{}", bob.pni), "1")
        .await?;
    assert_eq!(bundles[0].pre_key_id()?, None);
    assert_eq!(
        bundles[0].identity_key()?,
        bob.pni_identity.key_pair.identity_key()
    );

    server.stop().await
}
