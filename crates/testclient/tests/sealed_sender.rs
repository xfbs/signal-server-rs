//! End-to-end tests of sealed sender messages, where the server does not learn
//! who sent a message.

use libsignal_protocol::{
    CiphertextMessageType, ContentHint, ProtocolAddress, SenderCertificate,
    SenderKeyDistributionMessage, SessionStore, Timestamp, UnidentifiedSenderMessageContent,
    group_decrypt, group_encrypt, process_sender_key_distribution_message,
    sealed_sender_decrypt_to_usmc, sealed_sender_multi_recipient_encrypt,
};
use serde_json::json;
use signal_server_rs::identifiers::ServiceId;
use std::time::SystemTime;
use testclient::{Account, Client, TestServer};
use uuid::Uuid;

/// Has `sender` start a session with `recipient` and send it `text` as a
/// sealed sender message, authorized by the recipient's access key.
async fn send_sealed(
    client: &Client,
    sender: &mut Account,
    certificate: &SenderCertificate,
    recipient: &Account,
    text: &[u8],
) -> anyhow::Result<()> {
    let remote = recipient.address();
    let has_session = sender
        .aci_identity
        .store
        .session_store
        .load_session(&remote)
        .await?
        .is_some();
    if !has_session {
        let bundles = client
            .fetch_pre_key_bundles(sender, &recipient.aci.to_string(), "*")
            .await?;
        sender.start_session(&remote, &bundles[0]).await?;
    }
    let message = sender
        .sealed_encrypt(
            &remote,
            recipient.aci_identity.registration_id,
            certificate,
            text,
        )
        .await?;
    let body = json!({"messages": [message], "timestamp": 1});
    let (status, response) = client
        .send_sealed(&recipient.aci.to_string(), &recipient.access_key, &body)
        .await?;
    anyhow::ensure!(status.is_success(), "send failed with {status}: {response}");
    Ok(())
}

#[tokio::test]
async fn one_to_one_message() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let code = server.verification_code().to_owned();
    let mut alice = client.register("+14155550100", &code).await?;
    let mut bob = client.register("+14155550101", &code).await?;

    let certificate = client.delivery_certificate(&alice).await?;
    send_sealed(&client, &mut alice, &certificate, &bob, b"hello bob").await?;

    let mut socket = client.connect(&bob).await?;
    let envelope = socket.next_envelope().await?;
    assert_eq!(envelope.source_service_id, None);
    assert_eq!(envelope.source_device, None);
    let result = bob.sealed_decrypt(&envelope, &server.trust_root()).await?;
    assert_eq!(result.sender_uuid, alice.aci.to_string());
    assert_eq!(result.sender_e164.as_deref(), Some(alice.number.as_str()));
    assert_eq!(result.message, b"hello bob");

    // Without the right access key, the server refuses the message.
    let message = alice
        .sealed_encrypt(&bob.address(), 1, &certificate, b"again")
        .await?;
    let body = json!({"messages": [message]});
    let (status, _) = client
        .send_sealed(&bob.aci.to_string(), &[0; 16], &body)
        .await?;
    assert_eq!(status, 401);

    server.stop().await
}

#[tokio::test]
async fn group_message_to_many_recipients() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let code = server.verification_code().to_owned();
    let mut alice = client.register("+14155550100", &code).await?;
    let mut bob = client.register("+14155550101", &code).await?;
    let mut carol = client.register("+14155550102", &code).await?;
    let dave = client.register("+14155550103", &code).await?;
    let certificate = client.delivery_certificate(&alice).await?;
    let alice_address = alice.address();

    // Alice hands her sender key to Bob and Carol in one-to-one messages.
    let distribution_id = Uuid::new_v4();
    let distribution = libsignal_protocol::create_sender_key_distribution_message(
        &alice_address,
        distribution_id,
        &mut alice.aci_identity.store,
        &mut rand::rng(),
    )
    .await?;
    for recipient in [&mut bob, &mut carol] {
        send_sealed(
            &client,
            &mut alice,
            &certificate,
            recipient,
            distribution.serialized(),
        )
        .await?;
        let mut socket = client.connect(recipient).await?;
        let envelope = socket.next_envelope().await?;
        let result = recipient
            .sealed_decrypt(&envelope, &server.trust_root())
            .await?;
        let distribution = SenderKeyDistributionMessage::try_from(result.message.as_slice())?;
        process_sender_key_distribution_message(
            &alice_address,
            &distribution,
            &mut recipient.aci_identity.store,
        )
        .await?;
    }

    // Alice encrypts one message for the group, and libsignal wraps its key
    // for each recipient device. Dave is in the group but left out on purpose.
    let group_id = b"group".to_vec();
    let message = group_encrypt(
        &mut alice.aci_identity.store,
        &alice_address,
        distribution_id,
        b"hello group",
        &mut rand::rng(),
    )
    .await?;
    let content = UnidentifiedSenderMessageContent::new(
        CiphertextMessageType::SenderKey,
        certificate,
        message.serialized().to_vec(),
        ContentHint::Resendable,
        Some(group_id.clone()),
    )?;
    let destinations = [bob.address(), carol.address()];
    let mut sessions = Vec::new();
    for destination in &destinations {
        let session = alice
            .aci_identity
            .store
            .session_store
            .load_session(destination)
            .await?;
        sessions.push(session.expect("session exists"));
    }
    let dave_id = ServiceId::aci(dave.aci);
    let sent = sealed_sender_multi_recipient_encrypt(
        &destinations.iter().collect::<Vec<&ProtocolAddress>>(),
        &sessions.iter().collect::<Vec<_>>(),
        [libsignal_protocol::ServiceId::from(dave_id)],
        &content,
        &alice.aci_identity.store.identity_store,
        &mut rand::rng(),
    )
    .await?;

    let members: Vec<ServiceId> = [&alice, &bob, &carol, &dave]
        .iter()
        .map(|account| ServiceId::aci(account.aci))
        .collect();
    let recipients = [ServiceId::aci(bob.aci), ServiceId::aci(carol.aci)];

    // A token for other recipients does not authorize the message.
    let wrong = server.group_send_token(&members, &[recipients[0], dave_id]);
    let (status, _) = client.send_multi_recipient(&wrong, sent.clone()).await?;
    assert_eq!(status, 401);

    let token = server.group_send_token(&members, &recipients);
    let (status, response) = client.send_multi_recipient(&token, sent).await?;
    assert_eq!(status, 200, "{response}");
    assert_eq!(response, json!({"uuids404": []}));

    for recipient in [&mut bob, &mut carol] {
        let mut socket = client.connect(recipient).await?;
        let envelope = socket.next_envelope().await?;
        assert_eq!(envelope.source_service_id, None);
        let store = &mut recipient.aci_identity.store;
        let content =
            sealed_sender_decrypt_to_usmc(envelope.content(), &store.identity_store).await?;
        let sender = content.sender()?;
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?;
        let now = Timestamp::from_epoch_millis(now.as_millis().try_into()?);
        assert!(sender.validate(&server.trust_root(), now)?);
        assert_eq!(sender.sender_uuid()?, alice.aci.to_string());
        assert_eq!(content.group_id()?, Some(group_id.as_slice()));
        let plaintext = group_decrypt(content.contents()?, store, &alice_address).await?;
        assert_eq!(plaintext, b"hello group");
    }

    let mut socket = client.connect(&dave).await?;
    assert_eq!(socket.next_push(200).await?, testclient::Push::QueueEmpty);

    server.stop().await
}
