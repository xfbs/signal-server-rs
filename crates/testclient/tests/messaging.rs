//! End-to-end tests of sending and receiving messages over WebSockets.

use serde_json::json;
use signal_proto::textsecure::envelope;
use std::time::Duration;
use testclient::{Account, Client, Push, TestServer};

async fn setup() -> anyhow::Result<(TestServer, Client, Account, Account)> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let code = server.verification_code().to_owned();
    let alice = client.register("+14155550100", &code).await?;
    let mut bob = client.register("+14155550101", &code).await?;
    client.upload_one_time_keys(&mut bob, "aci", 100, 5).await?;
    Ok((server, client, alice, bob))
}

/// Has `sender` start a session with `recipient` and send it `text`.
async fn send_first_message(
    client: &Client,
    sender: &mut Account,
    recipient: &Account,
    text: &[u8],
) -> anyhow::Result<()> {
    let bundles = client
        .fetch_pre_key_bundles(sender, &recipient.aci.to_string(), "*")
        .await?;
    let remote = recipient.address();
    sender.start_session(&remote, &bundles[0]).await?;
    let message = sender
        .encrypt(&remote, bundles[0].registration_id()?, text)
        .await?;
    let body = json!({"messages": [message], "timestamp": 1, "online": false, "urgent": true});
    let (status, response) = client
        .send_messages(sender, &recipient.aci.to_string(), &body)
        .await?;
    anyhow::ensure!(status.is_success(), "send failed with {status}: {response}");
    Ok(())
}

#[tokio::test]
async fn encrypted_conversation() -> anyhow::Result<()> {
    let (server, client, mut alice, mut bob) = setup().await?;

    // Bob is online and gets told that nothing is waiting.
    let mut bob_socket = client.connect(&bob).await?;
    assert_eq!(bob_socket.next_push(200).await?, Push::QueueEmpty);

    // Alice starts a PQXDH session and Bob receives the message live.
    send_first_message(&client, &mut alice, &bob, b"hello bob").await?;
    let envelope = bob_socket.next_envelope().await?;
    assert_eq!(envelope.source_service_id(), alice.aci.as_bytes());
    assert_eq!(envelope.destination_service_id(), bob.aci.as_bytes());
    assert_eq!(bob.decrypt(&envelope).await?, b"hello bob");
    // The server handles frames in order, so once the keepalive is answered
    // the acknowledgement has produced a delivery receipt for Alice.
    let keepalive = bob_socket
        .request("GET", "/v1/keepalive", &[], None)
        .await?;
    assert_eq!(keepalive.status(), 200);

    // Alice is offline, so Bob's reply is stored until she connects.
    let message = bob
        .encrypt(
            &alice.address(),
            alice.aci_identity.registration_id,
            b"hi alice",
        )
        .await?;
    let body = json!({"messages": [message], "timestamp": 2});
    let (status, _) = client
        .send_messages(&bob, &alice.aci.to_string(), &body)
        .await?;
    assert!(status.is_success());

    // When she connects, she learns that her message was delivered, then
    // gets the reply.
    let mut alice_socket = client.connect(&alice).await?;
    let receipt = alice_socket.next_envelope().await?;
    assert_eq!(receipt.r#type(), envelope::Type::ServerDeliveryReceipt);
    assert_eq!(receipt.source_service_id(), bob.aci.as_bytes());
    assert_eq!(receipt.source_device(), 1);
    assert_eq!(receipt.client_timestamp(), 1);
    let envelope = alice_socket.next_envelope().await?;
    assert_eq!(envelope.client_timestamp(), 2);
    assert_eq!(alice.decrypt(&envelope).await?, b"hi alice");
    assert_eq!(alice_socket.next_push(200).await?, Push::QueueEmpty);

    server.stop().await
}

#[tokio::test]
async fn acknowledged_messages_are_deleted() -> anyhow::Result<()> {
    let (server, client, mut alice, bob) = setup().await?;
    send_first_message(&client, &mut alice, &bob, b"one").await?;

    // A failed acknowledgement keeps the message for the next connection.
    let mut socket = client.connect(&bob).await?;
    assert!(matches!(socket.next_push(500).await?, Push::Envelope(_)));
    assert_eq!(socket.next_push(200).await?, Push::QueueEmpty);
    drop(socket);

    let mut socket = client.connect(&bob).await?;
    assert!(matches!(socket.next_push(200).await?, Push::Envelope(_)));
    assert_eq!(socket.next_push(200).await?, Push::QueueEmpty);
    // The server handles frames in order, so once the keepalive is answered
    // the acknowledgement has deleted the message.
    let keepalive = socket.request("GET", "/v1/keepalive", &[], None).await?;
    assert_eq!(keepalive.status(), 200);
    drop(socket);

    let mut socket = client.connect(&bob).await?;
    assert_eq!(socket.next_push(200).await?, Push::QueueEmpty);
    assert!(socket.is_idle(Duration::from_millis(200)).await);

    server.stop().await
}

#[tokio::test]
async fn requests_over_the_socket() -> anyhow::Result<()> {
    let (server, client, alice, _bob) = setup().await?;

    let mut socket = client.connect(&alice).await?;
    let response = socket
        .request("GET", "/v1/accounts/whoami", &[], None)
        .await?;
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = serde_json::from_slice(response.body())?;
    assert_eq!(body["uuid"], alice.aci.to_string());
    let response = socket.request("GET", "/v1/keepalive", &[], None).await?;
    assert_eq!(response.status(), 200);

    let mut anonymous = client.connect_unauthenticated().await?;
    let response = anonymous
        .request("GET", "/v1/accounts/whoami", &[], None)
        .await?;
    assert_eq!(response.status(), 401);

    server.stop().await
}

#[tokio::test]
async fn wrong_credentials_cannot_connect() -> anyhow::Result<()> {
    let (server, _client, alice, _bob) = setup().await?;
    let result = testclient::Socket::connect(
        &server.url(),
        Some((&alice.aci.to_string(), "wrong password")),
    )
    .await;
    assert!(result.is_err());
    server.stop().await
}

#[tokio::test]
async fn new_connection_replaces_old_one() -> anyhow::Result<()> {
    let (server, client, mut alice, bob) = setup().await?;
    let mut first = client.connect(&bob).await?;
    assert_eq!(first.next_push(200).await?, Push::QueueEmpty);
    let mut second = client.connect(&bob).await?;
    assert_eq!(second.next_push(200).await?, Push::QueueEmpty);

    send_first_message(&client, &mut alice, &bob, b"to the new socket").await?;
    assert!(matches!(second.next_push(200).await?, Push::Envelope(_)));
    assert!(first.next_push(200).await.is_err(), "old socket is closed");

    server.stop().await
}
