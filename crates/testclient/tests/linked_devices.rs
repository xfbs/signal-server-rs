//! End-to-end tests of linking a new device to an account.

use libsignal_protocol::{DeviceId, ProtocolAddress};
use serde_json::{Value, json};
use signal_proto::Message;
use signal_proto::textsecure::ProvisioningAddress;
use std::time::Duration;
use testclient::{Account, Client, Push, TestServer};

/// Has `sender` start sessions with every device of `recipient` and send each
/// of them `text`. Returns the status code and response body.
async fn send_to_all_devices(
    client: &Client,
    sender: &mut Account,
    recipient: &Account,
    text: &[u8],
) -> anyhow::Result<(reqwest::StatusCode, Value)> {
    let bundles = client
        .fetch_pre_key_bundles(sender, &recipient.aci.to_string(), "*")
        .await?;
    let mut messages = Vec::new();
    for bundle in &bundles {
        let remote = ProtocolAddress::new(recipient.aci.to_string(), bundle.device_id()?);
        sender.start_session(&remote, bundle).await?;
        messages.push(
            sender
                .encrypt(&remote, bundle.registration_id()?, text)
                .await?,
        );
    }
    let body = json!({"messages": messages, "timestamp": 1});
    client
        .send_messages(sender, &recipient.aci.to_string(), &body)
        .await
}

#[tokio::test]
async fn link_device_and_receive_messages() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let code = server.verification_code().to_owned();
    let alice = client.register("+14155550100", &code).await?;
    let mut bob = client.register("+14155550101", &code).await?;

    // The new device opens a provisioning socket and learns its address, which
    // it would show as a QR code.
    let mut provisioning = client.connect_provisioning().await?;
    let request = provisioning.next_request(200).await?;
    assert_eq!((request.verb(), request.path()), ("PUT", "/v1/address"));
    let address = ProvisioningAddress::decode(request.body())?
        .address()
        .to_owned();
    let keepalive = provisioning
        .request("GET", "/v1/keepalive/provisioning", &[], None)
        .await?;
    assert_eq!(keepalive.status(), 200);

    // Alice's primary device sends the link token to that address. A real
    // client sends an encrypted provisioning message, which the server passes
    // on without looking at it.
    let (token, identifier) = client.link_token(&alice).await?;
    let status = client
        .send_provisioning(&alice, &address, token.as_bytes())
        .await?;
    assert_eq!(status, 204);
    let request = provisioning.next_request(200).await?;
    assert_eq!((request.verb(), request.path()), ("PUT", "/v1/message"));
    let received = String::from_utf8(request.body().to_vec())?;
    assert!(provisioning.is_closed(Duration::from_secs(5)).await);

    // The primary device waits while the new device links itself.
    let (waited, linked) = tokio::join!(
        client.wait_for_linked_device(&alice, &identifier, 10),
        client.link_device(&alice, &received),
    );
    let mut linked = linked?;
    let (status, info) = waited?;
    assert_eq!(status, 200, "{info}");
    assert_eq!(linked.device_id, 2);
    assert_eq!(info["id"], 2);

    let devices = client.devices(&linked).await?;
    let ids: Vec<&Value> = devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|device| &device["id"])
        .collect();
    assert_eq!(ids, [1, 2]);

    // A message for Alice must now go to both of her devices.
    let primary_only = ProtocolAddress::new(alice.aci.to_string(), DeviceId::new(1)?);
    let bundles = client
        .fetch_pre_key_bundles(&bob, &alice.aci.to_string(), "1")
        .await?;
    bob.start_session(&primary_only, &bundles[0]).await?;
    let message = bob
        .encrypt(&primary_only, bundles[0].registration_id()?, b"partial")
        .await?;
    let (status, body) = client
        .send_messages(
            &bob,
            &alice.aci.to_string(),
            &json!({"messages": [message], "timestamp": 1}),
        )
        .await?;
    assert_eq!(status, 409);
    assert_eq!(body["missingDevices"], json!([2]));

    let (status, body) = send_to_all_devices(&client, &mut bob, &alice, b"hi alice").await?;
    assert!(status.is_success(), "{status}: {body}");
    let mut alice = alice;
    for account in [&mut alice, &mut linked] {
        let mut socket = client.connect(account).await?;
        let envelope = socket.next_envelope().await?;
        assert_eq!(envelope.source_service_id(), bob.aci.as_bytes());
        assert_eq!(account.decrypt(&envelope).await?, b"hi alice");
    }

    // Once removed, the linked device is disconnected and no longer receives
    // messages.
    let mut socket = client.connect(&linked).await?;
    assert_eq!(socket.next_push(200).await?, Push::QueueEmpty);
    client.remove_device(&alice, 2).await?;
    assert!(socket.is_closed(Duration::from_secs(5)).await);
    let devices = client.devices(&alice).await?;
    assert_eq!(devices["devices"].as_array().unwrap().len(), 1);

    let message = bob
        .encrypt(&primary_only, bundles[0].registration_id()?, b"again")
        .await?;
    let (status, body) = client
        .send_messages(
            &bob,
            &alice.aci.to_string(),
            &json!({"messages": [message], "timestamp": 2}),
        )
        .await?;
    assert!(status.is_success(), "{status}: {body}");

    server.stop().await
}

#[tokio::test]
async fn provisioning_socket_without_listener() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let code = server.verification_code().to_owned();
    let alice = client.register("+14155550100", &code).await?;

    let status = client
        .send_provisioning(&alice, "AAAAAAAAAAAAAAAAAAAAAA==", b"lost")
        .await?;
    assert_eq!(status, 404);

    // Once the socket is gone, its address no longer accepts messages.
    let mut provisioning = client.connect_provisioning().await?;
    let request = provisioning.next_request(200).await?;
    let address = ProvisioningAddress::decode(request.body())?
        .address()
        .to_owned();
    drop(provisioning);
    let mut status = reqwest::StatusCode::NO_CONTENT;
    for _ in 0..50 {
        status = client.send_provisioning(&alice, &address, b"late").await?;
        if status == 404 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(status, 404);

    server.stop().await
}
