//! End-to-end tests of device transfer and account restore.

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use testclient::{Client, TestServer};

#[tokio::test]
async fn new_phone_asks_old_phone_for_transfer() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let path = "/v1/devices/restore_account/shared-token";

    // The old phone waits for the new phone's request.
    let waiting = tokio::spawn({
        let request = client.request(Method::GET, &format!("{path}?timeout=10"));
        async move { request.send().await }
    });

    // The new phone asks for a direct transfer.
    let request = json!({"method": "DEVICE_TRANSFER", "deviceTransferBootstrap": "AQIDBA"});
    let response = client
        .request(Method::PUT, path)
        .json(&request)
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let response = waiting.await??;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.json::<Value>().await?, request);
    Ok(())
}

#[tokio::test]
async fn primary_tells_linked_device_where_its_archive_is() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let code = server.verification_code().to_owned();
    let primary = client.register("+14155550100", &code).await?;
    let (token, _) = client.link_token(&primary).await?;
    let linked = client.link_device(&primary, &token).await?;

    // The linked device waits for the archive.
    let waiting = tokio::spawn({
        let request = client.authenticated(
            &linked,
            Method::GET,
            "/v1/devices/transfer_archive?timeout=10",
        );
        async move { request.send().await }
    });

    // The primary device uploads it and says where.
    let archive = json!({"cdn": 3, "key": "dHJhbnNmZXI"});
    let response = client
        .authenticated(&primary, Method::PUT, "/v1/devices/transfer_archive")
        .json(&json!({
            "destinationDeviceId": linked.device_id,
            "destinationDeviceRegistrationId": linked.aci_identity.registration_id,
            "transferArchive": archive,
        }))
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let response = waiting.await??;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.json::<Value>().await?, archive);
    Ok(())
}
