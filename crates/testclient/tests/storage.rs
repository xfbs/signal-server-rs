//! End-to-end tests of the storage service.

use reqwest::{Method, StatusCode};
use signal_proto::Message;
use signal_proto::signal::{
    ReadOperation, StorageItem, StorageItems, StorageManifest, WriteOperation,
};
use testclient::{Account, Client, TestServer};

/// Basic auth credentials for the storage routes, as the server hands them out.
async fn storage_credentials(
    client: &Client,
    account: &Account,
) -> anyhow::Result<(String, String)> {
    let body: serde_json::Value = client
        .authenticated(account, Method::GET, "/v1/storage/auth")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    Ok((
        body["username"].as_str().unwrap_or_default().to_owned(),
        body["password"].as_str().unwrap_or_default().to_owned(),
    ))
}

async fn storage_request(
    client: &Client,
    credentials: &(String, String),
    method: Method,
    path: &str,
    body: Vec<u8>,
) -> anyhow::Result<(StatusCode, Vec<u8>)> {
    let response = client
        .request(method, path)
        .basic_auth(&credentials.0, Some(&credentials.1))
        .header("content-type", "application/x-protobuf")
        .body(body)
        .send()
        .await?;
    Ok((response.status(), response.bytes().await?.to_vec()))
}

#[tokio::test]
async fn devices_sync_through_storage() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let code = server.verification_code().to_owned();
    let alice = client.register("+14155550100", &code).await?;
    let (token, _) = client.link_token(&alice).await?;
    let linked = client.link_device(&alice, &token).await?;

    // The primary device writes the first manifest with two records.
    let primary = storage_credentials(&client, &alice).await?;
    let write = WriteOperation {
        manifest: Some(StorageManifest {
            version: 1,
            value: b"manifest 1".to_vec(),
        }),
        insert_item: vec![
            StorageItem {
                key: b"contact".to_vec(),
                value: b"encrypted contact".to_vec(),
            },
            StorageItem {
                key: b"account".to_vec(),
                value: b"encrypted settings".to_vec(),
            },
        ],
        ..Default::default()
    };
    let (status, _) = storage_request(
        &client,
        &primary,
        Method::PUT,
        "/v1/storage",
        write.encode_to_vec(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    // The linked device sees that the manifest changed and reads the records.
    let secondary = storage_credentials(&client, &linked).await?;
    assert_eq!(secondary.0, alice.aci.to_string());
    let (status, body) = storage_request(
        &client,
        &secondary,
        Method::GET,
        "/v1/storage/manifest/version/0",
        Vec::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        StorageManifest::decode(body.as_slice())?.value,
        b"manifest 1"
    );
    let read = ReadOperation {
        read_key: vec![b"contact".to_vec(), b"account".to_vec()],
    };
    let (status, body) = storage_request(
        &client,
        &secondary,
        Method::PUT,
        "/v1/storage/read",
        read.encode_to_vec(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let items = StorageItems::decode(body.as_slice())?;
    assert_eq!(items.contacts.len(), 2);
    assert_eq!(items.contacts[0].value, b"encrypted contact");

    // Both devices write version 2. The second write loses and gets the
    // manifest that won.
    let next = |value: &[u8]| WriteOperation {
        manifest: Some(StorageManifest {
            version: 2,
            value: value.to_vec(),
        }),
        delete_key: vec![b"contact".to_vec()],
        ..Default::default()
    };
    let (status, _) = storage_request(
        &client,
        &secondary,
        Method::PUT,
        "/v1/storage",
        next(b"from linked").encode_to_vec(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = storage_request(
        &client,
        &primary,
        Method::PUT,
        "/v1/storage",
        next(b"from primary").encode_to_vec(),
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        StorageManifest::decode(body.as_slice())?.value,
        b"from linked"
    );

    server.stop().await
}
