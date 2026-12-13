//! End-to-end tests of registration and account management.

use testclient::{Client, TestServer};

#[tokio::test]
async fn register_and_query_account() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());

    let account = client
        .register("+14155550100", server.verification_code())
        .await?;
    let whoami = client.whoami(&account).await?;
    assert_eq!(whoami["uuid"], account.aci.to_string());
    assert_eq!(whoami["pni"], account.pni.to_string());
    assert_eq!(whoami["number"], "+14155550100");

    server.stop().await
}

#[tokio::test]
async fn reregistration_replaces_credentials() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());

    let first = client
        .register("+14155550100", server.verification_code())
        .await?;
    let second = client
        .register("+14155550100", server.verification_code())
        .await?;
    assert_eq!(first.aci, second.aci);
    assert_eq!(first.pni, second.pni);
    assert!(
        client.whoami(&first).await.is_err(),
        "old password must stop working"
    );
    client.whoami(&second).await?;

    server.stop().await
}

#[tokio::test]
async fn wrong_verification_code_is_rejected() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    assert!(client.register("+14155550100", "000000").await.is_err());
    server.stop().await
}

#[tokio::test]
async fn deleted_account_cannot_authenticate() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let account = client
        .register("+14155550100", server.verification_code())
        .await?;
    client.delete_account(&account).await?;
    assert!(client.whoami(&account).await.is_err());
    server.stop().await
}
