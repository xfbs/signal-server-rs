//! End-to-end tests of usernames and username links.

use rand::TryRngCore;
use rand::rngs::OsRng;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use signal_server_rs::base64::{decode_url, encode_url_unpadded};
use testclient::{Client, TestServer};
use usernames::{NicknameLimits, Username};

#[tokio::test]
async fn find_account_through_username_link() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let code = server.verification_code().to_owned();
    let alice = client.register("+14155550100", &code).await?;
    let mut rng = OsRng.unwrap_err();

    // Alice reserves one of several candidates for her nickname.
    let candidates = Username::candidates_from(&mut rng, "alice", NicknameLimits::default())?
        .into_iter()
        .map(|candidate| Username::new(&candidate))
        .collect::<Result<Vec<_>, _>>()?;
    let hashes: Vec<String> = candidates
        .iter()
        .map(|username| encode_url_unpadded(username.hash()))
        .collect();
    let reserved: Value = client
        .authenticated(&alice, Method::PUT, "/v1/accounts/username_hash/reserve")
        .json(&json!({ "usernameHashes": hashes }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let reserved = reserved["usernameHash"].as_str().unwrap_or_default();
    let username = candidates
        .iter()
        .find(|username| encode_url_unpadded(username.hash()) == reserved)
        .expect("server reserved one of the candidates");

    // She confirms it with a proof and an encrypted username for her link.
    let (entropy, encrypted) =
        usernames::create_for_username(&mut rng, username.to_string(), None)?;
    let confirmed: Value = client
        .authenticated(&alice, Method::PUT, "/v1/accounts/username_hash/confirm")
        .json(&json!({
            "usernameHash": reserved,
            "zkProof": encode_url_unpadded(username.proof(&rand::random())?),
            "encryptedUsername": encode_url_unpadded(&encrypted),
        }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let handle = confirmed["usernameLinkHandle"].as_str().unwrap_or_default();

    // Bob scans her link, which holds the handle and the entropy, without
    // signing in.
    let link: Value = client
        .request(Method::GET, &format!("/v1/accounts/username_link/{handle}"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let encrypted = decode_url(
        link["usernameLinkEncryptedValue"]
            .as_str()
            .unwrap_or_default(),
    )?;
    let found = usernames::decrypt_username(&entropy, &encrypted)?;
    assert_eq!(found, username.to_string());

    let hash = encode_url_unpadded(Username::new(&found)?.hash());
    let account: Value = client
        .request(Method::GET, &format!("/v1/accounts/username_hash/{hash}"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(account["uuid"], alice.aci.to_string());

    // Once Alice drops her username, neither lookup finds her.
    let status = client
        .authenticated(&alice, Method::DELETE, "/v1/accounts/username_hash")
        .send()
        .await?
        .status();
    assert_eq!(status, StatusCode::NO_CONTENT);
    for path in [
        format!("/v1/accounts/username_hash/{hash}"),
        format!("/v1/accounts/username_link/{handle}"),
    ] {
        let status = client.request(Method::GET, &path).send().await?.status();
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    Ok(())
}
