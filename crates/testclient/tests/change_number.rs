//! End-to-end tests of moving an account to a new phone number.

use libsignal_protocol::{DeviceId, IdentityKeyPair, ProtocolAddress};
use reqwest::Method;
use serde_json::{Value, json};
use testclient::{Client, Identity, TestServer};
use uuid::Uuid;

#[tokio::test]
async fn linked_device_learns_new_pni() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let code = server.verification_code().to_owned();
    let mut alice = client.register("+14155550100", &code).await?;
    let (token, _) = client.link_token(&alice).await?;
    let mut linked = client.link_device(&alice, &token).await?;
    let bob = client.register("+14155550101", &code).await?;

    // The primary device creates a new PNI identity with keys for both
    // devices, and encrypts the linked device's share for it.
    let key_pair = IdentityKeyPair::generate(&mut rand::rng());
    let primary_pni = Identity::with_key_pair(key_pair, 5, 6).await?;
    let linked_pni = Identity::with_key_pair(key_pair, 7, 8).await?;
    let bundles = client
        .fetch_pre_key_bundles(&alice, &alice.aci.to_string(), "2")
        .await?;
    let remote = ProtocolAddress::new(alice.aci.to_string(), DeviceId::new(2)?);
    alice.start_session(&remote, &bundles[0]).await?;
    let sync = alice
        .encrypt(
            &remote,
            bundles[0].registration_id()?,
            &key_pair.serialize(),
        )
        .await?;

    let session_id = client.verify_number("+14155550102", &code).await?;
    let body = json!({
        "sessionId": session_id,
        "number": "+14155550102",
        "pniIdentityKey": primary_pni.identity_key_json(),
        "deviceMessages": [sync],
        "devicePniSignedPrekeys": {
            "1": primary_pni.signed_pre_key_json()?,
            "2": linked_pni.signed_pre_key_json()?,
        },
        "devicePniPqLastResortPrekeys": {
            "1": primary_pni.kem_last_resort_key_json()?,
            "2": linked_pni.kem_last_resort_key_json()?,
        },
        "pniRegistrationIds": {
            "1": primary_pni.registration_id,
            "2": linked_pni.registration_id,
        },
    });
    let response: Value = client
        .authenticated(&alice, Method::PUT, "/v2/accounts/number")
        .json(&body)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(response["uuid"], alice.aci.to_string());
    assert_eq!(response["number"], "+14155550102");
    let new_pni: Uuid = response["pni"].as_str().unwrap_or_default().parse()?;
    assert_ne!(new_pni, alice.pni);

    // The linked device gets its keys together with the new PNI.
    let mut socket = client.connect(&linked).await?;
    let envelope = socket.next_envelope().await?;
    assert_eq!(envelope.updated_pni(), new_pni.as_bytes());
    assert_eq!(envelope.source_device(), 1);
    let received = linked.decrypt(&envelope).await?;
    assert_eq!(received, key_pair.serialize().to_vec());
    linked.pni = new_pni;
    linked.pni_identity = linked_pni;

    // Others find both devices under the new PNI with the new identity key.
    let bundles = client
        .fetch_pre_key_bundles(&bob, &format!("PNI:{new_pni}"), "*")
        .await?;
    let mut registration_ids: Vec<u32> = bundles
        .iter()
        .map(|bundle| bundle.registration_id())
        .collect::<Result<_, _>>()?;
    registration_ids.sort();
    let mut expected = vec![
        primary_pni.registration_id,
        linked.pni_identity.registration_id,
    ];
    expected.sort();
    assert_eq!(registration_ids, expected);
    for bundle in &bundles {
        assert_eq!(bundle.identity_key()?, key_pair.identity_key());
    }
    let whoami = client.whoami(&linked).await?;
    assert_eq!(whoami["pni"], new_pni.to_string());
    Ok(())
}
