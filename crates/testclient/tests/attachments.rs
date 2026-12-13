//! End-to-end tests of uploading and downloading attachments.

use testclient::{Client, TestServer};

#[tokio::test]
async fn resumable_upload_and_download() -> anyhow::Result<()> {
    let server = TestServer::start().await?;
    let client = Client::new(server.url());
    let code = server.verification_code().to_owned();
    let alice = client.register("+14155550100", &code).await?;

    // Clients encrypt attachments, so the server only sees opaque bytes.
    let attachment: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let form = client.attachment_form(&alice, attachment.len()).await?;
    assert_eq!(form["cdn"], 3);
    let key = form["key"].as_str().unwrap().to_owned();

    // The first piece arrives, then the upload resumes where the server says
    // it stopped.
    let location = client.start_upload(&form, attachment.len()).await?;
    assert_eq!(client.upload_offset(&form, &location).await?, 0);
    let half = attachment.len() / 2;
    let offset = client
        .append_upload(&form, &location, 0, attachment[..half].to_vec())
        .await?;
    assert_eq!(offset, half as u64);
    let offset = client.upload_offset(&form, &location).await?;
    let offset = usize::try_from(offset)?;
    let done = client
        .append_upload(&form, &location, offset, attachment[offset..].to_vec())
        .await?;
    assert_eq!(done, attachment.len() as u64);

    // Anyone with the key can download it, also in parts.
    assert_eq!(client.download_attachment(&key, 0).await?, attachment);
    assert_eq!(
        client.download_attachment(&key, half).await?,
        attachment[half..]
    );

    server.stop().await
}
