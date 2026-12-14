//! Sticker pack uploads (`/v1/sticker`).
//!
//! A client that publishes a sticker pack asks for upload forms for the
//! pack's manifest and each sticker, and uploads them encrypted to the CDN.
//! Anyone who knows the pack ID can download the files, and only those who
//! also know the pack key can decrypt them.

use super::cdn::UploadForm;
use super::{ApiError, ApiResult, AppState, AuthenticatedDevice};
use crate::limits::Limit;
use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

/// Most stickers in one pack.
const MAX_STICKERS: u32 = 201;

/// Largest sticker, with room for encryption overhead.
const MAX_STICKER_SIZE: usize = 301 * 1024;

/// Largest pack manifest.
const MAX_MANIFEST_SIZE: usize = 10 * 1024;

/// Routes for sticker packs.
pub fn router() -> Router<AppState> {
    Router::new().route("/v1/sticker/pack/form/{count}", get(pack_form))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PackForm {
    pack_id: String,
    manifest: PackItemForm,
    stickers: Vec<PackItemForm>,
}

#[derive(Debug, Serialize)]
struct PackItemForm {
    /// Index of the sticker in the pack, or -1 for the manifest.
    id: i32,
    #[serde(flatten)]
    form: UploadForm,
}

/// Hands out upload forms for a new pack with `count` stickers.
async fn pack_form(
    State(state): State<AppState>,
    auth: AuthenticatedDevice,
    Path(count): Path<u32>,
) -> ApiResult<Json<PackForm>> {
    if !(1..=MAX_STICKERS).contains(&count) {
        return Err(ApiError::bad_request());
    }
    state.limit(Limit::StickerPack, auth.aci)?;
    let pack_id = hex::encode(rand::random::<[u8; 16]>());
    let location = format!("stickers/{pack_id}");
    let manifest = PackItemForm {
        id: -1,
        form: UploadForm::new(
            &state,
            format!("{location}/manifest.proto"),
            MAX_MANIFEST_SIZE,
        ),
    };
    let stickers = (0..count)
        .map(|id| PackItemForm {
            id: id as i32,
            form: UploadForm::new(&state, format!("{location}/full/{id}"), MAX_STICKER_SIZE),
        })
        .collect();
    Ok(Json(PackForm {
        pack_id,
        manifest,
        stickers,
    }))
}

#[cfg(test)]
mod tests {
    use super::super::cdn::CDN_PATH;
    use super::super::test_util::TestServer;
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use serde_json::Value;

    const NUMBER: &str = "+14155550100";

    async fn pack_form(server: &TestServer, auth: &str, count: &str) -> (StatusCode, Value) {
        let uri = format!("/v1/sticker/pack/form/{count}");
        server.json(Method::GET, &uri, Some(auth), None).await
    }

    /// Uploads `contents` with an upload form from the server.
    async fn upload(server: &TestServer, form: &Value, contents: &[u8]) -> StatusCode {
        let mut body = Vec::new();
        for name in ["key", "acl", "policy"] {
            let value = form[name].as_str().unwrap();
            body.extend_from_slice(
                format!(
                    "--b\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
                )
                .as_bytes(),
            );
        }
        let signature = form["signature"].as_str().unwrap();
        body.extend_from_slice(
            format!("--b\r\nContent-Disposition: form-data; name=\"x-amz-signature\"\r\n\r\n{signature}\r\n--b\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\n")
                .as_bytes(),
        );
        body.extend_from_slice(contents);
        body.extend_from_slice(b"\r\n--b--\r\n");
        let request = Request::post(CDN_PATH)
            .header("content-type", "multipart/form-data; boundary=b")
            .body(Body::from(body))
            .unwrap();
        server.send(request).await.0
    }

    #[tokio::test]
    async fn upload_and_download_pack() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        let (status, form) = pack_form(&server, &account.auth, "2").await;
        assert_eq!(status, StatusCode::OK, "{form}");
        let pack_id = form["packId"].as_str().unwrap();
        assert_eq!(pack_id.len(), 32);
        assert_eq!(form["manifest"]["id"], -1);
        assert_eq!(
            form["manifest"]["key"],
            format!("stickers/{pack_id}/manifest.proto")
        );
        let stickers = form["stickers"].as_array().unwrap();
        assert_eq!(stickers.len(), 2);
        assert_eq!(stickers[1]["id"], 1);
        assert_eq!(stickers[1]["key"], format!("stickers/{pack_id}/full/1"));

        assert_eq!(
            upload(&server, &form["manifest"], b"manifest").await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            upload(&server, &stickers[1], b"sticker").await,
            StatusCode::NO_CONTENT
        );
        let (status, body) = server
            .get_text(&format!("{CDN_PATH}/stickers/{pack_id}/manifest.proto"))
            .await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "manifest"));
        let (status, body) = server
            .get_text(&format!("{CDN_PATH}/stickers/{pack_id}/full/1"))
            .await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "sticker"));
    }

    #[tokio::test]
    async fn uploads_are_limited_in_size() {
        let server = TestServer::new().await;
        let account = server.register_account(NUMBER).await;
        let (_, form) = pack_form(&server, &account.auth, "1").await;
        let manifest = vec![0; MAX_MANIFEST_SIZE + 1];
        assert_eq!(
            upload(&server, &form["manifest"], &manifest).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let sticker = vec![0; MAX_STICKER_SIZE + 1];
        assert_eq!(
            upload(&server, &form["stickers"][0], &sticker).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    #[tokio::test]
    async fn rejects_bad_counts_and_limits_packs() {
        let mut server = TestServer::new().await;
        server.limit_to(Limit::StickerPack, 1);
        let account = server.register_account(NUMBER).await;
        for count in ["0", "202", "-1", "many"] {
            let (status, _) = pack_form(&server, &account.auth, count).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{count}");
        }
        assert_eq!(
            pack_form(&server, &account.auth, "201").await.0,
            StatusCode::OK
        );
        assert_eq!(
            pack_form(&server, &account.auth, "1").await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            server.get("/v1/sticker/pack/form/1").await.0,
            StatusCode::UNAUTHORIZED
        );
    }
}
