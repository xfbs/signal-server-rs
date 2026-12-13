//! Provisioning of new devices (`/v1/websocket/provisioning/` and
//! `/v1/provisioning`).
//!
//! A new device opens an unauthenticated socket and is told its provisioning
//! address in a `PUT /v1/address` request. The primary device sends the
//! encrypted provisioning message to that address, which the server forwards
//! as a `PUT /v1/message` request before closing the socket. The socket only
//! answers keepalive requests from the client.

use super::auth::AuthenticatedDevice;
use super::websocket::{KEEPALIVE, PROVISIONING_KEEPALIVE, encode_response, put_request_frame};
use super::{ApiError, ApiResult, AppState};
use axum::extract::ws::{CloseFrame, Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use signal_proto::Message;
use signal_proto::textsecure::ProvisioningAddress;
use signal_proto::websocket::{WebSocketMessage, WebSocketRequestMessage, web_socket_message};
use std::time::Duration;

/// How long a provisioning socket stays open without a message.
const SOCKET_TIMEOUT: Duration = Duration::from_secs(90);

/// How long to wait for the client to acknowledge the provisioning message.
const ACK_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest accepted provisioning message, in base64 characters.
const MAX_MESSAGE_SIZE: usize = 256 * 1024;

/// Request IDs of the server's two requests on a provisioning socket.
const ADDRESS_REQUEST_ID: u64 = 0;
const MESSAGE_REQUEST_ID: u64 = 1;

/// Routes for provisioning.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/websocket/provisioning/", get(upgrade))
        .route("/v1/websocket/provisioning", get(upgrade))
        .route("/v1/provisioning/{destination}", put(send_message))
}

async fn upgrade(State(state): State<AppState>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| run(state, socket))
}

/// Serves one provisioning socket until the message was delivered, the client
/// left or the socket timed out.
async fn run(state: AppState, socket: WebSocket) {
    let (mut sink, mut stream) = socket.split();
    let mut listener = state.provisioning.listen(&mut rand::rng());
    let address = ProvisioningAddress {
        address: Some(listener.address.clone()),
    };
    let frame = put_request_frame(
        ADDRESS_REQUEST_ID,
        "/v1/address",
        Some(address.encode_to_vec()),
    );
    if sink.send(WsMessage::Binary(frame.into())).await.is_err() {
        return;
    }

    let timeout = tokio::time::sleep(SOCKET_TIMEOUT);
    tokio::pin!(timeout);
    let mut delivered = false;
    let reason = loop {
        tokio::select! {
            frame = stream.next() => match frame {
                Some(Ok(WsMessage::Binary(bytes))) => match handle_frame(&bytes).await {
                    Incoming::Respond(response) => {
                        if sink.send(WsMessage::Binary(response.into())).await.is_err() {
                            return;
                        }
                    }
                    Incoming::Acknowledged if delivered => break "Closed",
                    Incoming::Acknowledged | Incoming::Ignore => {}
                },
                Some(Ok(WsMessage::Close(_)) | Err(_)) | None => return,
                Some(Ok(_)) => {}
            },
            message = &mut listener.message, if !delivered => {
                let Ok(message) = message else { break "Closed" };
                let frame = put_request_frame(MESSAGE_REQUEST_ID, "/v1/message", Some(message));
                if sink.send(WsMessage::Binary(frame.into())).await.is_err() {
                    return;
                }
                delivered = true;
                timeout.as_mut().reset(tokio::time::Instant::now() + ACK_TIMEOUT);
            },
            () = &mut timeout => break if delivered { "Closed" } else { "Timeout" },
        }
    };
    let close = CloseFrame {
        code: 1000,
        reason: reason.into(),
    };
    let _ = sink.send(WsMessage::Close(Some(close))).await;
}

/// What to do about a frame from the client.
enum Incoming {
    /// Send this response frame.
    Respond(Vec<u8>),
    /// The client acknowledged the provisioning message.
    Acknowledged,
    /// Nothing.
    Ignore,
}

async fn handle_frame(bytes: &[u8]) -> Incoming {
    let Ok(message) = WebSocketMessage::decode(bytes) else {
        return Incoming::Ignore;
    };
    match (message.r#type(), message.request, message.response) {
        (web_socket_message::Type::Request, Some(request), _) => {
            Incoming::Respond(encode_response(request.id(), answer(&request)).await)
        }
        (web_socket_message::Type::Response, _, Some(response))
            if response.id() == MESSAGE_REQUEST_ID =>
        {
            Incoming::Acknowledged
        }
        _ => Incoming::Ignore,
    }
}

/// Answers a client request on the provisioning socket, where only keepalive
/// checks exist.
fn answer(request: &WebSocketRequestMessage) -> Response {
    let path = request.path().split('?').next().unwrap_or_default();
    let keepalive =
        request.verb() == "GET" && (path == KEEPALIVE || path == PROVISIONING_KEEPALIVE);
    if keepalive {
        StatusCode::OK.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

#[derive(Debug, Deserialize)]
struct ProvisioningMessage {
    body: String,
}

/// Forwards a provisioning message from an account's device to a provisioning
/// socket.
async fn send_message(
    State(state): State<AppState>,
    _auth: AuthenticatedDevice,
    Path(destination): Path<String>,
    Json(message): Json<ProvisioningMessage>,
) -> ApiResult<StatusCode> {
    if message.body.is_empty() {
        return Err(ApiError::unprocessable());
    }
    if message.body.len() > MAX_MESSAGE_SIZE {
        return Err(ApiError::bad_request());
    }
    let body = decode_mime(&message.body).ok_or_else(ApiError::bad_request)?;
    if state.provisioning.send(&destination, body) {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}

/// Decodes base64 the way a MIME decoder does, skipping characters outside the
/// base64 alphabet such as line breaks.
fn decode_mime(text: &str) -> Option<Vec<u8>> {
    let cleaned: String = text
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        .collect();
    crate::base64::decode(cleaned).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::test_util::TestServer;
    use axum::http::Method;
    use serde_json::json;

    #[test]
    fn decodes_mime_base64() {
        assert_eq!(decode_mime("AQID"), Some(vec![1, 2, 3]));
        assert_eq!(decode_mime("AQ\r\nID"), Some(vec![1, 2, 3]));
        assert_eq!(decode_mime("AQ=="), Some(vec![1]));
        assert_eq!(decode_mime("A"), None);
    }

    fn request(verb: &str, path: &str) -> WebSocketRequestMessage {
        WebSocketRequestMessage {
            verb: Some(verb.into()),
            path: Some(path.into()),
            body: None,
            headers: vec![],
            id: Some(3),
        }
    }

    #[test]
    fn answers_only_keepalive() {
        let status = |verb, path| answer(&request(verb, path)).status();
        assert_eq!(status("GET", "/v1/keepalive/provisioning"), StatusCode::OK);
        assert_eq!(status("GET", "/v1/keepalive"), StatusCode::OK);
        assert_eq!(status("GET", "/v1/devices"), StatusCode::NOT_FOUND);
        assert_eq!(
            status("PUT", "/v1/keepalive/provisioning"),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn send_message_to_listener() {
        let server = TestServer::new().await;
        let account = server.register_account("+14155550100").await;
        let mut listener = server.state.provisioning.listen(&mut rand::rng());
        let path = format!("/v1/provisioning/{}", listener.address);

        let send = |path: String, body: &str| {
            let body = body.to_owned();
            let server = &server;
            let auth = account.auth.clone();
            async move {
                server
                    .json(Method::PUT, &path, Some(&auth), Some(json!({"body": body})))
                    .await
                    .0
            }
        };
        assert_eq!(
            send(path.clone(), "").await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(send(path.clone(), "A").await, StatusCode::BAD_REQUEST);
        assert_eq!(
            send(path.clone(), &"A".repeat(MAX_MESSAGE_SIZE + 4)).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(send(path.clone(), "AQID").await, StatusCode::NO_CONTENT);
        assert_eq!(listener.message.try_recv(), Ok(vec![1, 2, 3]));
        assert_eq!(send(path, "AQID").await, StatusCode::NOT_FOUND);

        let (status, _) = server
            .json(
                Method::PUT,
                "/v1/provisioning/abc",
                None,
                Some(json!({"body": "AQID"})),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
