//! WebSocket connections (`/v1/websocket/`).
//!
//! Clients keep a WebSocket open to receive messages. Both sides send requests
//! and responses as protobuf frames. Requests from the client are ordinary API
//! requests, handled by the same router as HTTP requests and authenticated as the
//! device that opened the socket. The server sends stored messages to the
//! device as `PUT /api/v1/message` requests, and deletes each message when the
//! client acknowledges it with a successful response. Acknowledging a message
//! from an identified sender sends that sender a delivery receipt.

use super::auth::AuthenticatedDevice;
use super::receipts::DeliveryReceipt;
use super::{AppState, ClientIp, now_millis};
use crate::delivery::Event;
use axum::body::Body;
use axum::extract::State;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderName, HeaderValue, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Router, body};
use futures_util::{SinkExt, StreamExt};
use signal_proto::Message;
use signal_proto::websocket::{
    WebSocketMessage, WebSocketRequestMessage, WebSocketResponseMessage, web_socket_message,
};
use std::collections::HashMap;
use tokio::sync::mpsc;
use tower::ServiceExt;

/// Number of stored messages loaded at a time.
const PAGE_SIZE: u32 = 100;

/// Largest request or response body passed through the socket, in bytes.
const MAX_BODY_SIZE: usize = 1024 * 1024;

/// Path of keepalive checks on the authenticated socket.
pub(super) const KEEPALIVE: &str = "/v1/keepalive";

/// Path of keepalive checks on the provisioning socket.
pub(super) const PROVISIONING_KEEPALIVE: &str = "/v1/keepalive/provisioning";

/// Routes for WebSocket connections and keepalive checks.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/websocket/", get(upgrade))
        .route("/v1/websocket", get(upgrade))
        .route(KEEPALIVE, get(keepalive))
        .route(PROVISIONING_KEEPALIVE, get(keepalive))
}

/// Answers keepalive requests that clients send over the socket.
async fn keepalive() -> StatusCode {
    StatusCode::OK
}

/// The device that opened a socket, attached to the requests sent over it.
#[derive(Debug, Clone, Copy)]
pub struct ConnectionAuth(pub AuthenticatedDevice);

async fn upgrade(
    State(state): State<AppState>,
    auth: Option<AuthenticatedDevice>,
    ip: ClientIp,
    ws: WebSocketUpgrade,
) -> Response {
    ws.on_upgrade(move |socket| async move {
        if let Some(auth) = auth {
            tracing::debug!(aci = %auth.aci, device = %auth.device_id, "websocket connected");
        }
        Connection::new(state, auth, ip).run(socket).await;
    })
}

/// A stored message sent to the client and not yet acknowledged.
struct InFlight {
    /// Row ID of the stored message.
    message_id: i64,
    /// Receipt to send once the client acknowledges the message.
    receipt: Option<DeliveryReceipt>,
}

/// State of one open socket.
struct Connection {
    state: AppState,
    /// Router for requests sent over the socket.
    app: Router,
    auth: Option<AuthenticatedDevice>,
    /// Address of the client, attached to the requests sent over the socket.
    ip: ClientIp,
    outgoing: mpsc::UnboundedSender<Vec<u8>>,
    outgoing_rx: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    next_request_id: u64,
    /// Messages sent but not yet acknowledged, by request ID.
    in_flight: HashMap<u64, InFlight>,
    /// Highest stored message ID sent on this connection.
    last_sent: i64,
    queue_empty_sent: bool,
}

impl Connection {
    fn new(state: AppState, auth: Option<AuthenticatedDevice>, ip: ClientIp) -> Self {
        let (outgoing, outgoing_rx) = mpsc::unbounded_channel();
        Self {
            app: super::router(state.clone()),
            state,
            auth,
            ip,
            outgoing,
            outgoing_rx: Some(outgoing_rx),
            next_request_id: 0,
            in_flight: HashMap::new(),
            last_sent: 0,
            queue_empty_sent: false,
        }
    }

    async fn run(mut self, socket: WebSocket) {
        let (mut sink, mut stream) = socket.split();
        let Some(mut outgoing_rx) = self.outgoing_rx.take() else {
            return;
        };
        let writer = tokio::spawn(async move {
            while let Some(frame) = outgoing_rx.recv().await {
                if sink.send(WsMessage::Binary(frame.into())).await.is_err() {
                    break;
                }
            }
            let _ = sink.close().await;
        });

        let mut presence = self
            .auth
            .map(|auth| self.state.hub.connect(auth.aci, auth.device_id));
        if let Err(error) = self.deliver_pending().await {
            tracing::error!(error = format!("{error:#}"), "message delivery failed");
        }

        loop {
            let event = async {
                match presence.as_mut() {
                    Some(presence) => presence.events.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                frame = stream.next() => match frame {
                    Some(Ok(WsMessage::Binary(bytes))) => self.handle_frame(&bytes).await,
                    Some(Ok(WsMessage::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => {}
                },
                event = event => match event {
                    Some(Event::NewMessages) => {
                        if let Err(error) = self.deliver_pending().await {
                            tracing::error!(error = format!("{error:#}"), "message delivery failed");
                        }
                    }
                    Some(Event::Displaced | Event::Removed) | None => break,
                },
            }
        }

        drop(presence);
        drop(self);
        let _ = writer.await;
    }

    /// Handles a frame from the client: a request to route, or a response to
    /// one of our requests.
    async fn handle_frame(&mut self, bytes: &[u8]) {
        let Ok(message) = WebSocketMessage::decode(bytes) else {
            tracing::debug!("ignoring malformed websocket frame");
            return;
        };
        match message.r#type() {
            web_socket_message::Type::Request => {
                if let Some(request) = message.request {
                    self.spawn_request(request);
                }
            }
            web_socket_message::Type::Response => {
                if let Some(response) = message.response {
                    self.handle_response(response).await;
                }
            }
            web_socket_message::Type::Unknown => {}
        }
    }

    /// Runs a client request through the API router without blocking the
    /// connection, and sends the response when it is ready.
    fn spawn_request(&self, request: WebSocketRequestMessage) {
        let app = self.app.clone();
        let auth = self.auth;
        let ip = self.ip;
        let outgoing = self.outgoing.clone();
        tokio::spawn(async move {
            let id = request.id();
            let response = match build_request(request, auth) {
                Some(mut request) => {
                    request.extensions_mut().insert(ip);
                    match app.oneshot(request).await {
                        Ok(response) => response,
                        Err(infallible) => match infallible {},
                    }
                }
                None => StatusCode::BAD_REQUEST.into_response(),
            };
            let response = encode_response(id, response).await;
            let _ = outgoing.send(response);
        });
    }

    async fn handle_response(&mut self, response: WebSocketResponseMessage) {
        let Some(in_flight) = self.in_flight.remove(&response.id()) else {
            return;
        };
        let (Some(auth), true) = (self.auth, (200..300).contains(&response.status())) else {
            return;
        };
        let deleted = self
            .state
            .db
            .delete_message(auth.aci, auth.device_id, in_flight.message_id)
            .await;
        match (deleted, in_flight.receipt) {
            (Ok(true), Some(receipt)) => {
                if let Err(error) = receipt.send(&self.state).await {
                    tracing::error!(
                        error = format!("{error:#}"),
                        "sending delivery receipt failed"
                    );
                }
            }
            (Ok(_), _) => {}
            (Err(error), _) => tracing::error!(
                error = format!("{error:#}"),
                "deleting delivered message failed"
            ),
        }
    }

    /// Sends stored messages that have not been sent on this connection yet,
    /// followed by a queue empty notice the first time the queue is drained.
    async fn deliver_pending(&mut self) -> anyhow::Result<()> {
        let Some(auth) = self.auth else {
            return Ok(());
        };
        loop {
            let messages = self
                .state
                .db
                .pending_messages(auth.aci, auth.device_id, self.last_sent, PAGE_SIZE)
                .await?;
            let count = messages.len();
            for message in messages {
                let receipt = DeliveryReceipt::for_envelope(&message.envelope, auth.device_id);
                let id = self.send_request("/api/v1/message", Some(message.envelope));
                let in_flight = InFlight {
                    message_id: message.id,
                    receipt,
                };
                self.in_flight.insert(id, in_flight);
                self.last_sent = message.id;
            }
            if count < PAGE_SIZE as usize {
                break;
            }
        }
        if !self.queue_empty_sent {
            self.queue_empty_sent = true;
            self.send_request("/api/v1/queue/empty", None);
        }
        Ok(())
    }

    /// Sends a `PUT` request to the client and returns its ID.
    fn send_request(&mut self, path: &str, body: Option<Vec<u8>>) -> u64 {
        let id = self.next_request_id;
        self.next_request_id += 1;
        let _ = self.outgoing.send(put_request_frame(id, path, body));
        id
    }
}

/// Encodes a `PUT` request from the server to the client.
pub(super) fn put_request_frame(id: u64, path: &str, body: Option<Vec<u8>>) -> Vec<u8> {
    let message = WebSocketMessage {
        r#type: Some(web_socket_message::Type::Request as i32),
        request: Some(WebSocketRequestMessage {
            verb: Some("PUT".into()),
            path: Some(path.into()),
            body,
            headers: vec![format!("X-Signal-Timestamp:{}", now_millis())],
            id: Some(id),
        }),
        response: None,
    };
    message.encode_to_vec()
}

/// Converts a request from the socket into an HTTP request for the router.
///
/// Authorization headers inside socket requests are dropped. Requests on an
/// authenticated socket carry the socket's device instead.
fn build_request(
    message: WebSocketRequestMessage,
    auth: Option<AuthenticatedDevice>,
) -> Option<Request<Body>> {
    let method = Method::from_bytes(message.verb().as_bytes()).ok()?;
    let mut builder = Request::builder().method(method).uri(message.path());
    for line in &message.headers {
        let (name, value) = line.split_once(':')?;
        let name = HeaderName::from_bytes(name.trim().as_bytes()).ok()?;
        if name == header::AUTHORIZATION {
            continue;
        }
        builder = builder.header(name, HeaderValue::from_str(value.trim()).ok()?);
    }
    if let Some(auth) = auth {
        builder = builder.extension(ConnectionAuth(auth));
    }
    builder
        .body(Body::from(message.body.unwrap_or_default()))
        .ok()
}

/// Encodes a router response as a response frame.
pub(super) async fn encode_response(id: u64, response: Response) -> Vec<u8> {
    let (parts, response_body) = response.into_parts();
    let body = body::to_bytes(response_body, MAX_BODY_SIZE)
        .await
        .unwrap_or_default();
    let headers = parts
        .headers
        .iter()
        .filter_map(|(name, value)| Some(format!("{name}:{}", value.to_str().ok()?)))
        .collect();
    let message = WebSocketMessage {
        r#type: Some(web_socket_message::Type::Response as i32),
        request: None,
        response: Some(WebSocketResponseMessage {
            id: Some(id),
            status: Some(u32::from(parts.status.as_u16())),
            message: parts.status.canonical_reason().map(str::to_owned),
            headers,
            body: (!body.is_empty()).then(|| body.to_vec()),
        }),
    };
    message.encode_to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identifiers::DeviceId;
    use uuid::Uuid;

    fn request(headers: Vec<&str>) -> WebSocketRequestMessage {
        WebSocketRequestMessage {
            verb: Some("PUT".into()),
            path: Some("/v1/messages/abc?story=true".into()),
            body: Some(b"{}".to_vec()),
            headers: headers.into_iter().map(str::to_owned).collect(),
            id: Some(5),
        }
    }

    #[test]
    fn builds_request_with_headers() {
        let built = build_request(
            request(vec![
                "Content-Type: application/json",
                "X-Signal-Agent:test",
            ]),
            None,
        )
        .unwrap();
        assert_eq!(built.method(), Method::PUT);
        assert_eq!(built.uri().path(), "/v1/messages/abc");
        assert_eq!(built.uri().query(), Some("story=true"));
        assert_eq!(built.headers()["content-type"], "application/json");
        assert_eq!(built.headers()["x-signal-agent"], "test");
        assert!(built.extensions().get::<ConnectionAuth>().is_none());
    }

    #[test]
    fn replaces_authorization_with_socket_identity() {
        let auth = AuthenticatedDevice {
            aci: Uuid::new_v4(),
            device_id: DeviceId::PRIMARY,
        };
        let built = build_request(request(vec!["Authorization: Basic abc"]), Some(auth)).unwrap();
        assert!(built.headers().get(header::AUTHORIZATION).is_none());
        let ConnectionAuth(attached) = built.extensions().get::<ConnectionAuth>().unwrap();
        assert_eq!(*attached, auth);

        let unauthenticated =
            build_request(request(vec!["Authorization: Basic abc"]), None).unwrap();
        assert!(
            unauthenticated
                .headers()
                .get(header::AUTHORIZATION)
                .is_none()
        );
    }

    #[test]
    fn rejects_malformed_requests() {
        assert!(build_request(request(vec!["no colon"]), None).is_none());
        let mut bad_verb = request(vec![]);
        bad_verb.verb = Some("BAD VERB".into());
        assert!(build_request(bad_verb, None).is_none());
    }

    #[tokio::test]
    async fn encodes_response() {
        let response = (StatusCode::CONFLICT, [("x-test", "1")], "body").into_response();
        let frame = encode_response(9, response).await;
        let message = WebSocketMessage::decode(frame.as_slice()).unwrap();
        assert_eq!(message.r#type(), web_socket_message::Type::Response);
        let response = message.response.unwrap();
        assert_eq!(response.id(), 9);
        assert_eq!(response.status(), 409);
        assert_eq!(response.message(), "Conflict");
        assert_eq!(response.body(), b"body");
        assert!(response.headers.contains(&"x-test:1".to_owned()));
    }

    #[tokio::test]
    async fn empty_body_is_omitted() {
        let frame = encode_response(1, StatusCode::NO_CONTENT.into_response()).await;
        let message = WebSocketMessage::decode(frame.as_slice()).unwrap();
        assert_eq!(message.response.unwrap().body, None);
    }
}
