//! WebSocket connection to the server, as a client keeps open to receive messages.

use anyhow::{Context, bail};
use futures_util::{SinkExt, StreamExt};
use signal_proto::Message;
use signal_proto::textsecure::Envelope;
use signal_proto::websocket::{
    WebSocketMessage, WebSocketRequestMessage, WebSocketResponseMessage, web_socket_message,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

/// How long to wait for the server before a test fails.
const TIMEOUT: Duration = Duration::from_secs(10);

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<WebSocketResponseMessage>>>>;

/// What the server pushed to the client.
#[derive(Debug, Clone, PartialEq)]
pub enum Push {
    /// A message envelope.
    Envelope(Box<Envelope>),
    /// All stored messages have been sent.
    QueueEmpty,
}

/// An open WebSocket to the server.
pub struct Socket {
    outgoing: mpsc::UnboundedSender<WsMessage>,
    requests: mpsc::UnboundedReceiver<WebSocketRequestMessage>,
    pending: Pending,
    next_id: u64,
}

impl Socket {
    /// Connects to `/v1/websocket/`, authenticated if `credentials` are given.
    pub async fn connect(
        base_url: &str,
        credentials: Option<(&str, &str)>,
    ) -> anyhow::Result<Self> {
        Self::connect_path(base_url, "/v1/websocket/", credentials).await
    }

    /// Connects to the socket at `path`, authenticated if `credentials` are
    /// given.
    pub async fn connect_path(
        base_url: &str,
        path: &str,
        credentials: Option<(&str, &str)>,
    ) -> anyhow::Result<Self> {
        let url = format!("{}{path}", base_url.replacen("http", "ws", 1));
        let mut request = url.into_client_request()?;
        if let Some((username, password)) = credentials {
            let token = signal_server_rs::base64::encode(format!("{username}:{password}"));
            request
                .headers_mut()
                .insert("authorization", format!("Basic {token}").parse()?);
        }
        let (stream, _) = tokio_tungstenite::connect_async(request).await?;
        let (mut sink, mut stream) = stream.split();

        let (outgoing, mut outgoing_rx) = mpsc::unbounded_channel::<WsMessage>();
        tokio::spawn(async move {
            while let Some(message) = outgoing_rx.recv().await {
                if sink.send(message).await.is_err() {
                    break;
                }
            }
        });

        let (requests_tx, requests) = mpsc::unbounded_channel();
        let pending: Pending = Arc::default();
        let pending_reader = pending.clone();
        tokio::spawn(async move {
            while let Some(Ok(frame)) = stream.next().await {
                let WsMessage::Binary(bytes) = frame else {
                    continue;
                };
                let Ok(message) = WebSocketMessage::decode(bytes.as_ref()) else {
                    continue;
                };
                match (message.request, message.response) {
                    (Some(request), _) => {
                        let _ = requests_tx.send(request);
                    }
                    (_, Some(response)) => {
                        let waiter = pending_reader.lock().unwrap().remove(&response.id());
                        if let Some(waiter) = waiter {
                            let _ = waiter.send(response);
                        }
                    }
                    _ => {}
                }
            }
        });

        Ok(Self {
            outgoing,
            requests,
            pending,
            next_id: 1,
        })
    }

    /// Sends a request over the socket and waits for the response.
    pub async fn request(
        &mut self,
        verb: &str,
        path: &str,
        headers: &[&str],
        body: Option<Vec<u8>>,
    ) -> anyhow::Result<WebSocketResponseMessage> {
        let id = self.next_id;
        self.next_id += 1;
        let (sender, receiver) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, sender);
        let message = WebSocketMessage {
            r#type: Some(web_socket_message::Type::Request as i32),
            request: Some(WebSocketRequestMessage {
                verb: Some(verb.into()),
                path: Some(path.into()),
                body,
                headers: headers.iter().map(|header| (*header).to_owned()).collect(),
                id: Some(id),
            }),
            response: None,
        };
        self.outgoing
            .send(WsMessage::Binary(message.encode_to_vec().into()))?;
        Ok(tokio::time::timeout(TIMEOUT, receiver).await??)
    }

    /// Waits for the next request from the server and answers it with `status`.
    pub async fn next_push(&mut self, status: u32) -> anyhow::Result<Push> {
        let request = self.next_request(status).await?;
        match (request.verb(), request.path()) {
            ("PUT", "/api/v1/message") => {
                Ok(Push::Envelope(Box::new(Envelope::decode(request.body())?)))
            }
            ("PUT", "/api/v1/queue/empty") => Ok(Push::QueueEmpty),
            (verb, path) => bail!("unexpected request {verb} {path}"),
        }
    }

    /// Waits for the next request from the server, answers it with `status`
    /// and returns it.
    pub async fn next_request(&mut self, status: u32) -> anyhow::Result<WebSocketRequestMessage> {
        let request = tokio::time::timeout(TIMEOUT, self.requests.recv())
            .await?
            .context("socket closed")?;
        let response = WebSocketMessage {
            r#type: Some(web_socket_message::Type::Response as i32),
            request: None,
            response: Some(WebSocketResponseMessage {
                id: request.id,
                status: Some(status),
                message: Some("OK".into()),
                headers: vec![],
                body: None,
            }),
        };
        self.outgoing
            .send(WsMessage::Binary(response.encode_to_vec().into()))?;
        Ok(request)
    }

    /// Acknowledges pushes until the next envelope arrives, and returns it.
    pub async fn next_envelope(&mut self) -> anyhow::Result<Envelope> {
        loop {
            if let Push::Envelope(envelope) = self.next_push(200).await? {
                return Ok(*envelope);
            }
        }
    }

    /// Returns true if the server sends nothing within `wait`.
    pub async fn is_idle(&mut self, wait: Duration) -> bool {
        tokio::time::timeout(wait, self.requests.recv())
            .await
            .is_err()
    }

    /// Returns true if the server closes the socket within `wait`, without
    /// sending another request.
    pub async fn is_closed(&mut self, wait: Duration) -> bool {
        matches!(
            tokio::time::timeout(wait, self.requests.recv()).await,
            Ok(None)
        )
    }
}
