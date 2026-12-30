//! `GET /stt/stream`: a WebSocket that relays one utterance to the voice
//! service while the user is still talking, for providers configured with
//! `stt.streaming`. `/stt` remains the upload path and the client's fallback.
//!
//! The client sends `{"type":"start","csrf_token":…}` with an optional
//! `set_id` or `remote_session_id`, then binary 16 kHz mono PCM16 LE, then
//! `{"type":"finish"}`. The server answers with `delta` messages holding text
//! to append and ends with one `done` (the whole transcript) or `error`.
//! The credentials travel in the first message because browsers cannot set
//! WebSocket headers and a URL would put them in access logs.

use std::time::Duration;

use axum::{
    body::Body,
    extract::ws::{Message as ClientMessage, WebSocket, WebSocketUpgrade},
    http::{header, HeaderMap, Request, Response, StatusCode},
};
use chatbot_core::config::SttConfig;
use futures_util::{SinkExt, StreamExt};
use once_cell::sync::Lazy;
use reqwest::Client;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_tungstenite::{
    tungstenite::{
        handshake::{client::generate_key, derive_accept_key},
        protocol::{Role, WebSocketConfig},
        Message as VoiceMessage,
    },
    WebSocketStream,
};
use tracing::{error, warn};

use crate::http_error::{api_error, map_session_err, HttpError};
use crate::services::AppServices;

const MAX_MESSAGE_BYTES: usize = 256 * 1024;
const START_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest silence on both sockets, which also bounds the wait for `done`.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// A stream holds its set's content permit, so its lifetime is bounded.
const MAX_STREAM_DURATION: Duration = Duration::from_secs(10 * 60);

/// HTTP/1 only: the WebSocket upgrade does not exist in HTTP/2 form here.
static UPGRADE_CLIENT: Lazy<Client> = Lazy::new(|| {
    Client::builder()
        .http1_only()
        .connect_timeout(CONNECT_TIMEOUT)
        .build()
        .expect("stt stream client")
});

type VoiceSocket = WebSocketStream<reqwest::Upgraded>;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientCommand {
    Start {
        csrf_token: String,
        #[serde(default)]
        set_id: Option<String>,
        #[serde(default)]
        remote_session_id: Option<String>,
    },
    Finish,
}

pub async fn handle_stt_stream(
    ws: WebSocketUpgrade,
    request: Request<Body>,
) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let stt = services.config_source().stt();
    if !stt.streaming {
        return Err(api_error(StatusCode::NOT_FOUND, "streaming transcription is not enabled"));
    }
    let headers = request.headers().clone();
    Ok(ws
        .max_message_size(MAX_MESSAGE_BYTES)
        .max_frame_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |mut socket| async move {
            let relayed = tokio::time::timeout(
                MAX_STREAM_DURATION,
                run(&mut socket, services, headers, stt),
            )
            .await
            .unwrap_or_else(|_| Err("stream too long".to_owned()));
            if let Err(message) = relayed {
                let reply = json!({"type": "error", "error": message}).to_string();
                let _ = socket.send(ClientMessage::Text(reply.into())).await;
            }
            let _ = socket.send(ClientMessage::Close(None)).await;
        }))
}

/// Returns `Err` with the message to show the client.
async fn run(
    socket: &mut WebSocket,
    services: AppServices,
    headers: HeaderMap,
    stt: SttConfig,
) -> Result<(), String> {
    let first = tokio::time::timeout(START_TIMEOUT, socket.recv()).await;
    let Ok(Some(Ok(ClientMessage::Text(first)))) = first else {
        return Err("expected a start message".to_owned());
    };
    let Ok(ClientCommand::Start { csrf_token, set_id, remote_session_id }) =
        serde_json::from_str(&first)
    else {
        return Err("expected a start message".to_owned());
    };

    let cookie_header = crate::request_context::extract_cookie(&headers);
    let csrf_valid = services
        .identity()
        .validate_csrf_token(cookie_header.as_deref(), Some(&csrf_token))
        .map_err(|err| message_of(map_session_err(err, "stt::stream::csrf")))?;
    if !csrf_valid {
        return Err("Invalid or missing CSRF token".to_owned());
    }
    let set_id = conversation_id(set_id)?;
    let remote_session_id = conversation_id(remote_session_id)?;
    let (_session, _permit) = crate::stt::authorize(
        &services,
        &headers,
        cookie_header.as_deref(),
        set_id.as_deref(),
        remote_session_id.as_deref(),
    )
    .await
    .map_err(message_of)?;

    let voice = tokio::time::timeout(CONNECT_TIMEOUT, connect_voice(&stt))
        .await
        .unwrap_or_else(|_| Err("timed out".to_owned()))
        .map_err(|err| {
            error!(%err, "failed to open the STT stream");
            "STT backend provider unreachable".to_owned()
        })?;
    relay(socket, voice).await
}

fn conversation_id(raw: Option<String>) -> Result<Option<String>, String> {
    let Some(raw) = raw else { return Ok(None) };
    if raw.len() > 512 {
        return Err("conversation id too large".to_owned());
    }
    let trimmed = raw.trim();
    Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
}

fn message_of((_, body): HttpError) -> String {
    body.0
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("request refused")
        .to_owned()
}

async fn connect_voice(stt: &SttConfig) -> Result<VoiceSocket, String> {
    let url = format!("{}/audio/transcriptions/stream", stt.base_url.trim_end_matches('/'));
    let key = generate_key();
    let mut request = UPGRADE_CLIENT
        .get(&url)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, &key);
    if let Some(key) = stt.api_key.as_deref().filter(|key| !key.trim().is_empty()) {
        request = request.bearer_auth(key);
    }
    let response = request.send().await.map_err(|err| err.to_string())?;
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Err(format!("handshake refused with {}", response.status()));
    }
    let accept = response.headers().get(header::SEC_WEBSOCKET_ACCEPT);
    if accept.map(|value| value.as_bytes()) != Some(derive_accept_key(key.as_bytes()).as_bytes()) {
        return Err("invalid handshake response".to_owned());
    }
    let upgraded = response.upgrade().await.map_err(|err| err.to_string())?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_MESSAGE_BYTES));
    Ok(WebSocketStream::from_raw_socket(upgraded, Role::Client, Some(config)).await)
}

async fn relay(client: &mut WebSocket, mut voice: VoiceSocket) -> Result<(), String> {
    let backend_failed = || "STT backend provider error".to_owned();
    let mut audio_bytes = 0usize;
    let mut finished = false;
    loop {
        tokio::select! {
            message = client.recv() => match message {
                Some(Ok(ClientMessage::Binary(audio))) => {
                    if finished {
                        return Err("audio after finish".to_owned());
                    }
                    audio_bytes += audio.len();
                    if audio_bytes > crate::stt::MAX_AUDIO_BYTES {
                        return Err("audio too large".to_owned());
                    }
                    voice.send(VoiceMessage::Binary(audio)).await.map_err(|_| backend_failed())?;
                }
                Some(Ok(ClientMessage::Text(text))) => {
                    if finished || !matches!(serde_json::from_str(&text), Ok(ClientCommand::Finish)) {
                        return Err("unexpected message".to_owned());
                    }
                    finished = true;
                    let finish = json!({"type": "finish"}).to_string();
                    voice.send(VoiceMessage::Text(finish.into())).await.map_err(|_| backend_failed())?;
                }
                Some(Ok(ClientMessage::Ping(_) | ClientMessage::Pong(_))) => {}
                // The client discarded the utterance; dropping the voice
                // socket stops the transcription.
                Some(Ok(ClientMessage::Close(_)) | Err(_)) | None => return Ok(()),
            },
            message = voice.next() => match message {
                Some(Ok(VoiceMessage::Text(text))) => {
                    let event: Value = serde_json::from_str(&text).map_err(|_| backend_failed())?;
                    let kind = event.get("type").and_then(Value::as_str);
                    let (Some(kind @ ("delta" | "done")), Some(text)) =
                        (kind, event.get("text").and_then(Value::as_str))
                    else {
                        warn!(kind, "STT stream failed in the backend");
                        return Err(backend_failed());
                    };
                    let reply = json!({"type": kind, "text": text}).to_string();
                    if client.send(ClientMessage::Text(reply.into())).await.is_err() || kind == "done" {
                        return Ok(());
                    }
                }
                Some(Ok(VoiceMessage::Ping(_) | VoiceMessage::Pong(_))) => {}
                other => {
                    warn!(closed = other.is_none(), "STT stream ended without a transcript");
                    return Err(backend_failed());
                }
            },
            () = tokio::time::sleep(IDLE_TIMEOUT) => return Err("stream idle".to_owned()),
        }
    }
}
