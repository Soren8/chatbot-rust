//! OpenCode remote control: pairing, device tokens, the socket relay and
//! the plain-text prompt stream (see `docs/opencode-remote.md`).
//!
//! One [`RemoteRegistry`] (owned per router, held in `AppServices` like
//! [`crate::generations::GenerationRegistry`]) owns the pairing codes, the
//! `remember = false` tokens and the live sockets. Durable
//! `remember = true` devices live in
//! [`chatbot_core::remote_devices::DeviceStore`] under
//! `{host_data_dir}/remote_devices.redb`. Every lookup is owner-scoped:
//! another user's id is indistinguishable from a missing one (404).
//!
//! Socket lifecycle: `GET /remote/ws` authenticates the bearer token
//! *before* the upgrade (invalid → 401). The first frame must be `hello`;
//! it fixes the server session id's metadata. A new socket for the same
//! device replaces the old one. The server pings every 20 s and closes a
//! socket silent for 60 s (either peer's ping counts as liveness via
//! axum's automatic pong). Revoking a device closes its socket with code
//! 4401. When a `remember = false` socket closes, its token is deleted.
//!
//! Prompt relay: `POST /remote/sessions/{id}/prompt` claims the session's
//! single in-flight slot (409 otherwise), forwards
//! `{"type":"prompt","id":P,"text":X}` and streams the reply frames back
//! as legacy plain text (`<think>` wrapping, `› <title>` tool lines, a
//! permission line) until `done`/`error`/socket close. Dropping the HTTP
//! stream never aborts OpenCode — only the abort route does. OpenCode text
//! is neutralised so it cannot forge the stream decoder's control markers
//! (`[ConsoleError]`, `[BEGIN FINAL RESPONSE]`, `<think>`/`</think>`,
//! `[Error]`) in the visible channel.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    extract::{ws::{Message, WebSocket, WebSocketUpgrade}, Path},
    http::{header, Request, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    Json,
};
use bytes::Bytes;
use chatbot_core::{
    config::PrivacyLevel,
    config::destination_is_eligible,
    remote_devices::{self, DeviceRecord, DeviceStore},
};
use futures_util::{SinkExt, StreamExt};
use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{debug, warn};

use crate::{
    http_error::{api_error, api_error_json, map_body_read_err, map_response_build_err, map_session_err, HttpError},
    request_context::{extract_cookie, extract_csrf, get_ip, DataRequestContext},
    services::AppServices,
};

const PAIR_TTL: Duration = Duration::from_secs(5 * 60);
const MAX_OUTSTANDING_CODES_PER_USER: usize = 5;
const MAX_FRAME_BYTES: usize = 1024 * 1024;
const SOCKET_QUEUE: usize = 64;
const PROMPT_QUEUE: usize = 256;
const MAX_PROMPT_TEXT: usize = 64 * 1024;
const HISTORY_LIMIT: u32 = 50;
const HISTORY_TIMEOUT: Duration = Duration::from_secs(10);
const EVENTS_QUEUE: usize = 64;
const EVENTS_KEEPALIVE: Duration = Duration::from_secs(20);
/// Minimum gap between `changed` events for text of an unread reply.
const UNREAD_REPLY_INTERVAL: Duration = Duration::from_millis(500);
const PING_INTERVAL: Duration = Duration::from_secs(20);
const SILENCE_LIMIT: Duration = Duration::from_secs(60);
const CLAIM_PER_IP_LIMIT: u32 = 10;
const CLAIM_GLOBAL_LIMIT: u32 = 300;
/// Unambiguous alphabet (no 0/O, 1/I/L): 31 symbols.
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

fn now() -> Instant {
    Instant::now()
}

fn gen_id(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Neutralise control markers the client's stream decoder parses
/// specially, so OpenCode text can never inject them into the *visible*
/// channel: `[ConsoleError]`/`[/ConsoleError]` (hidden console detail),
/// `[BEGIN FINAL RESPONSE]` (think close), literal `<think>`/`</think>`
/// (visible-channel channel switch), and a leading `[Error]` marker
/// (error styling). A zero-width space after the leading `[` (or `<`)
/// keeps the text readable. The server's own `<think>` wrapping is added
/// around thinking-channel text *after* neutralisation.
pub fn neutralise(text: &str) -> String {
    let mut out = text.replace("[ConsoleError]", "[ ConsoleError]")
        .replace("[/ConsoleError]", "[ /ConsoleError]")
        .replace("[BEGIN FINAL RESPONSE]", "[ BEGIN FINAL RESPONSE]");
    // `<think>` inside visible text would flip the client into thinking
    // mode; break every occurrence. Thinking-channel text gets the same
    // treatment before the server adds its own wrapper tags.
    out = out.replace("<think>", "<\u{200b}think>").replace("</think>", "</\u{200b}think>");
    if out.starts_with("[Error]") {
        out = format!("[ Error]{}", &out["[Error]".len()..]);
    }
    out
}

fn err(status: StatusCode, message: &str) -> HttpError {
    api_error(status, message.to_string())
}

fn not_found() -> HttpError {
    err(StatusCode::NOT_FOUND, "not found")
}

// ---------------------------------------------------------------------------
// Registry state
// ---------------------------------------------------------------------------

struct PairCode {
    user: String,
    expires: Instant,
}

struct PromptSlot {
    id: String,
    tx: mpsc::Sender<String>,
    /// Last `changed` sent for text nobody read from the reply stream.
    announced: Option<Instant>,
}

struct LiveSession {
    id: String,
    device_id: String,
    device_name: String,
    owner: String,
    /// OpenCode side metadata from `hello`/`session` frames.
    opencode_session_id: Option<String>,
    title: String,
    directory: String,
    host: String,
    version: String,
    busy_prompt: Option<String>,
    /// Socket writer: frames from HTTP handlers to the socket task.
    out: mpsc::Sender<String>,
    /// Fan-out for this session's SSE stream (`session`/`changed` events);
    /// dropping the sender when the socket ends ends every stream.
    events: broadcast::Sender<SseMsg>,
    /// Closes the socket task (revoke / replacement).
    closer: oneshot::Sender<CloseRequest>,
}

/// One fan-out message for `GET /remote/sessions/{id}/events`.
#[derive(Debug, Clone)]
enum SseMsg {
    Session {
        session_id: Option<String>,
        title: String,
        directory: String,
    },
    Changed {
        session_id: Option<String>,
    },
}

#[derive(Debug, Clone, Copy)]
struct CloseRequest {
    code: u16,
    reason: &'static str,
}

struct State {
    /// normalized code (no hyphen, upper-case) -> owner + expiry
    codes: HashMap<String, PairCode>,
    /// token hash -> record, `remember = false` only
    ephemeral: HashMap<String, DeviceRecord>,
    /// server session id -> live socket
    sessions: HashMap<String, LiveSession>,
    /// server prompt id -> reply channel (owned by the prompt HTTP stream)
    prompts: HashMap<String, PromptSlot>,
    /// history request id -> reply channel
    histories: HashMap<String, oneshot::Sender<(Option<String>, Vec<Value>)>>,
    /// device id -> server session id (one live socket per device)
    by_device: HashMap<String, String>,
}

/// Shared remote-control state for one router. Cloned into `AppServices`;
/// the durable store is opened per operation (like user/remember stores).
#[derive(Clone)]
pub struct RemoteRegistry {
    inner: Arc<RemoteInner>,
}

struct RemoteInner {
    state: Mutex<State>,
    /// Host data dir for the durable device store; `None` resolves the
    /// live global config per operation (production compatibility path).
    root: Option<std::path::PathBuf>,
    /// The one durable store for this registry, opened lazily and shared:
    /// redb refuses a second open of the same file while a handle is alive,
    /// so per-operation opens race under concurrency.
    store: std::sync::OnceLock<Result<Arc<DeviceStore>, String>>,
}

impl Default for RemoteRegistry {
    fn default() -> Self {
        Self::new(None)
    }
}

impl RemoteRegistry {
    pub fn new(root: Option<std::path::PathBuf>) -> Self {
        Self {
            inner: Arc::new(RemoteInner {
                state: Mutex::new(State {
                    codes: HashMap::new(),
                    ephemeral: HashMap::new(),
                    sessions: HashMap::new(),
                    prompts: HashMap::new(),
                    histories: HashMap::new(),
                    by_device: HashMap::new(),
                }),
                root,
                store: std::sync::OnceLock::new(),
            }),
        }
    }

    /// Registry rooted at an explicit data dir (owned tests).
    pub fn with_root(root: std::path::PathBuf) -> Self {
        Self::new(Some(root))
    }

    /// True when `owner` holds the live remote session `session_id`. Voice
    /// requests from the remote view bind it to authorize at its
    /// `non_private` destination level.
    pub fn owns_session(&self, owner: &str, session_id: &str) -> bool {
        self.lock().sessions.get(session_id).is_some_and(|session| session.owner == owner)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn data_root() -> std::path::PathBuf {
        chatbot_core::config::app_config().host_data_dir.clone()
    }

    fn store(&self) -> Result<Arc<DeviceStore>, HttpError> {
        let opened = self.inner.store.get_or_init(|| {
            let root = self.inner.root.clone().unwrap_or_else(Self::data_root);
            DeviceStore::open(&root)
                .map(Arc::new)
                .map_err(|e| e.to_string())
        });
        opened.clone().map_err(|e| {
            warn!(error = %e, "remote device store open failed");
            err(StatusCode::INTERNAL_SERVER_ERROR, "remote device store unavailable")
        })
    }

    fn sweep_codes(&self, st: &mut State) {
        let t = now();
        st.codes.retain(|_, c| c.expires > t);
    }

    /// Create a pairing code for `user`; `None` when the per-user cap is hit.
    fn create_code(&self, user: &str) -> Option<String> {
        let mut st = self.lock();
        self.sweep_codes(&mut st);
        let outstanding = st.codes.values().filter(|c| c.user == user).count();
        if outstanding >= MAX_OUTSTANDING_CODES_PER_USER {
            return None;
        }
        let mut rng = rand::rng();
        let code: String = (0..8)
            .map(|_| CODE_ALPHABET[rng.random_range(0..CODE_ALPHABET.len())] as char)
            .collect();
        st.codes.insert(
            code.clone(),
            PairCode {
                user: user.to_string(),
                expires: now() + PAIR_TTL,
            },
        );
        Some(format!("{}-{}", &code[..4], &code[4..]))
    }

    /// Consume a code (single use). Returns the owning user.
    fn claim_code(&self, presented: &str) -> Option<String> {
        let normalized: String = presented
            .chars()
            .filter(|c| *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let mut st = self.lock();
        self.sweep_codes(&mut st);
        let entry = st.codes.remove(&normalized)?;
        if entry.expires <= now() {
            return None;
        }
        Some(entry.user)
    }

    fn insert_ephemeral(&self, record: DeviceRecord) {
        self.lock()
            .ephemeral
            .insert(record.token_hash.clone(), record);
    }

    /// Resolve a bearer token to its device record (ephemeral first, then
    /// the durable store).
    fn resolve_token(&self, token: &str) -> Option<DeviceRecord> {
        let hash = remote_devices::hash_token(token);
        if let Some(rec) = self.lock().ephemeral.get(&hash) {
            return Some(rec.clone());
        }
        self.store().ok()?.by_token_hash(&hash).ok().flatten()
    }

    /// Delete a device everywhere (ephemeral map + durable store) and close
    /// its live socket with 4401. `true` when the device existed for `owner`.
    fn revoke_device(&self, owner: &str, device_id: &str) -> bool {
        let mut existed = false;
        let mut closer = None;
        let mut prompt_tx = None;
        {
            let mut st = self.lock();
            if let Some(session_id) = st.by_device.remove(device_id) {
                if let Some(session) = st.sessions.remove(&session_id) {
                    if session.owner == owner {
                        existed = true;
                        closer = Some(session.closer);
                        if let Some(prompt_id) = &session.busy_prompt {
                            if let Some(slot) = st.prompts.remove(prompt_id) {
                                prompt_tx = Some(slot.tx);
                            }
                        }
                    } else {
                        // Foreign socket under this device id: restore.
                        st.by_device.insert(device_id.to_string(), session_id);
                        st.sessions.insert(session.id.clone(), session);
                        return false;
                    }
                }
            }
            let ephemeral_keys: Vec<String> = st
                .ephemeral
                .iter()
                .filter(|(_, r)| r.device_id == device_id && r.owner == owner)
                .map(|(k, _)| k.clone())
                .collect();
            if !ephemeral_keys.is_empty() {
                existed = true;
            }
            for key in ephemeral_keys {
                st.ephemeral.remove(&key);
            }
        }
        if let Some(store) = self.store().ok() {
            // Ownership was verified by the handler via device_owned_by.
            if let Ok(true) = store.delete(device_id) {
                existed = true;
            }
        }
        if let Some(tx) = prompt_tx {
            let _ = tx.try_send("".to_string());
        }
        if let Some(c) = closer {
            let _ = c.send(CloseRequest {
                code: 4401,
                reason: "revoked",
            });
        }
        existed
    }

    /// All devices for `owner`: durable records plus live ephemeral ones.
    fn list_devices(&self, owner: &str) -> Vec<DeviceRecord> {
        let mut out = Vec::new();
        if let Ok(store) = self.store() {
            if let Ok(records) = store.list_for_owner(owner) {
                out.extend(records);
            }
        }
        let st = self.lock();
        let mut ephemeral: Vec<DeviceRecord> = st
            .ephemeral
            .values()
            .filter(|r| r.owner == owner)
            .cloned()
            .collect();
        ephemeral.sort_by_key(|r| r.created_at_secs);
        out.extend(ephemeral);
        out
    }

    /// Whether `device_id` belongs to `owner` (either store).
    fn device_owned_by(&self, owner: &str, device_id: &str) -> bool {
        if let Ok(store) = self.store() {
            if let Ok(records) = store.list_for_owner(owner) {
                if records.iter().any(|r| r.device_id == device_id) {
                    return true;
                }
            }
        }
        self.lock()
            .ephemeral
            .values()
            .any(|r| r.device_id == device_id && r.owner == owner)
    }
}

#[derive(Serialize)]
struct SessionSummary {
    id: String,
    opencode_session_id: Option<String>,
    title: String,
    directory: String,
    host: String,
    device_name: String,
    busy: bool,
}

// ---------------------------------------------------------------------------
// Auth helpers
// ---------------------------------------------------------------------------

struct AuthedUser {
    username: String,
    key: chatbot_core::enc_key::EncryptionKey,
}

/// Shared authed pipeline for browser routes: CSRF first (identical error
/// to every other mutating route), then session + enc-key validation.
/// Guests (no verifier / no key) get 401 from `require_authenticated`.
fn browser_user(
    headers: &axum::http::HeaderMap,
    identity: &crate::identity::RequestIdentity,
    chat: &chatbot_core::session::ChatService,
    context: &'static str,
) -> Result<AuthedUser, HttpError> {
    let cookie = extract_cookie(headers);
    let valid = identity
        .validate_csrf_token(cookie.as_deref(), extract_csrf(headers))
        .map_err(|e| map_session_err(e, context))?;
    if !valid {
        return Err(err(StatusCode::UNAUTHORIZED, "Invalid or missing CSRF token"));
    }
    let ctx = DataRequestContext::resolve(identity, headers, cookie.as_deref(), context)?;
    let verified = ctx.require_authenticated(chat)?;
    Ok(AuthedUser {
        username: verified.username().to_string(),
        key: verified.key().clone(),
    })
}

/// Read routes (GET devices/sessions/history) skip CSRF but still require
/// the authenticated session + enc-key pair.
fn browser_user_readonly(
    headers: &axum::http::HeaderMap,
    identity: &crate::identity::RequestIdentity,
    chat: &chatbot_core::session::ChatService,
    context: &'static str,
) -> Result<AuthedUser, HttpError> {
    let cookie = extract_cookie(headers);
    let ctx = DataRequestContext::resolve(identity, headers, cookie.as_deref(), context)?;
    let verified = ctx.require_authenticated(chat)?;
    Ok(AuthedUser {
        username: verified.username().to_string(),
        key: verified.key().clone(),
    })
}

fn bearer(headers: &axum::http::HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = value.strip_prefix("Bearer ")?.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

// ---------------------------------------------------------------------------
// Pairing handlers
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ClaimRequest {
    code: String,
    #[serde(default)]
    device_name: Option<String>,
    #[serde(default)]
    remember: Option<bool>,
}

pub async fn handle_pair(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, _body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let identity = services.identity().clone();
    let user = browser_user(&parts.headers, &identity, services.chat(), "remote::pair")?;
    let registry = services.remote();
    let Some(code) = registry.create_code(&user.username) else {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many outstanding pairing codes; wait for one to expire",
        ));
    };
    let body = serde_json::to_vec(&json!({"code": code, "expires_in": 300}))
        .map_err(|e| crate::http_error::api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .map_err(|e| map_response_build_err(e, "remote::pair"))
}

pub async fn handle_claim(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let registry = services.remote();

    // Rate limit per IP (and a loose global ceiling) reusing the router's
    // limiter with its own budget.
    let ip_key = format!("ip:{}", get_ip(&parts.headers, &parts.extensions));
    services
        .check_rate_limit(&format!("remote-claim:{ip_key}"), CLAIM_PER_IP_LIMIT, CLAIM_GLOBAL_LIMIT)
        .map_err(|ex| {
            let mut e = err(StatusCode::TOO_MANY_REQUESTS, "Too many pairing attempts");
            e.1.0["retry_after"] = json!(ex.retry_after_secs);
            e
        })?;

    let bytes = axum::body::to_bytes(body, 64 * 1024)
        .await
        .map_err(|e| map_body_read_err(e, "remote::claim"))?;
    let payload: ClaimRequest = serde_json::from_slice(&bytes)
        .map_err(|_| err(StatusCode::BAD_REQUEST, "invalid claim body"))?;

    let Some(owner) = registry.claim_code(&payload.code) else {
        return Err(err(StatusCode::UNAUTHORIZED, "invalid or expired pairing code"));
    };
    let remember = payload.remember.unwrap_or(false);
    let (token, record) = remote_devices::mint(
        &owner,
        payload.device_name.as_deref().unwrap_or("OpenCode"),
        remember,
    );
    if remember {
        registry
            .store()
            .and_then(|s| s.insert(&record).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string())))
            .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "device store unavailable"))?;
    } else {
        registry.insert_ephemeral(record.clone());
    }
    let body = serde_json::to_vec(&json!({"token": token, "device_id": record.device_id}))
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .map_err(|e| map_response_build_err(e, "remote::claim"))
}

pub async fn handle_token(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, _body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let Some(token) = bearer(&parts.headers) else {
        return Err(err(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    if services.remote().resolve_token(&token).is_some() {
        Ok(Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .map_err(|e| map_response_build_err(e, "remote::token"))?)
    } else {
        Err(err(StatusCode::UNAUTHORIZED, "unauthorized"))
    }
}

// ---------------------------------------------------------------------------
// Device handlers
// ---------------------------------------------------------------------------

pub async fn handle_list_devices(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, _body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let identity = services.identity().clone();
    let user = browser_user_readonly(&parts.headers, &identity, services.chat(), "remote::devices")?;
    let devices = services.remote().list_devices(&user.username);
    let list: Vec<Value> = devices
        .iter()
        .map(|d| {
            json!({
                "id": d.device_id,
                "device_name": d.device_name,
                "created_at": d.created_at_secs,
                "remember": d.remember,
            })
        })
        .collect();
    let body = serde_json::to_vec(&json!({"devices": list}))
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .map_err(|e| map_response_build_err(e, "remote::devices"))
}

pub async fn handle_delete_device(
    Path(device_id): Path<String>,
    request: Request<Body>,
) -> Result<Response<Body>, HttpError> {
    let (parts, _body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let identity = services.identity().clone();
    let user = browser_user(&parts.headers, &identity, services.chat(), "remote::delete_device")?;
    let registry = services.remote();
    if !registry.device_owned_by(&user.username, &device_id) {
        return Err(not_found());
    }
    registry.revoke_device(&user.username, &device_id);
    Ok(Response::builder()
        .status(StatusCode::NO_CONTENT)
        .body(Body::empty())
        .map_err(|e| map_response_build_err(e, "remote::delete_device"))?)
}

// ---------------------------------------------------------------------------
// Session list / prompt / abort / history
// ---------------------------------------------------------------------------

fn session_summary(session: &LiveSession) -> Value {
    json!({
        "id": session.id,
        "opencode_session_id": session.opencode_session_id,
        "title": session.title,
        "directory": session.directory,
        "host": session.host,
        "device_name": session.device_name,
        "busy": session.busy_prompt.is_some(),
    })
}

pub async fn handle_list_sessions(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, _body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let identity = services.identity().clone();
    let user = browser_user_readonly(&parts.headers, &identity, services.chat(), "remote::sessions")?;
    let registry = services.remote();
    let sessions: Vec<Value> = {
        let st = registry.lock();
        st.sessions
            .values()
            .filter(|s| s.owner == user.username)
            .map(session_summary)
            .collect()
    };
    let body = serde_json::to_vec(&json!({"sessions": sessions}))
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .map_err(|e| map_response_build_err(e, "remote::sessions"))
}

/// Privacy gate: remote sessions are a `non_private` destination. When the
/// request carries `set_id`, the set's policy must admit it; guests and
/// set-less requests skip (guests cannot pair anyway, and the client still
/// applies its own picker gate). Wrong/unreadable sets fail closed with
/// the chat `privacy_restricted`/`not_found` shapes.
fn check_remote_privacy(
    user: &AuthedUser,
    chat: &chatbot_core::session::ChatService,
    set_id: Option<&str>,
) -> Result<(), HttpError> {
    let Some(set_id) = set_id else {
        return Ok(());
    };
    let parsed = chatbot_core::history::SetId::parse(set_id).map_err(|_| not_found())?;
    let history = chat.history().map_err(|_| not_found())?;
    let level = history
        .privacy_level(&user.username, parsed, &user.key)
        .map_err(|_| not_found())?;
    if !destination_is_eligible(level, PrivacyLevel::NonPrivate) {
        return Err(api_error_json(
            StatusCode::FORBIDDEN,
            json!({"error":"privacy_restricted","destination":"remote_session"}),
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
struct PromptRequest {
    message: String,
    #[serde(default)]
    set_id: Option<String>,
}

#[derive(Deserialize)]
struct AbortRequest {
    #[serde(default)]
    set_id: Option<String>,
}

pub async fn handle_prompt(
    Path(session_id): Path<String>,
    request: Request<Body>,
) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let identity = services.identity().clone();
    let user = browser_user(&parts.headers, &identity, services.chat(), "remote::prompt")?;

    let bytes = axum::body::to_bytes(body, MAX_PROMPT_TEXT + 64 * 1024)
        .await
        .map_err(|e| map_body_read_err(e, "remote::prompt"))?;
    let payload: PromptRequest = serde_json::from_slice(&bytes)
        .map_err(|_| err(StatusCode::BAD_REQUEST, "invalid prompt body"))?;
    if payload.message.trim().is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "message must not be empty"));
    }
    check_remote_privacy(&user, services.chat(), payload.set_id.as_deref())?;

    let registry = services.remote();
    let prompt_id = gen_id(16);
    let (reply_tx, reply_rx) = mpsc::channel::<String>(PROMPT_QUEUE);
    let out = {
        let mut st = registry.lock();
        let out = {
            let session = st.sessions.get_mut(&session_id).ok_or_else(not_found)?;
            if session.owner != user.username {
                return Err(not_found());
            }
            if session.busy_prompt.is_some() {
                return Err(err(
                    StatusCode::CONFLICT,
                    "a prompt is already in flight for this session",
                ));
            }
            session.busy_prompt = Some(prompt_id.clone());
            session.out.clone()
        };
        st.prompts.insert(
            prompt_id.clone(),
            PromptSlot {
                id: prompt_id.clone(),
                tx: reply_tx,
                announced: None,
            },
        );
        out
    };
    let frame = json!({"type":"prompt","id":prompt_id,"text":payload.message}).to_string();
    if out.try_send(frame).is_err() {
        let mut st = registry.lock();
        st.prompts.remove(&prompt_id);
        if let Some(s) = st.sessions.get_mut(&session_id) {
            if s.busy_prompt.as_deref() == Some(prompt_id.as_str()) {
                s.busy_prompt = None;
            }
        }
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "remote session unavailable"));
    }

    // Stream until done/error/socket close. Dropping this stream (client
    // disconnect) frees the slot but never aborts OpenCode.
    let registry2 = registry.clone();
    let session_id2 = session_id.clone();
    let prompt_id2 = prompt_id.clone();
    let stream = async_stream::stream! {
        let mut rx = reply_rx;
        while let Some(text) = rx.recv().await {
            if text.is_empty() {
                break;
            }
            yield Ok::<Bytes, std::convert::Infallible>(Bytes::from(text));
        }
        // End of stream: free the in-flight slot.
        let mut st = registry2.lock();
        st.prompts.remove(&prompt_id2);
        if let Some(s) = st.sessions.get_mut(&session_id2) {
            if s.busy_prompt.as_deref() == Some(prompt_id2.as_str()) {
                s.busy_prompt = None;
            }
        }
    };
    let body = Body::from_stream(stream.map(|item| item.map_err(|e| std::io::Error::other(format!("{e}")))));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("X-Accel-Buffering", "no")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(body)
        .map_err(|e| map_response_build_err(e, "remote::prompt"))
}

pub async fn handle_abort(
    Path(session_id): Path<String>,
    request: Request<Body>,
) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let identity = services.identity().clone();
    let user = browser_user(&parts.headers, &identity, services.chat(), "remote::abort")?;
    let _bytes = axum::body::to_bytes(body, 64 * 1024).await;
    let registry = services.remote();
    let (busy_id, out) = {
        let st = registry.lock();
        let session = st.sessions.get(&session_id).ok_or_else(not_found)?;
        if session.owner != user.username {
            return Err(not_found());
        }
        (session.busy_prompt.clone().unwrap_or_default(), session.out.clone())
    };
    let frame = json!({"type":"abort","id":busy_id}).to_string();
    let _ = out.try_send(frame);
    Ok(Response::builder()
        .status(StatusCode::NO_CONTENT)
        .body(Body::empty())
        .map_err(|e| map_response_build_err(e, "remote::abort"))?)
}

pub async fn handle_new(
    Path(session_id): Path<String>,
    request: Request<Body>,
) -> Result<Response<Body>, HttpError> {
    let (parts, _body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let identity = services.identity().clone();
    let user = browser_user(&parts.headers, &identity, services.chat(), "remote::new")?;
    let registry = services.remote();
    let out = {
        let st = registry.lock();
        let session = st.sessions.get(&session_id).ok_or_else(not_found)?;
        if session.owner != user.username {
            return Err(not_found());
        }
        session.out.clone()
    };
    if out.try_send(json!({"type":"new_session"}).to_string()).is_err() {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "remote session unavailable"));
    }
    Ok(Response::builder()
        .status(StatusCode::ACCEPTED)
        .body(Body::empty())
        .map_err(|e| map_response_build_err(e, "remote::new"))?)
}

pub async fn handle_events(
    Path(session_id): Path<String>,
    request: Request<Body>,
) -> Result<Response<Body>, HttpError> {
    let (parts, _body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let identity = services.identity().clone();
    let user = browser_user_readonly(&parts.headers, &identity, services.chat(), "remote::events")?;
    let registry = services.remote();
    let (mut rx, initial) = {
        let st = registry.lock();
        let session = st.sessions.get(&session_id).ok_or_else(not_found)?;
        if session.owner != user.username {
            return Err(not_found());
        }
        (
            session.events.subscribe(),
            SseMsg::Session {
                session_id: session.opencode_session_id.clone(),
                title: session.title.clone(),
                directory: session.directory.clone(),
            },
        )
    };
    let stream = async_stream::stream! {
        yield Ok::<Event, std::convert::Infallible>(sse_event(&initial));
        loop {
            match rx.recv().await {
                Ok(msg) => yield Ok(sse_event(&msg)),
                // A lagged receiver just needs a reload signal.
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    yield Ok(sse_event(&SseMsg::Changed { session_id: None }));
                }
                Err(broadcast::error::RecvError::Closed) => {
                    yield Ok(sse_event_closed());
                    break;
                }
            }
        }
    };
    let mut response = Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(EVENTS_KEEPALIVE).text("keep-alive"))
        .into_response();
    response.headers_mut().insert("X-Accel-Buffering", header::HeaderValue::from_static("no"));
    response.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-cache"));
    Ok(response.map(Body::new))
}

fn sse_event(msg: &SseMsg) -> Event {
    match msg {
        SseMsg::Session { session_id, title, directory } => Event::default()
            .event("session")
            .json_data(json!({
                "session_id": session_id,
                "title": title,
                "directory": directory,
            }))
            .unwrap_or_else(|_| Event::default().event("session").data("{}")),
        SseMsg::Changed { session_id } => Event::default()
            .event("changed")
            .json_data(json!({"session_id": session_id}))
            .unwrap_or_else(|_| Event::default().event("changed").data("{}")),
    }
}

fn sse_event_closed() -> Event {
    Event::default().event("closed").data("{}")
}

pub async fn handle_history(
    Path(session_id): Path<String>,
    request: Request<Body>,
) -> Result<Response<Body>, HttpError> {
    let (parts, _body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let identity = services.identity().clone();
    let user = browser_user_readonly(&parts.headers, &identity, services.chat(), "remote::history")?;
    let registry = services.remote();
    let query_id = gen_id(16);
    let (tx, rx) = oneshot::channel::<(Option<String>, Vec<Value>)>();
    let out = {
        let mut st = registry.lock();
        let out = {
            let session = st.sessions.get(&session_id).ok_or_else(not_found)?;
            if session.owner != user.username {
                return Err(not_found());
            }
            session.out.clone()
        };
        st.histories.insert(query_id.clone(), tx);
        out
    };
    let frame = json!({"type":"history","id":query_id,"limit":HISTORY_LIMIT}).to_string();
    if out.try_send(frame).is_err() {
        registry.lock().histories.remove(&query_id);
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "remote session unavailable"));
    }
    match tokio::time::timeout(HISTORY_TIMEOUT, rx).await {
        Ok(Ok((history_session_id, messages))) => {
            let body = serde_json::to_vec(&json!({"session_id": history_session_id, "messages": messages}))
                .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .map_err(|e| map_response_build_err(e, "remote::history"))
        }
        _ => {
            registry.lock().histories.remove(&query_id);
            Err(err(StatusCode::GATEWAY_TIMEOUT, "remote session did not answer"))
        }
    }
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

pub async fn handle_ws(
    ws: WebSocketUpgrade,
    request: Request<Body>,
) -> Result<Response, HttpError> {
    let (parts, _body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let registry = services.remote();
    let Some(token) = bearer(&parts.headers) else {
        return Err(err(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    let Some(record) = registry.resolve_token(&token) else {
        return Err(err(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    let socket = ws.max_message_size(MAX_FRAME_BYTES).max_frame_size(MAX_FRAME_BYTES);
    Ok(socket.on_upgrade(move |socket| handle_socket(socket, registry, record)))
}

async fn handle_socket(socket: WebSocket, registry: RemoteRegistry, record: DeviceRecord) {
    let (mut sender, mut receiver) = socket.split();
    let (out_tx, mut out_rx) = mpsc::channel::<String>(SOCKET_QUEUE);
    let (events_tx, _events_rx) = broadcast::channel::<SseMsg>(EVENTS_QUEUE);
    let (close_tx, mut close_rx) = oneshot::channel::<CloseRequest>();
    let session_id = gen_id(16);

    // Replace any live socket for this device.
    {
        let mut st = registry.lock();
        if let Some(old_id) = st.by_device.remove(&record.device_id) {
            if let Some(old) = st.sessions.remove(&old_id) {
                let _ = old.closer.send(CloseRequest {
                    code: 1000,
                    reason: "replaced",
                });
            }
        }
        st.sessions.insert(
            session_id.clone(),
            LiveSession {
                id: session_id.clone(),
                device_id: record.device_id.clone(),
                device_name: record.device_name.clone(),
                owner: record.owner.clone(),
                opencode_session_id: None,
                title: String::new(),
                directory: String::new(),
                host: String::new(),
                version: String::new(),
                busy_prompt: None,
                out: out_tx.clone(),
                events: events_tx.clone(),
                closer: close_tx,
            },
        );
        st.by_device.insert(record.device_id.clone(), session_id.clone());
    }

    let mut last_seen = Instant::now();
    let mut ping_tick = tokio::time::interval(PING_INTERVAL);
    ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut close_code: u16 = 1000;
    let mut close_reason = "normal closure";

    loop {
        tokio::select! {
            biased;
            _ = &mut close_rx => {
                close_code = 4401;
                close_reason = "revoked";
                break;
            }
            frame = out_rx.recv() => {
                let Some(text) = frame else { break };
                if sender.send(Message::Text(text.into())).await.is_err() { break; }
            }
            _ = ping_tick.tick() => {
                if last_seen.elapsed() > SILENCE_LIMIT {
                    close_code = 1001;
                    close_reason = "timeout";
                    break;
                }
                if sender.send(Message::Ping(Bytes::new())).await.is_err() { break; }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        last_seen = Instant::now();
                        if text.len() > MAX_FRAME_BYTES { break; }
                        apply_incoming(&registry, &session_id, &text);
                    }
                    Some(Ok(Message::Ping(_))) => { last_seen = Instant::now(); }
                    Some(Ok(Message::Pong(_))) => { last_seen = Instant::now(); }
                    Some(Ok(Message::Binary(_))) => { last_seen = Instant::now(); }
                    Some(Ok(Message::Close(_))) => break,
                    Some(Err(_)) => break,
                    None => break,
                }
            }
        }
    }

    let _ = sender
        .send(Message::Close(Some(axum::extract::ws::CloseFrame {
            code: close_code,
            reason: close_reason.into(),
        })))
        .await;

    // Cleanup: drop the session, fail any in-flight prompt/history, and
    // delete ephemeral (`remember = false`) tokens now the socket is gone.
    {
        let mut st = registry.lock();
        let mut prompt_tx = None;
        if let Some(session) = st.sessions.remove(&session_id) {
            if let Some(pid) = &session.busy_prompt {
                if let Some(slot) = st.prompts.remove(pid) {
                    prompt_tx = Some(slot.tx);
                }
            }
        }
        if st.by_device.get(&record.device_id).map(|id| id.as_str()) == Some(session_id.as_str()) {
            st.by_device.remove(&record.device_id);
        }
        if !record.remember {
            st.ephemeral.remove(&record.token_hash);
        }
        debug!(device = %record.device_id, "remote socket closed");
        if let Some(tx) = prompt_tx {
            let _ = tx.try_send(String::new());
        }
    }
    // No senders left: every events stream sees Closed, emits `closed`, ends.
    drop(events_tx);
}

fn cap_text(s: &str, max: usize) -> String {
    if s.char_indices().nth(max).is_some() {
        s.chars().take(max).collect()
    } else {
        s.to_string()
    }
}

fn apply_incoming(registry: &RemoteRegistry, session_id: &str, text: &str) {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return;
    };
    let kind = value.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let mut st = registry.lock();
    match kind {
        "hello" | "session" => {
            let mut fanout = None;
            if let Some(session) = st.sessions.get_mut(session_id) {
                if kind == "hello" {
                    session.opencode_session_id = value
                        .get("session_id")
                        .and_then(|v| v.as_str().map(str::to_string));
                    session.host = cap_text(value.get("host").and_then(|v| v.as_str()).unwrap_or(""), 200);
                    session.version = cap_text(value.get("version").and_then(|v| v.as_str()).unwrap_or(""), 100);
                } else if let Some(v) = value.get("session_id").and_then(|v| v.as_str()) {
                    session.opencode_session_id = Some(cap_text(v, 200));
                }
                if let Some(t) = value.get("title").and_then(|v| v.as_str()) {
                    session.title = cap_text(t, 300);
                }
                if let Some(d) = value.get("directory").and_then(|v| v.as_str()) {
                    session.directory = cap_text(d, 1000);
                }
                fanout = Some((
                    session.events.clone(),
                    SseMsg::Session {
                        session_id: session.opencode_session_id.clone(),
                        title: session.title.clone(),
                        directory: session.directory.clone(),
                    },
                ));
            }
            drop(st);
            if let Some((tx, msg)) = fanout {
                let _ = tx.send(msg);
            }
        }
        "changed" => {
            let fanout = st.sessions.get(session_id).map(|s| {
                (
                    s.events.clone(),
                    SseMsg::Changed {
                        session_id: value
                            .get("session_id")
                            .and_then(|v| v.as_str().map(str::to_string)),
                    },
                )
            });
            drop(st);
            if let Some((tx, msg)) = fanout {
                let _ = tx.send(msg);
            }
        }
        "delta" | "tool" | "permission" | "done" | "error" => {
            let Some(prompt_id) = value.get("id").and_then(|v| v.as_str()).map(str::to_string) else {
                return;
            };
            let Some(slot) = st.prompts.get_mut(&prompt_id) else {
                return;
            };
            let tx = slot.tx.clone();
            let rendered = render_prompt_frame(&value);
            // The page that sent the prompt may be gone (refreshed, suspended):
            // open views then follow the reply through `changed` reloads.
            if tx.is_closed() {
                let due = kind != "delta"
                    || slot.announced.is_none_or(|at| at.elapsed() >= UNREAD_REPLY_INTERVAL);
                if due {
                    slot.announced = Some(now());
                    if let Some(s) = st.sessions.get(session_id) {
                        let _ = s.events.send(SseMsg::Changed {
                            session_id: s.opencode_session_id.clone(),
                        });
                    }
                }
            }
            drop(st);
            if kind == "done" || kind == "error" {
                let mut st2 = registry.lock();
                st2.prompts.remove(&prompt_id);
                // Free the busy slot before signalling so a follow-up prompt
                // is admitted; the HTTP stream ends on channel close.
                if let Some(s) = st2.sessions.get_mut(session_id) {
                    if s.busy_prompt.as_deref() == Some(prompt_id.as_str()) {
                        s.busy_prompt = None;
                    }
                }
                drop(st2);
                if rendered.is_empty() {
                    // Channel drop ends the stream.
                } else {
                    let _ = tx.try_send(rendered);
                }
            } else if !rendered.is_empty() {
                let _ = tx.try_send(rendered);
            }
        }
        "history" => {
            let Some(query_id) = value.get("id").and_then(|v| v.as_str()).map(str::to_string) else {
                return;
            };
            let Some(tx) = st.histories.remove(&query_id) else {
                return;
            };
            let messages = value
                .get("messages")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let history_session_id = value
                .get("session_id")
                .and_then(|v| v.as_str().map(str::to_string));
            drop(st);
            let _ = tx.send((history_session_id, messages));
        }
        _ => {}
    }
}

/// Legacy plain-text rendering of one prompt reply frame. Empty string
/// means "forward nothing" (e.g. a bare `done`).
fn render_prompt_frame(value: &Value) -> String {
    let kind = value.get("type").and_then(|v| v.as_str()).unwrap_or("");
    match kind {
        "delta" => {
            let channel = value.get("channel").and_then(|v| v.as_str()).unwrap_or("answer");
            let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("");
            if text.is_empty() {
                return String::new();
            }
            let clean = neutralise(text);
            if channel == "thinking" {
                format!("<think>{clean}</think>")
            } else {
                clean
            }
        }
        "tool" => {
            let title = value
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| value.get("name").and_then(|v| v.as_str()).unwrap_or("tool"));
            format!("\n› {}\n", neutralise(title))
        }
        "permission" => {
            let title = value.get("title").and_then(|v| v.as_str()).unwrap_or("permission");
            let detail = value.get("detail").and_then(|v| v.as_str()).unwrap_or("");
            let detail = neutralise(detail).replace('\n', " ");
            let detail = if detail.trim().is_empty() {
                String::new()
            } else {
                format!(": {}", detail.trim())
            };
            format!("\n⚠ OpenCode is asking to {}{} — approve it in OpenCode\n", neutralise(title), detail)
        }
        "error" => {
            let message = value.get("message").and_then(|v| v.as_str()).unwrap_or("OpenCode error");
            // An aborted prompt ends the stream cleanly (no error banner).
            if message == "Aborted" {
                return String::new();
            }
            format!("\n[Error] {}\n", neutralise(message))
        }
        _ => String::new(),
    }
}
