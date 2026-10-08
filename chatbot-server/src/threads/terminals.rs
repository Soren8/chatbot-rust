use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

use agent_runner_client::{PtyEvent, PtyStream, RunnerClient};
use axum::{
    body::Body,
    extract::{
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
        FromRequest,
    },
    http::{HeaderMap, HeaderValue, Request, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use chatbot_core::agent_log::ThreadId;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{broadcast, watch};

use crate::{
    agent_connections::authorize_agent,
    http_error::{api_error, HttpError},
    request_context::{extract_cookie, extract_csrf, DataRequestContext},
    runners::RunnerRegistry,
    services::AppServices,
};

const SCROLLBACK_CAP: usize = 1024 * 1024;
const MAX_BODY: usize = 4096;

#[derive(Default)]
pub struct TerminalTable {
    terminals: Mutex<HashMap<String, Arc<Terminal>>>,
}

impl TerminalTable {
    fn insert(&self, id: String, terminal: Arc<Terminal>) {
        self.terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, terminal);
    }

    fn get(&self, id: &str, owner: &str, thread: ThreadId) -> Option<Arc<Terminal>> {
        self.terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .filter(|terminal| terminal.owner == owner && terminal.thread == thread)
            .cloned()
    }
}

struct Scrollback {
    bytes: VecDeque<u8>,
    truncated: bool,
}

pub struct Terminal {
    owner: String,
    thread: ThreadId,
    client: RunnerClient,
    scrollback: Mutex<Scrollback>,
    output: broadcast::Sender<Arc<Vec<u8>>>,
    exited: watch::Sender<Option<Option<i32>>>,
    lease: watch::Sender<Option<u64>>,
    next_conn: AtomicU64,
}

impl Terminal {
    fn start(
        owner: String,
        thread: ThreadId,
        client: RunnerClient,
        mut stream: PtyStream,
    ) -> Arc<Self> {
        let terminal = Arc::new(Self {
            owner,
            thread,
            client,
            scrollback: Mutex::new(Scrollback {
                bytes: VecDeque::new(),
                truncated: false,
            }),
            output: broadcast::channel(256).0,
            exited: watch::channel(None).0,
            lease: watch::channel(None).0,
            next_conn: AtomicU64::new(1),
        });
        let pump = terminal.clone();
        tokio::spawn(async move {
            let mut code = None;
            while let Some(event) = stream.recv().await {
                match event {
                    PtyEvent::Output(bytes) => {
                        {
                            let mut scrollback =
                                pump.scrollback.lock().unwrap_or_else(|e| e.into_inner());
                            scrollback.bytes.extend(bytes.iter().copied());
                            let excess = scrollback.bytes.len().saturating_sub(SCROLLBACK_CAP);
                            if excess > 0 {
                                scrollback.bytes.drain(..excess);
                                scrollback.truncated = true;
                            }
                        }
                        let _ = pump.output.send(Arc::new(bytes));
                    }
                    PtyEvent::Exited(exit) => {
                        code = exit;
                        break;
                    }
                }
            }
            pump.exited.send_replace(Some(code));
        });
        terminal
    }

    fn snapshot(&self) -> (bool, Vec<u8>) {
        let scrollback = self.scrollback.lock().unwrap_or_else(|e| e.into_inner());
        (
            scrollback.truncated,
            scrollback.bytes.iter().copied().collect(),
        )
    }

    /// Takes the input lease when it is free or already held by `conn`.
    fn claim_input(&self, conn: u64) -> bool {
        let mut claimed = false;
        self.lease.send_if_modified(|lease| match *lease {
            None => {
                *lease = Some(conn);
                claimed = true;
                true
            }
            Some(holder) => {
                claimed = holder == conn;
                false
            }
        });
        claimed
    }

    fn release(&self, conn: u64) {
        self.lease.send_if_modified(|lease| {
            if *lease == Some(conn) {
                *lease = None;
                true
            } else {
                false
            }
        });
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateTerminal {
    kind: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthFrame {
    csrf: String,
    key: String,
}

pub async fn create(request: Request<Body>) -> Result<Response, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let id = parse_id(&parts.uri)?;
    let (registry, user, key) = authorize(&services, &parts.headers, id).await?;
    let bytes = axum::body::to_bytes(body, MAX_BODY)
        .await
        .map_err(|_| api_error(StatusCode::PAYLOAD_TOO_LARGE, "invalid_terminal_input"))?;
    let input: CreateTerminal = serde_json::from_slice(&bytes)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_terminal_input"))?;
    if input.kind != "shell" {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid_terminal_kind"));
    }
    let hub = services
        .thread_hub()
        .cloned()
        .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "agent_threads_forbidden"))?;
    let cwd = super::routes::thread_cwd(&hub, &registry, &user, id, &key).await?;
    tokio::fs::create_dir_all(&cwd)
        .await
        .map_err(|_| unavailable())?;
    let client = registry.client().await.map_err(|_| unavailable())?;
    let terminal_id = format!("term-{}", uuid::Uuid::now_v7());
    let stream = client
        .pty_open(terminal_id.clone(), cwd.to_string_lossy(), 40, 120)
        .await
        .map_err(|_| unavailable())?;
    registry.terminals.insert(
        terminal_id.clone(),
        Terminal::start(user, id, client, stream),
    );
    Ok((
        StatusCode::CREATED,
        axum::Json(json!({"terminal_id": terminal_id})),
    )
        .into_response())
}

pub async fn kill(request: Request<Body>) -> Result<Response, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let (id, terminal_id) = parse_terminal(request.uri())?;
    let (registry, user, _) = authorize(&services, request.headers(), id).await?;
    let terminal = registry
        .terminals
        .get(&terminal_id, &user, id)
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "terminal_not_found"))?;
    terminal
        .client
        .pty_kill(terminal_id)
        .await
        .map_err(|_| unavailable())?;
    Ok(axum::Json(json!({"ok": true})).into_response())
}

/// Upgrades unconditionally: browsers cannot attach the CSRF token or
/// encryption key to a WebSocket handshake, so the first client frame
/// carries them and the socket is closed with 1008 if they do not verify.
pub async fn websocket(request: Request<Body>) -> Result<Response, HttpError> {
    let services = AppServices::from_extensions(request.extensions()).clone();
    let (id, terminal_id) = parse_terminal(request.uri())?;
    let cookie = request.headers().get(axum::http::header::COOKIE).cloned();
    let upgrade = WebSocketUpgrade::from_request(request, &())
        .await
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "websocket_upgrade_required"))?;
    Ok(upgrade.on_upgrade(move |socket| async move {
        session(socket, services, id, terminal_id, cookie).await
    }))
}

async fn session(
    mut socket: WebSocket,
    services: AppServices,
    id: ThreadId,
    terminal_id: String,
    cookie: Option<HeaderValue>,
) {
    let Some(terminal) =
        authenticate_socket(&mut socket, &services, id, &terminal_id, cookie).await
    else {
        let _ = socket
            .send(Message::Close(Some(CloseFrame {
                code: 1008,
                reason: "unauthorized".into(),
            })))
            .await;
        return;
    };
    let conn = terminal.next_conn.fetch_add(1, Ordering::Relaxed);
    let mut output = terminal.output.subscribe();
    let mut lease = terminal.lease.subscribe();
    let mut exited = terminal.exited.subscribe();
    let (truncated, scrollback) = terminal.snapshot();
    if send_json(&mut socket, json!({"type":"attached","truncated":truncated}))
        .await
        .is_err()
    {
        return;
    }
    if !scrollback.is_empty()
        && socket
            .send(Message::Binary(scrollback.into()))
            .await
            .is_err()
    {
        return;
    }
    let holder = *lease.borrow_and_update();
    let _ = send_lease(&mut socket, holder, conn).await;
    let mut exit_sent = false;
    loop {
        tokio::select! {
            message = socket.recv() => match message {
                Some(Ok(Message::Binary(bytes))) => {
                    if terminal.claim_input(conn) {
                        let _ = terminal.client.pty_write(terminal_id.clone(), &bytes).await;
                    } else {
                        let holder = *terminal.lease.borrow();
                        let _ = send_lease(&mut socket, holder, conn).await;
                    }
                }
                Some(Ok(Message::Text(text))) => {
                    let Ok(value) = serde_json::from_str::<Value>(text.as_str()) else { continue };
                    if value.get("take_control").and_then(Value::as_bool) == Some(true) {
                        terminal.lease.send_replace(Some(conn));
                    } else if let Some([cols, rows]) = value
                        .get("resize")
                        .and_then(Value::as_array)
                        .and_then(|size| <&[Value; 2]>::try_from(size.as_slice()).ok())
                    {
                        if let (Some(cols), Some(rows)) = (
                            cols.as_u64().and_then(|v| u16::try_from(v).ok()),
                            rows.as_u64().and_then(|v| u16::try_from(v).ok()),
                        ) {
                            let _ = terminal.client.pty_resize(terminal_id.clone(), rows, cols).await;
                        }
                    }
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                _ => break,
            },
            bytes = output.recv() => match bytes {
                Ok(bytes) => {
                    if socket.send(Message::Binary(bytes.as_ref().clone().into())).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => {}
            },
            changed = lease.changed() => {
                if changed.is_err() { break; }
                let holder = *lease.borrow_and_update();
                if send_lease(&mut socket, holder, conn).await.is_err() { break; }
            },
            changed = exited.changed(), if !exit_sent => {
                if changed.is_err() { exit_sent = true; continue; }
                let code = *exited.borrow_and_update();
                if let Some(code) = code {
                    exit_sent = true;
                    if send_json(&mut socket, json!({"type":"exited","code":code})).await.is_err() {
                        break;
                    }
                }
            },
        }
    }
    terminal.release(conn);
}

async fn authenticate_socket(
    socket: &mut WebSocket,
    services: &AppServices,
    id: ThreadId,
    terminal_id: &str,
    cookie: Option<HeaderValue>,
) -> Option<Arc<Terminal>> {
    let Some(Ok(Message::Text(text))) = socket.recv().await else {
        return None;
    };
    let auth: AuthFrame = serde_json::from_str(text.as_str()).ok()?;
    let mut headers = HeaderMap::new();
    if let Some(cookie) = cookie {
        headers.insert(axum::http::header::COOKIE, cookie);
    }
    headers.insert("X-CSRF-Token", HeaderValue::from_str(&auth.csrf).ok()?);
    headers.insert("X-Enc-Key", HeaderValue::from_str(&auth.key).ok()?);
    let (registry, user, _) = authorize(services, &headers, id).await.ok()?;
    registry.terminals.get(terminal_id, &user, id)
}

/// Verifies CSRF, the session, agent access, and thread ownership.
async fn authorize(
    services: &AppServices,
    headers: &HeaderMap,
    id: ThreadId,
) -> Result<(Arc<RunnerRegistry>, String, chatbot_core::enc_key::EncryptionKey), HttpError> {
    let cookie = extract_cookie(headers);
    if !services
        .identity()
        .validate_csrf_token(cookie.as_deref(), extract_csrf(headers))
        .map_err(|err| crate::http_error::map_session_err(err, "threads::csrf"))?
    {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "Invalid or missing CSRF token",
        ));
    }
    let data = DataRequestContext::resolve(
        services.identity(),
        headers,
        cookie.as_deref(),
        "threads::session",
    )?;
    let verified = authorize_agent(services, &data, "agent_threads")?;
    let hub = services
        .thread_hub()
        .cloned()
        .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "agent_threads_forbidden"))?;
    hub.load(verified.username(), id, verified.key())
        .await
        .map_err(|_| api_error(StatusCode::NOT_FOUND, "thread_not_found"))?;
    let registry = services
        .runner_registry()
        .cloned()
        .filter(|registry| registry.allows(verified.username()))
        .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "agent_runner_unavailable"))?;
    Ok((registry, verified.username().to_owned(), verified.key().clone()))
}

async fn send_json(socket: &mut WebSocket, value: Value) -> Result<(), axum::Error> {
    socket.send(Message::Text(value.to_string().into())).await
}

async fn send_lease(
    socket: &mut WebSocket,
    holder: Option<u64>,
    conn: u64,
) -> Result<(), axum::Error> {
    let holder = holder.map(|id| if id == conn { "self" } else { "other" });
    send_json(socket, json!({"type":"lease","holder":holder})).await
}

fn unavailable() -> HttpError {
    api_error(StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable")
}

fn parse_id(uri: &Uri) -> Result<ThreadId, HttpError> {
    let raw = uri
        .path()
        .split('/')
        .skip_while(|part| *part != "threads")
        .nth(1)
        .unwrap_or("");
    serde_json::from_value::<ThreadId>(Value::String(raw.to_owned()))
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_thread_id"))
}

fn parse_terminal(uri: &Uri) -> Result<(ThreadId, String), HttpError> {
    let id = parse_id(uri)?;
    let terminal = uri
        .path()
        .split('/')
        .skip_while(|part| *part != "terminals")
        .nth(1)
        .filter(|part| !part.is_empty())
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "terminal_not_found"))?;
    Ok((id, terminal.to_owned()))
}
