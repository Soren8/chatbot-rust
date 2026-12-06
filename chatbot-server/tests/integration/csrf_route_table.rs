//! Every state-changing route rejects a request whose CSRF token is missing or
//! belongs to another session, and that rejected request changes nothing.
//!
//! CSRF is checked inside each handler, so this table is the inventory: a new
//! POST/PATCH/DELETE route in `chatbot-server/src/lib.rs` needs a row here
//! (axum cannot list a router's routes, so the table cannot be derived).
//! Each row also sends the same request with the session's own token and
//! requires it to be admitted past the CSRF check: the route exists, the
//! response is not the CSRF rejection and not a server error (a 502 from an
//! unreachable fixture backend is allowed), which proves the rejection came
//! from the CSRF check rather than from the body or the auth.

use std::{collections::BTreeMap, collections::HashMap, path::Path, sync::Arc};

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    Router,
};
use chatbot_core::{
    account_service::AccountService,
    agent_connections::ConnectionService,
    config::{PrivacyLevel, ProviderConfig},
    config_source::ConfigSource,
    enc_key::EncryptionKey,
    session::{ChatService, ChatSessionStore},
    session_identity::HttpSessionStore,
};
use chatbot_server::{
    build_router_with_services, generation_deps::GenerationDeps, identity::RequestIdentity,
    policy::RatePolicy, resolve_static_root, services::AppServices,
};
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::common;

/// Fernet-format key (base64url of 32 bytes), as clients derive them.
const KEY: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
const PASSWORD: &str = "csrf-table-password";
const STT_BOUNDARY: &str = "csrf-table-boundary";

#[derive(Clone, Copy, Debug)]
enum Token {
    Missing,
    Foreign,
    Own,
}

#[derive(Clone, Copy, Debug)]
enum Transport {
    /// JSON body, token in `X-CSRF-Token`.
    Json,
    /// `multipart/form-data` audio upload, token in `X-CSRF-Token`.
    Multipart,
    /// `application/x-www-form-urlencoded`, token in the `csrf_token` field.
    Form,
}

/// What a CSRF rejection looks like on a route.
#[derive(Clone, Copy, Debug)]
enum Rejection {
    Json(StatusCode, &'static str),
    RedirectToLogin,
}

struct Route {
    method: &'static str,
    path: &'static str,
    transport: Transport,
    body: fn(&Fixture) -> String,
    rejection: Rejection,
}

const CSRF_401: Rejection = Rejection::Json(StatusCode::UNAUTHORIZED, "Invalid or missing CSRF token");
const SESSION_EXPIRED: Rejection = Rejection::Json(StatusCode::UNAUTHORIZED, "Session expired. Sign in again.");

fn empty(_: &Fixture) -> String {
    "{}".into()
}
fn set_body(f: &Fixture) -> String {
    json!({"set_id": f.set_id, "set_name": "default", "expected_version": 1}).to_string()
}

/// All POST/PATCH/DELETE routes registered by `build_router_with_services`.
fn routes() -> Vec<Route> {
    vec![
        Route { method: "POST", path: "/generations/abc/stop", transport: Transport::Json, body: empty, rejection: CSRF_401 },
        Route { method: "POST", path: "/reset_chat", transport: Transport::Json, body: set_body, rejection: CSRF_401 },
        Route { method: "POST", path: "/agent_connections", transport: Transport::Json,
            body: |_| json!({"name":"n","kind":"opencode","base_url":"http://127.0.0.1:9","username":"u","password":"p"}).to_string(),
            rejection: Rejection::Json(StatusCode::UNAUTHORIZED, "Invalid or missing CSRF token") },
        Route { method: "PATCH", path: "/agent_connections/00000000-0000-4000-8000-000000000000", transport: Transport::Json,
            body: |_| json!({"expected_revision":1,"name":"renamed"}).to_string(), rejection: CSRF_401 },
        Route { method: "DELETE", path: "/agent_connections/00000000-0000-4000-8000-000000000000", transport: Transport::Json,
            body: |_| json!({"expected_revision":1}).to_string(), rejection: CSRF_401 },
        Route { method: "POST", path: "/agent_connections/00000000-0000-4000-8000-000000000000/check", transport: Transport::Json,
            body: empty, rejection: CSRF_401 },
        Route { method: "POST", path: "/create_set", transport: Transport::Json,
            body: |_| json!({"set_name":"Created by CSRF"}).to_string(), rejection: CSRF_401 },
        Route { method: "POST", path: "/fork_set", transport: Transport::Json,
            body: |f| json!({"set_id": f.set_id, "expected_version": 1, "pair_index": 0, "new_name": "Forked"}).to_string(),
            rejection: CSRF_401 },
        Route { method: "POST", path: "/set_privacy", transport: Transport::Json,
            body: |f| json!({"set_id": f.set_id, "expected_version": 1, "privacy_level": "non_private"}).to_string(),
            rejection: CSRF_401 },
        Route { method: "POST", path: "/delete_set", transport: Transport::Json, body: set_body, rejection: CSRF_401 },
        Route { method: "POST", path: "/rename_set", transport: Transport::Json,
            body: |f| json!({"set_id": f.set_id, "old_name": "default", "new_name": "Renamed", "expected_version": 1}).to_string(),
            rejection: CSRF_401 },
        Route { method: "POST", path: "/load_set", transport: Transport::Json, body: set_body, rejection: CSRF_401 },
        Route { method: "POST", path: "/history_pair", transport: Transport::Json,
            body: |f| json!({"set_id": f.set_id, "pair_index": 0}).to_string(), rejection: CSRF_401 },
        Route { method: "POST", path: "/update_memory", transport: Transport::Json,
            body: |f| json!({"set_id": f.set_id, "memory": "planted", "expected_version": 1}).to_string(), rejection: CSRF_401 },
        Route { method: "POST", path: "/update_system_prompt", transport: Transport::Json,
            body: |f| json!({"set_id": f.set_id, "system_prompt": "planted", "expected_version": 1}).to_string(), rejection: CSRF_401 },
        Route { method: "POST", path: "/delete_message", transport: Transport::Json,
            body: |f| json!({"set_id": f.set_id, "pair_index": 0, "user_message": "first question", "expected_version": 1}).to_string(),
            rejection: CSRF_401 },
        Route { method: "POST", path: "/update_preferences", transport: Transport::Json,
            body: |_| json!({"render_markdown": false, "voice_mode": true}).to_string(),
            rejection: Rejection::Json(StatusCode::UNAUTHORIZED, "Invalid CSRF token") },
        Route { method: "POST", path: "/signup", transport: Transport::Form,
            body: |_| "username=mallory&password=mallory-password".into(), rejection: Rejection::RedirectToLogin },
        Route { method: "POST", path: "/login", transport: Transport::Form,
            body: |_| format!("username=alice&password={PASSWORD}"), rejection: Rejection::RedirectToLogin },
        Route { method: "POST", path: "/login/remember", transport: Transport::Form,
            body: |_| "username=alice".into(), rejection: SESSION_EXPIRED },
        Route { method: "POST", path: "/login/forget", transport: Transport::Form,
            body: |_| "username=alice".into(), rejection: SESSION_EXPIRED },
        Route { method: "POST", path: "/chat", transport: Transport::Json,
            body: |f| json!({"set_id": f.set_id, "message": "planted message"}).to_string(), rejection: CSRF_401 },
        Route { method: "POST", path: "/regenerate", transport: Transport::Json,
            body: |f| json!({"set_id": f.set_id, "pair_index": 0, "message": "planted message"}).to_string(),
            rejection: CSRF_401 },
        Route { method: "POST", path: "/tts", transport: Transport::Json,
            body: |_| json!({"text": "hello there"}).to_string(), rejection: CSRF_401 },
        Route { method: "DELETE", path: "/tts_stream/csrf-table-token", transport: Transport::Json, body: empty, rejection: CSRF_401 },
        Route { method: "POST", path: "/stt", transport: Transport::Multipart, body: |_| stt_form(), rejection: CSRF_401 },
    ]
}

fn stt_form() -> String {
    format!(
        "--{STT_BOUNDARY}\r\nContent-Disposition: form-data; name=\"audio\"; filename=\"a.wav\"\r\nContent-Type: audio/wav\r\n\r\nRIFFfakeaudio\r\n--{STT_BOUNDARY}--\r\n"
    )
}

struct Session {
    cookie: String,
    csrf: String,
    authenticated: bool,
}

struct Fixture {
    root: tempfile::TempDir,
    app: Router,
    identity: RequestIdentity,
    chat: ChatService,
    set_id: String,
    user: Session,
    guest: Session,
    /// Live session whose token is valid, but not for `user` or `guest`.
    other: Session,
}

async fn guest_session(app: &Router) -> Session {
    let home = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(home.status(), StatusCode::OK);
    let cookie = common::extract_cookie(home.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap());
    let html = to_bytes(home.into_body(), 1024 * 1024).await.unwrap();
    let csrf = common::extract_meta_csrf_token(std::str::from_utf8(&html).unwrap()).unwrap();
    Session { cookie, csrf, authenticated: false }
}

async fn fixture() -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let provider = ProviderConfig {
        privacy_level: PrivacyLevel::Private, provider_name: "default".into(), provider_type: "openai".into(),
        tier: None, model_name: "fake".into(), context_size: Some(32768), base_url: "http://127.0.0.1:9/v1".into(),
        api_key: None, allowed_providers: Vec::new(), request_timeout: Some(5.0), rate_limit_retries: Some(0),
        rate_limit_max_wait_secs: None, search: false, xai_search: false, xai_zdr: false,
    };
    let generation = GenerationDeps::new(HashMap::from([("default".into(), provider)]), "default".into(), false, false, None)
        .with_fake_chunks(vec!["fake reply".into()]);
    let config = ConfigSource::new(true, 3600, "system".into(), "http://127.0.0.1:9".into());
    let identity = RequestIdentity::with_store_and_config(Arc::new(HttpSessionStore::new(3600)), config.clone());
    let accounts = AccountService::with_root_and_secret(root.path().to_owned(), "csrf_table_secret");
    let key = EncryptionKey::from_header_value(KEY).unwrap();
    let mut users = accounts.users().unwrap();
    users.create_user("alice", &bcrypt::hash(PASSWORD, 4).unwrap()).unwrap();
    users.ensure_key_verifier("alice", key.as_bytes()).unwrap();
    let chat = ChatService::with_storage_and_accounts(
        Arc::new(ChatSessionStore::new(3600, "system".into())), root.path().to_owned(), accounts.clone());
    let history = chat.history().unwrap();
    let set_id = history.ensure_default_set_id("alice", &key).unwrap();
    let version = history.load("alice", set_id, &key).unwrap().version;
    history.append_pair("alice", set_id, version, "first question", "first answer", &key).unwrap();
    let connections = ConnectionService::open(root.path(), accounts.clone()).unwrap();
    let services = AppServices::with_owned_stores(identity.clone())
        .with_chat_service(chat.clone())
        .with_account_service(accounts)
        .with_connection_service(connections)
        .with_config_source(config)
        .with_rate_policy(RatePolicy::new(0, 0))
        .with_generation_deps(generation);
    let app = build_router_with_services(resolve_static_root(), services);
    let login = identity.finalize_login(None, "alice").unwrap();
    let user = Session { cookie: common::extract_cookie(&login.set_cookie), csrf: login.csrf_token, authenticated: true };
    let guest = guest_session(&app).await;
    let other = guest_session(&app).await;
    Fixture { root, app, identity, chat, set_id: set_id.to_string(), user, guest, other }
}

fn files(dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, out);
        } else {
            out.insert(path.display().to_string(), std::fs::read(&path).unwrap());
        }
    }
}

/// Durable files plus in-memory identity and chat-session state.
#[derive(Debug, PartialEq)]
struct Snapshot {
    files: BTreeMap<String, Vec<u8>>,
    sessions: Vec<(String, Option<String>, Vec<(String, String)>, String, String)>,
}

fn snapshot(f: &Fixture) -> Snapshot {
    let mut on_disk = BTreeMap::new();
    files(f.root.path(), &mut on_disk);
    let sessions = [&f.user, &f.guest, &f.other]
        .into_iter()
        .map(|session| {
            let context = f.identity.session_context(Some(session.cookie.as_str())).expect("session stays live");
            let store = f.chat.sessions();
            (
                context.session_id.clone(),
                context.username,
                store.history(&context.session_id),
                store.memory(&context.session_id),
                store.system_prompt(&context.session_id),
            )
        })
        .collect();
    Snapshot { files: on_disk, sessions }
}

async fn send(f: &Fixture, route: &Route, session: &Session, token: Token) -> (StatusCode, Option<String>, Value) {
    let token_value = match token {
        Token::Missing => None,
        Token::Foreign => Some(f.other.csrf.as_str()),
        Token::Own => Some(session.csrf.as_str()),
    };
    let mut body = (route.body)(f);
    let mut request = Request::builder()
        .method(route.method)
        .uri(route.path)
        .header(header::COOKIE, &session.cookie);
    if session.authenticated {
        request = request.header("X-Enc-Key", KEY);
    }
    match route.transport {
        Transport::Json | Transport::Multipart => {
            let content_type = match route.transport {
                Transport::Multipart => format!("multipart/form-data; boundary={STT_BOUNDARY}"),
                _ => "application/json".into(),
            };
            request = request.header(header::CONTENT_TYPE, content_type);
            if let Some(token) = token_value {
                request = request.header("X-CSRF-Token", token);
            }
        }
        Transport::Form => {
            request = request.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            if let Some(token) = token_value {
                body = format!("{body}&csrf_token={token}");
            }
        }
    }
    let response = f.app.clone().oneshot(request.body(Body::from(body)).unwrap()).await.unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024).await.unwrap();
    let payload = serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()));
    (status, location, payload)
}

fn is_rejection(rejection: Rejection, response: &(StatusCode, Option<String>, Value)) -> bool {
    match rejection {
        Rejection::Json(status, message) => response.0 == status && response.2["error"] == message,
        Rejection::RedirectToLogin => response.0 == StatusCode::SEE_OTHER && response.1.as_deref() == Some("/login"),
    }
}

#[tokio::test]
async fn every_mutating_route_rejects_missing_and_foreign_csrf_tokens_without_side_effects() {
    let mut failures = Vec::new();
    for route in routes() {
        for authenticated in [true, false] {
            let f = fixture().await;
            let session = if authenticated { &f.user } else { &f.guest };
            let who = if authenticated { "user" } else { "guest" };
            let before = snapshot(&f);
            for token in [Token::Missing, Token::Foreign] {
                let response = send(&f, &route, session, token).await;
                if !is_rejection(route.rejection, &response) {
                    failures.push(format!("{} {} ({who}, {token:?}) was not rejected: {response:?}", route.method, route.path));
                }
                if snapshot(&f) != before {
                    failures.push(format!("{} {} ({who}, {token:?}) changed state", route.method, route.path));
                }
            }
            let accepted = send(&f, &route, session, Token::Own).await;
            let missing_route = accepted.0 == StatusCode::METHOD_NOT_ALLOWED
                || (accepted.0 == StatusCode::NOT_FOUND && accepted.2 == Value::String(String::new()));
            let mentions_csrf = accepted.2["error"].as_str().is_some_and(|error| error.contains("CSRF"));
            // Voice and model backends point at nothing, so 502 is the expected
            // outcome of an admitted request that reaches them.
            let server_error = accepted.0.is_server_error() && accepted.0 != StatusCode::BAD_GATEWAY;
            if missing_route || is_rejection(route.rejection, &accepted) || mentions_csrf || server_error {
                failures.push(format!("{} {} ({who}) with its own token: {accepted:?}", route.method, route.path));
            }
        }
    }
    assert!(failures.is_empty(), "CSRF table failures:\n{}", failures.join("\n"));
}

/// Documented exception: the native crash reporter cannot read the page's
/// token, so `/client_logs` accepts a live session without a token, but a
/// presented token must still belong to that session. It only writes logs.
#[tokio::test]
async fn client_logs_accepts_a_missing_token_but_rejects_a_foreign_one() {
    let f = fixture().await;
    let route = Route { method: "POST", path: "/client_logs", transport: Transport::Json,
        body: |_| json!({"source": "test", "lines": ["hello"]}).to_string(),
        rejection: Rejection::Json(StatusCode::UNAUTHORIZED, "Invalid or missing session") };
    let before = snapshot(&f);
    for session in [&f.user, &f.guest] {
        let foreign = send(&f, &route, session, Token::Foreign).await;
        assert!(is_rejection(route.rejection, &foreign), "{foreign:?}");
        assert_eq!(send(&f, &route, session, Token::Missing).await.0, StatusCode::NO_CONTENT);
        assert_eq!(send(&f, &route, session, Token::Own).await.0, StatusCode::NO_CONTENT);
    }
    assert!(snapshot(&f) == before, "client logs must not change stored state");
}
