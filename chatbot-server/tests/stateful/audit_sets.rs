//! Set deletion voice invalidation, storage-error mapping in set handlers, and
//! agent connection check status bookkeeping.

use crate::common;

use std::{
    env,
    io::{Read, Write},
    net::{SocketAddr, TcpListener as StdTcpListener},
    path::PathBuf,
    sync::{atomic::{AtomicUsize, Ordering}, Arc},
    thread,
    time::Duration,
};

use axum::{body::{to_bytes, Body}, http::{header, Method, Request, StatusCode}, routing::post, Router};
use bcrypt::{hash, DEFAULT_COST};
use chatbot_core::{
    account_service::AccountService,
    agent_connections::ConnectionService,
    enc_key::EncryptionKey,
    history::{HistoryService, SetId},
    session::{ChatService, ChatSessionStore},
    session_identity::HttpSessionStore,
    user_store::UserStore,
};
use chatbot_server::{build_router_with_services, identity::RequestIdentity, resolve_static_root, services::AppServices};
use chatbot_test_support::TestWorkspace;
use serde_json::{json, Value};
use tokio::{net::TcpListener, sync::oneshot};
use tower::ServiceExt;

const SECRET: &str = "audit_sets_test_secret";
const USER: &str = "audit-sets-owner";
const PASSWORD: &str = "AuditSetsPassword!42";

struct Session { cookie: String, csrf: String, key: String }

async fn login(app: &Router) -> Session {
    let page = app.clone().oneshot(Request::builder().uri("/login").body(Body::empty()).unwrap()).await.unwrap();
    let cookie = common::extract_cookie(page.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap());
    let html = to_bytes(page.into_body(), 64 * 1024).await.unwrap();
    let csrf = common::extract_csrf_token(std::str::from_utf8(&html).unwrap()).unwrap();
    let form = format!("username={}&password={}&csrf_token={}", urlencoding::encode(USER), urlencoding::encode(PASSWORD), urlencoding::encode(&csrf));
    let response = app.clone().oneshot(Request::builder().method(Method::POST).uri("/login")
        .header(header::COOKIE, cookie).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form)).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    let cookie = common::extract_cookie(response.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap());
    let page = app.clone().oneshot(Request::builder().uri("/").header(header::COOKIE, &cookie).body(Body::empty()).unwrap()).await.unwrap();
    let html = to_bytes(page.into_body(), 256 * 1024).await.unwrap();
    let csrf = chatbot_test_support::extract_meta_csrf_token(std::str::from_utf8(&html).unwrap()).unwrap();
    Session { cookie, csrf, key: common::derive_encryption_key_header(USER, PASSWORD) }
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    let value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&body)}));
    (status, value)
}

async fn json_post(app: &Router, session: &Session, uri: &str, payload: Value) -> (StatusCode, Value) {
    send(app, Request::builder().method(Method::POST).uri(uri).header(header::COOKIE, &session.cookie)
        .header("X-CSRF-Token", &session.csrf).header("X-Enc-Key", &session.key)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap())).unwrap()).await
}

fn voice_config(address: SocketAddr) -> String {
    format!(r#"
llms:
  - provider_name: default
    type: openai
    model_name: gpt-test
    base_url: https://api.openai.com/v1
    api_key: "${{OPENAI_API_KEY}}"
    context_size: 4096
tts_codec: wav
tts:
  base_url: "http://{0}:{1}/v1"
  voice: af_heart
  health_url: "http://{0}:{1}/health"
  privacy_level: non_private
"#, address.ip(), address.port())
}

fn build_app() -> Router {
    UserStore::new().unwrap().create_user(USER, &hash(PASSWORD, DEFAULT_COST).unwrap()).unwrap();
    let root: PathBuf = env::var("HOST_DATA_DIR").unwrap().into();
    let accounts = AccountService::with_root_and_secret(root.clone(), SECRET);
    let chat = ChatService::with_storage_and_accounts(Arc::new(ChatSessionStore::new(3600, String::new())), root, accounts.clone());
    let identity = RequestIdentity::with_store(Arc::new(HttpSessionStore::new(3600)));
    let services = AppServices::with_owned_stores(identity).with_chat_service(chat).with_account_service(accounts);
    build_router_with_services(resolve_static_root(), services)
}

async fn tts_stub() -> (SocketAddr, Arc<AtomicUsize>, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let router = Router::new().route("/v1/audio/speech", post(move |axum::Json(_): axum::Json<Value>| {
        let hits = counter.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            (StatusCode::OK, [(header::CONTENT_TYPE, "application/octet-stream"),
                (header::HeaderName::from_static("x-sample-rate"), "24000")], vec![0_u8; 480])
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (shutdown, done) = oneshot::channel();
    let server = tokio::spawn(async move { axum::serve(listener, router).with_graceful_shutdown(async { let _ = done.await; }).await.unwrap(); });
    (address, hits, shutdown, server)
}

#[tokio::test]
async fn deleting_a_set_invalidates_its_queued_tts_tokens() {
    let _guard = common::test_lock();
    env::set_var("SECRET_KEY", SECRET);
    let (address, hits, shutdown, server) = tts_stub().await;
    let _workspace = TestWorkspace::with_config(&voice_config(address));
    let app = build_app();
    let session = login(&app).await;
    let (status, created) = json_post(&app, &session, "/create_set", json!({"set_name":"doomed voice"})).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let set_id = created["set_id"].as_str().unwrap().to_owned();
    let (status, changed) = json_post(&app, &session, "/set_privacy", json!({"set_id":set_id,"expected_version":created["version"],"privacy_level":"non_private"})).await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    let (status, issued) = json_post(&app, &session, "/tts", json!({"text":"Deleted conversation text","set_id":set_id})).await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let token = issued["token"].as_str().unwrap().to_owned();
    assert_eq!(hits.load(Ordering::SeqCst), 0, "POST only queues synthesis");

    let (status, deleted) = json_post(&app, &session, "/delete_set", json!({"set_id":set_id})).await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["status"], "success", "{deleted}");

    let response = app.clone().oneshot(Request::builder().uri(format!("/tts_stream/{token}"))
        .body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND, "deleted set's token must not be redeemable");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "deleted set's text must never reach the TTS backend");
    shutdown.send(()).unwrap();
    server.await.unwrap();
}

/// Seeds a set owned by `USER` but sealed under another key, so every read of
/// it fails to decrypt (a storage failure, not "not found").
fn seed_undecryptable_set() -> String {
    let root: PathBuf = env::var("HOST_DATA_DIR").unwrap().into();
    let history = HistoryService::open_with_data_dir(root.join("history").join("redb"), &root, "prompt").unwrap();
    let wrong = EncryptionKey::from_header_value("audit-sets-wrong-key-not-the-users").unwrap();
    let summary = history.create_set(USER, "Sealed elsewhere", &wrong).unwrap();
    history.append_pair(USER, summary.set_id, summary.version, "hello", "world", &wrong).unwrap();
    summary.set_id.to_string()
}

const DECRYPT_FAILED: StatusCode = StatusCode::UNAUTHORIZED;

#[tokio::test]
async fn set_handlers_surface_storage_failures_instead_of_not_found() {
    let _guard = common::test_lock();
    env::set_var("SECRET_KEY", SECRET);
    let _workspace = TestWorkspace::with_config(r#"
llms:
  - provider_name: default
    type: openai
    model_name: gpt-test
    base_url: https://api.openai.com/v1
    api_key: "${OPENAI_API_KEY}"
    context_size: 4096
"#);
    let foreign = seed_undecryptable_set();
    let app = build_app();
    let session = login(&app).await;
    let unknown = SetId::new().to_string();

    // Not-found shapes clients rely on stay unchanged.
    let (status, body) = json_post(&app, &session, "/delete_set", json!({"set_id":unknown})).await;
    assert_eq!((status, body), (StatusCode::OK, json!({"status":"error","error":"set not found"})));
    let (status, body) = json_post(&app, &session, "/rename_set", json!({"set_id":unknown,"new_name":"x"})).await;
    assert_eq!((status, body), (StatusCode::OK, json!({"status":"error","error":"Invalid set name or set already exists"})));
    let (status, body) = json_post(&app, &session, "/history_pair", json!({"set_id":unknown,"pair_index":3})).await;
    assert_eq!((status, body), (StatusCode::NOT_FOUND, json!({"error":"pair_index out of range"})));
    let (status, body) = json_post(&app, &session, "/history_pair", json!({"set_id":unknown,"pair_index":0,"image_index":0})).await;
    assert_eq!((status, body), (StatusCode::NOT_FOUND, json!({"error":"image not found"})));

    // Decrypt failures are not "not found".
    let (status, body) = json_post(&app, &session, "/delete_set", json!({"set_id":foreign})).await;
    assert_eq!(status, DECRYPT_FAILED, "delete: {body}");
    let (status, body) = json_post(&app, &session, "/rename_set", json!({"set_id":foreign,"new_name":"renamed"})).await;
    assert_eq!(status, DECRYPT_FAILED, "rename: {body}");
    let (status, body) = json_post(&app, &session, "/history_pair", json!({"set_id":foreign,"pair_index":0})).await;
    assert_eq!(status, DECRYPT_FAILED, "history_pair: {body}");
    let (status, body) = json_post(&app, &session, "/history_pair", json!({"set_id":foreign,"pair_index":0,"image_index":0})).await;
    assert_eq!(status, DECRYPT_FAILED, "history_pair image: {body}");
    let (status, body) = send(&app, Request::builder().uri(format!("/history_image/{foreign}/1/0/0"))
        .header(header::COOKIE, &session.cookie).header("X-Enc-Key", &session.key)
        .body(Body::empty()).unwrap()).await;
    assert_eq!(status, DECRYPT_FAILED, "history_image: {body}");
}

const AGENT_USER: &str = "audit_sets_agent_user";
const AGENT_KEY: &str = "audit-sets-agent-key-not-a-secret";

fn serve_health_once(listener: StdTcpListener) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut input = [0; 4096];
        let mut size = 0;
        while size < input.len() {
            let received = stream.read(&mut input[size..]).unwrap();
            if received == 0 { break; }
            size += received;
            if input[..size].windows(4).any(|slice| slice == b"\r\n\r\n") { break; }
        }
        let body = br#"{"healthy":true,"version":"9.9.9"}"#;
        let header = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(body);
        // Dropping the listener here leaves the port closed for later checks.
    })
}

#[tokio::test]
async fn failed_agent_check_replaces_previous_reachable_status() {
    let _guard = common::test_lock();
    env::set_var("SECRET_KEY", SECRET);
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let workspace = common::TestWorkspace::with_config(&format!(r#"
llms:
  - provider_name: default
    type: openai
    model_name: gpt-test
    base_url: https://api.openai.com/v1
    api_key: "${{OPENAI_API_KEY}}"
external_connections:
  enabled: true
  allowed_users: [{AGENT_USER}]
  targets:
    - id: audit-check
      base_url: http://127.0.0.1:{port}/agent
      allowed_users: [{AGENT_USER}]
      allowed_ips: [127.0.0.1]
      allow_tunneled_http: true
"#));
    let accounts = AccountService::with_root_and_secret(workspace.path().join("accounts"), "audit-sets-verifier");
    accounts.users().unwrap().ensure_key_verifier(AGENT_USER, AGENT_KEY.as_bytes()).unwrap();
    let connections = ConnectionService::open(workspace.path(), accounts.clone()).unwrap();
    let store = Arc::new(HttpSessionStore::new(3600));
    let chat = ChatService::with_storage_and_accounts(
        Arc::new(ChatSessionStore::new(3600, "You are helpful".into())),
        workspace.path().to_path_buf(), accounts.clone(),
    );
    let services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(store.clone(), true))
        .with_chat_service(chat).with_account_service(accounts).with_connection_service(connections);
    let app = build_router_with_services(resolve_static_root(), services);
    let login = store.finalize_login(None, AGENT_USER, true).unwrap();
    let session = Session { cookie: common::extract_cookie(&login.set_cookie), csrf: login.csrf_token, key: AGENT_KEY.into() };

    let (status, created) = json_post(&app, &session, "/agent_connections", json!({
        "name":"audit", "kind":"opencode", "base_url":format!("http://127.0.0.1:{port}/agent"),
        "username":"opencode", "password":"dummy-password"
    })).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let check_path = format!("/agent_connections/{}/check", created["id"].as_str().unwrap());

    let server = serve_health_once(listener);
    let (status, first) = json_post(&app, &session, &check_path, json!({"expected_revision":1})).await;
    server.join().unwrap();
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["status"], "reachable");

    let (status, second) = json_post(&app, &session, &check_path, json!({"expected_revision":1})).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{second}");
    assert_eq!(second["error"], "agent_unavailable");

    let (status, list) = send(&app, Request::builder().uri("/agent_connections")
        .header(header::COOKIE, &session.cookie).header("X-Enc-Key", &session.key)
        .body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_ne!(list[0]["last_check"]["status"], "reachable", "failed check must not leave a stale reachable status: {list}");
    assert_eq!(list[0]["last_check"]["status"], "unreachable", "{list}");
}
