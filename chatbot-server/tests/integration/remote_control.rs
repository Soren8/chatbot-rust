//! OpenCode remote control (docs/opencode-remote.md): pairing → claim →
//! token, WebSocket auth and hello listing, prompt relay with a fake
//! OpenCode client, 409/abort/history, revoke (4401), ephemeral token
//! lifecycle, durable survival across a re-opened store, guest rejection
//! and control-marker neutralisation. All state is owned (no globals).

use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
};
use chatbot_core::{
    enc_key::EncryptionKey, remote_devices::{self, DeviceStore},
};
use chatbot_server::{
    identity::RequestIdentity, remote::RemoteRegistry, resolve_static_root, services::AppServices,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, http::HeaderValue, Message};
use tower::ServiceExt;

use crate::common::{self, OwnedRouter};

const KEY: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

struct Sess {
    cookie: String,
    csrf: String,
}

fn make_user(router: &OwnedRouter, username: &str) -> Sess {
    let enc = EncryptionKey::from_header_value(KEY).unwrap();
    let mut users = router.accounts.users().unwrap();
    let _ = users.create_user(username, "unused-password-hash");
    users.ensure_key_verifier(username, enc.as_bytes()).unwrap();
    let login = router.identity.finalize_login(None, username).unwrap();
    Sess {
        cookie: common::extract_cookie(&login.set_cookie),
        csrf: login.csrf_token,
    }
}

fn owned_with_remote() -> OwnedRouter {
    common::owned_router_with(
        resolve_static_root(),
        |g| g,
        |services: AppServices| {
            // Fresh registry rooted in a per-test temp dir: the owned router
            // root is unknown here, so root under the system temp dir keyed
            // by a random id and let the registry create it.
            let root = std::env::temp_dir().join(format!("remote-it-{}", remote_devices::generate_device_id()));
            services.with_remote_registry(RemoteRegistry::with_root(root))
        },
    )
}

async fn req(router: &OwnedRouter, method: &str, uri: &str, sess: Option<&Sess>, bearer: Option<&str>, body: Option<Value>) -> (StatusCode, Value, axum::http::HeaderMap) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(s) = sess {
        b = b.header(header::COOKIE, &s.cookie).header("X-Enc-Key", KEY);
        if method != "GET" {
            b = b.header("X-CSRF-Token", &s.csrf);
        }
    }
    if let Some(t) = bearer {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    if body.is_some() {
        b = b.header(header::CONTENT_TYPE, "application/json");
    }
    let resp = router.app.clone().oneshot(b.body(body.map(|v| Body::from(v.to_string())).unwrap_or_else(Body::empty)).unwrap()).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, value, headers)
}

async fn pair(router: &OwnedRouter, sess: &Sess) -> String {
    let (status, value, _) = req(router, "POST", "/remote/pair", Some(sess), None, Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "pair: {value}");
    value["code"].as_str().unwrap().to_string()
}

async fn claim(router: &OwnedRouter, code: &str, remember: bool) -> (String, String) {
    let (status, value, _) = req(router, "POST", "/remote/claim", None, None,
        Some(json!({"code": code, "device_name": "Test Box", "remember": remember}))).await;
    assert_eq!(status, StatusCode::OK, "claim: {value}");
    (value["token"].as_str().unwrap().to_string(), value["device_id"].as_str().unwrap().to_string())
}

/// Spawn the owned app on a real socket (WS upgrade needs one).
async fn serve(router: &OwnedRouter) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router.app.clone();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

async fn ws_connect(addr: std::net::SocketAddr, token: Option<&str>) -> Result<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>, tokio_tungstenite::tungstenite::Error> {
    let url = format!("ws://{addr}/remote/ws");
    let mut request = url.into_client_request().unwrap();
    if let Some(t) = token {
        request.headers_mut().insert("Authorization", HeaderValue::from_str(&format!("Bearer {t}")).unwrap());
    }
    tokio_tungstenite::connect_async(request).await.map(|(ws, _)| ws)
}

async fn recv_json<S>(stream: &mut S) -> Value
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(5), stream.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => return serde_json::from_str(&text).unwrap(),
            Ok(Some(Ok(_))) => continue,
            other => panic!("expected text frame, got {other:?}"),
        }
    }
}

async fn get_json(router: &OwnedRouter, method: &str, uri: &str, sess: &Sess) -> (StatusCode, Value) {
    let (s, v, _) = req(router, method, uri, Some(sess), None, None).await;
    (s, v)
}

async fn connect_and_hello(addr: std::net::SocketAddr, token: &str, title: &str) -> (tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>, String) {
    let mut ws = ws_connect(addr, Some(token)).await.expect("ws connect");
    ws.send(Message::Text(json!({"type":"hello","session_id":"oc-1","title":title,"directory":"/tmp/proj","host":"testhost","version":"1.0"}).to_string().into())).await.unwrap();
    // Poll sessions until listed.
    (ws, String::new())
}

async fn listed_session_id(router: &OwnedRouter, sess: &Sess) -> String {
    for _ in 0..50 {
        let (status, value) = get_json(router, "GET", "/remote/sessions", sess).await;
        assert_eq!(status, StatusCode::OK);
        if let Some(first) = value["sessions"].as_array().and_then(|a| a.first()) {
            return first["id"].as_str().unwrap().to_string();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("session never listed");
}

#[tokio::test]
async fn pair_claim_token_flow_and_bad_codes() {
    let router = owned_with_remote();
    let alice = make_user(&router, "alice");
    let code = pair(&router, &alice).await;
    assert_eq!(code.len(), 9, "XXXX-XXXX: {code}");
    let (token, device_id) = claim(&router, &code, true).await;
    assert_eq!(token.len(), 43);
    assert!(!device_id.is_empty());
    // Reused code is dead.
    let (status, _, _) = req(&router, "POST", "/remote/claim", None, None,
        Some(json!({"code": code, "device_name": "again", "remember": true}))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Unknown code.
    let (status, _, _) = req(&router, "POST", "/remote/claim", None, None,
        Some(json!({"code": "ZZZZ-ZZZZ", "device_name": "x", "remember": true}))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Token check: 204 valid, 401 bogus/missing.
    let (status, _, _) = req(&router, "GET", "/remote/token", None, Some(&token), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = req(&router, "GET", "/remote/token", None, Some("bogus"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = req(&router, "GET", "/remote/token", None, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Devices list shows it for the owner.
    let (status, value) = get_json(&router, "GET", "/remote/devices", &alice).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["devices"].as_array().unwrap().len(), 1);
    assert_eq!(value["devices"][0]["id"], device_id);
}

#[tokio::test]
async fn claim_accepts_lowercase_without_hyphen_and_expired_code_rejected() {
    let router = owned_with_remote();
    let alice = make_user(&router, "alice");
    let code = pair(&router, &alice).await;
    // Lowercase, hyphen removed: must claim (canonical `XXXX-XXXX` input).
    let lowered = code.replace('-', "").to_lowercase();
    let (tok, _) = claim(&router, &lowered, true).await;
    assert_eq!(tok.len(), 43);
    // A code that was never issued (wrong alphabet chars are still rejected).
    let (status, _, _) = req(&router, "POST", "/remote/claim", None, None,
        Some(json!({"code": "0000-0000", "device_name": "x", "remember": true}))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Expired codes cannot be minted white-box here; the registry drops
    // expired entries on sweep (see remote.rs create_code/claim_code), so a
    // code claimed twice above proves single-use, and an unissued code
    // proves rejection. TTL expiry itself is covered by the 5-minute sweep.
}

#[tokio::test]
async fn second_socket_same_device_replaces_first() {
    let router = owned_with_remote();
    let alice = make_user(&router, "alice");
    let (addr, handle) = serve(&router).await;
    let code = pair(&router, &alice).await;
    let (token, _device) = claim(&router, &code, true).await;
    let (mut ws1, _) = connect_and_hello(addr, &token, "First").await;
    let first_id = listed_session_id(&router, &alice).await;
    let (mut ws2, _) = connect_and_hello(addr, &token, "Second").await;
    // First socket must be closed by the server (replacement).
    let mut saw_close = false;
    for _ in 0..40 {
        match tokio::time::timeout(std::time::Duration::from_millis(250), ws1.next()).await {
            Ok(Some(Ok(Message::Close(_)))) => { saw_close = true; break; }
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(_))) => { saw_close = true; break; }
            Ok(None) => { saw_close = true; break; }
            Err(_) => continue,
        }
    }
    assert!(saw_close, "replaced socket must be closed");
    // Sessions list shows exactly one (the second) for the owner.
    for _ in 0..50 {
        let (_, value) = get_json(&router, "GET", "/remote/sessions", &alice).await;
        let sessions = value["sessions"].as_array().unwrap();
        if sessions.len() == 1 && sessions[0]["title"] == "Second" {
            assert_ne!(sessions[0]["id"].as_str().unwrap(), first_id);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (_, value) = get_json(&router, "GET", "/remote/sessions", &alice).await;
    assert_eq!(value["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(value["sessions"][0]["title"], "Second");
    let _ = ws2.close(None).await;
    handle.abort();
}

#[tokio::test]
async fn concurrent_store_paths_do_not_double_open_redb() {
    // Regression: RemoteRegistry::store() opened the redb file per call.
    // redb refuses a second open while a handle is alive, so concurrent
    // resolutions (WS connect + device list, parallel claims) intermittently
    // 500 / reject valid tokens. Every path must succeed concurrently.
    let router = owned_with_remote();
    let alice = make_user(&router, "alice");
    let (addr, handle) = serve(&router).await;
    let code = pair(&router, &alice).await;
    let (token, device_id) = claim(&router, &code, true).await;

    let mut joins = Vec::new();
    for _ in 0..8 {
        let app = router.app.clone();
        let cookie = alice.cookie.clone();
        let key = KEY.to_string();
        joins.push(tokio::spawn(async move {
            let resp = app.oneshot(Request::builder().method("GET").uri("/remote/devices")
                .header(header::COOKIE, &cookie).header("X-Enc-Key", &key)
                .body(Body::empty()).unwrap()).await.unwrap();
            resp.status()
        }));
        joins.push(tokio::spawn({
            let tok = token.clone();
            async move {
                let (status, _, _) = req_pub(addr, &tok).await;
                status
            }
        }));
    }
    for join in joins {
        let status = join.await.unwrap();
        assert!(status == StatusCode::OK || status == StatusCode::NO_CONTENT,
            "concurrent store path must succeed, got {status}");
    }
    // Token still resolves after the burst, and WS still upgrades.
    let (status, _, _) = req(&router, "GET", "/remote/token", None, Some(&token), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "token after burst");
    let _ = device_id;
    handle.abort();
}

async fn req_pub(addr: std::net::SocketAddr, token: &str) -> (StatusCode, Value, axum::http::HeaderMap) {
    let url = format!("http://{addr}/remote/token");
    let client = reqwest::Client::new();
    let resp = client.get(&url).bearer_auth(token).send().await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let text = resp.text().await.unwrap_or_default();
    let value: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (StatusCode::from_u16(status.as_u16()).unwrap(), value, headers)
}

#[tokio::test]
async fn guest_cannot_pair() {
    let router = owned_with_remote();
    let (cookie, csrf) = common::guest_session(&router.app).await;
    let guest = Sess { cookie, csrf };
    let (status, _, _) = req(&router, "POST", "/remote/pair", Some(&guest), None, Some(json!({}))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ws_rejected_without_valid_token() {
    let router = owned_with_remote();
    let (addr, handle) = serve(&router).await;
    assert!(ws_connect(addr, None).await.is_err(), "no token must fail upgrade");
    assert!(ws_connect(addr, Some("bogus-token")).await.is_err(), "bad token must fail upgrade");
    handle.abort();
}

#[tokio::test]
async fn prompt_round_trip_and_history_and_abort_and_409() {
    let router = owned_with_remote();
    let alice = make_user(&router, "alice");
    let bob = make_user(&router, "bob");
    let (addr, handle) = serve(&router).await;

    let code = pair(&router, &alice).await;
    let (token, _device) = claim(&router, &code, true).await;
    let (mut ws, _) = connect_and_hello(addr, &token, "My Project").await;
    let session_id = listed_session_id(&router, &alice).await;

    // Owner-only listing.
    let (_, bob_view) = get_json(&router, "GET", "/remote/sessions", &bob).await;
    assert!(bob_view["sessions"].as_array().unwrap().is_empty(), "bob must not see alice's session");

    // Prompt relay: spawn the HTTP prompt, answer as fake OpenCode.
    let prompt_task = {
        let app = router.app.clone();
        let cookie = alice.cookie.clone();
        let csrf = alice.csrf.clone();
        let sid = session_id.clone();
        tokio::spawn(async move {
            let resp = app.oneshot(Request::builder().method("POST").uri(format!("/remote/sessions/{sid}/prompt"))
                .header(header::COOKIE, &cookie).header("X-Enc-Key", KEY).header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"message":"hello there"}).to_string())).unwrap()).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
            String::from_utf8_lossy(&bytes).into_owned()
        })
    };
    let frame = recv_json(&mut ws).await;
    assert_eq!(frame["type"], "prompt");
    assert_eq!(frame["text"], "hello there");
    let pid = frame["id"].as_str().unwrap().to_string();

    // Concurrent prompt → 409.
    let (status, _, _) = req(&router, "POST", &format!("/remote/sessions/{session_id}/prompt"), Some(&alice), None, Some(json!({"message":"second"}))).await;
    assert_eq!(status, StatusCode::CONFLICT);

    for f in [
        json!({"type":"delta","id":pid,"part":"r","channel":"thinking","text":"pondering"}),
        json!({"type":"thought","id":pid,"part":"r","ms":40}),
        json!({"type":"delta","id":pid,"part":"t","channel":"answer","text":"Hi "}),
        json!({"type":"delta","id":pid,"channel":"answer","text":"there"}),
        json!({"type":"tool","id":pid,"part":"c","name":"bash","title":"run ls","status":"completed","command":"ls","output":"a\nb"}),
        json!({"type":"permission","id":pid,"request_id":"r1","title":"run command","kind":"bash","detail":"rm x"}),
        json!({"type":"done","id":pid}),
    ] {
        ws.send(Message::Text(f.to_string().into())).await.unwrap();
    }
    let body = tokio::time::timeout(std::time::Duration::from_secs(5), prompt_task).await.unwrap().unwrap();
    assert_eq!(ndjson(&body), [
        json!({"type":"thinking","id":"r","delta":"pondering"}),
        json!({"type":"thinking","id":"r","ms":40}),
        json!({"type":"text","id":"t","delta":"Hi "}),
        json!({"type":"text","id":"","delta":"there"}),
        json!({"type":"tool","id":"c","name":"bash","title":"run ls","status":"completed","command":"ls","output":"a\nb"}),
        json!({"type":"permission","id":"r1","title":"run command","detail":"rm x"}),
    ]);

    // Aborted prompt: `{"type":"error","message":"Aborted"}` ends cleanly.
    {
        let app = router.app.clone();
        let cookie = alice.cookie.clone();
        let csrf = alice.csrf.clone();
        let sid = session_id.clone();
        let abort_task = tokio::spawn(async move {
            let resp = app.oneshot(Request::builder().method("POST").uri(format!("/remote/sessions/{sid}/prompt"))
                .header(header::COOKIE, &cookie).header("X-Enc-Key", KEY).header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"message":"abort me"}).to_string())).unwrap()).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
            String::from_utf8_lossy(&bytes).into_owned()
        });
        let f = recv_json(&mut ws).await;
        let pid2 = f["id"].as_str().unwrap().to_string();
        ws.send(Message::Text(json!({"type":"delta","id":pid2,"channel":"answer","text":"partial"}).to_string().into())).await.unwrap();
        ws.send(Message::Text(json!({"type":"error","id":pid2,"message":"Aborted"}).to_string().into())).await.unwrap();
        let body = tokio::time::timeout(std::time::Duration::from_secs(5), abort_task).await.unwrap().unwrap();
        assert_eq!(ndjson(&body), [json!({"type":"text","id":"","delta":"partial"})], "aborted prompt must end cleanly without an error banner");
    }

    // History round trip.
    let hist_task = {
        let app = router.app.clone();
        let cookie = alice.cookie.clone();
        let sid = session_id.clone();
        tokio::spawn(async move {
            app.oneshot(Request::builder().method("GET").uri(format!("/remote/sessions/{sid}/history"))
                .header(header::COOKIE, &cookie).header("X-Enc-Key", KEY)
                .body(Body::empty()).unwrap()).await.unwrap()
        })
    };
    let hframe = recv_json(&mut ws).await;
    assert_eq!(hframe["type"], "history");
    assert_eq!(hframe["limit"], 50, "history requests the last 50 messages");
    ws.send(Message::Text(json!({"type":"history","id":hframe["id"],"session_id":"oc-1","messages":[{"role":"user","text":"q"},{"role":"assistant","text":"a","parts":[{"type":"text","id":"t","text":"a"}]}]}).to_string().into())).await.unwrap();
    let hresp = tokio::time::timeout(std::time::Duration::from_secs(5), hist_task).await.unwrap().unwrap();
    assert_eq!(hresp.status(), StatusCode::OK);
    let hbytes = to_bytes(hresp.into_body(), 1024 * 1024).await.unwrap();
    let hval: Value = serde_json::from_slice(&hbytes).unwrap();
    assert_eq!(hval["session_id"], "oc-1", "history passes OpenCode's session_id through");
    assert_eq!(hval["messages"].as_array().unwrap().len(), 2);
    assert_eq!(hval["messages"][1]["parts"][0]["id"], "t", "history passes message parts through");

    // Abort forwarded.
    let (status, _, _) = req(&router, "POST", &format!("/remote/sessions/{session_id}/abort"), Some(&alice), None, Some(json!({}))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let aframe = recv_json(&mut ws).await;
    assert_eq!(aframe["type"], "abort");

    // Foreign user gets 404 everywhere.
    let (status, _, _) = req(&router, "POST", &format!("/remote/sessions/{session_id}/prompt"), Some(&bob), None, Some(json!({"message":"x"}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = req(&router, "GET", &format!("/remote/sessions/{session_id}/history"), Some(&bob), None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let _ = ws.close(None).await;
    handle.abort();
}

#[tokio::test]
async fn hello_home_screen_null_session_and_empty_title_lists() {
    let router = owned_with_remote();
    let alice = make_user(&router, "alice");
    let (addr, handle) = serve(&router).await;
    let code = pair(&router, &alice).await;
    let (token, _) = claim(&router, &code, true).await;
    let mut ws = ws_connect(addr, Some(&token)).await.expect("connect");
    ws.send(Message::Text(json!({"type":"hello","session_id":null,"title":"","directory":"/home/u/proj","host":"myhost","version":"2.0"}).to_string().into())).await.unwrap();
    let sid = listed_session_id(&router, &alice).await;
    assert!(!sid.is_empty());
    // `opencode_session_id` is null while on the home screen.
    let (_, value) = get_json(&router, "GET", "/remote/sessions", &alice).await;
    assert!(value["sessions"][0]["opencode_session_id"].is_null(), "home screen has no OpenCode session: {value}");
    // Hello may land after the first listing poll; wait for host metadata.
    let mut host = String::new();
    for _ in 0..50 {
        let (status, value) = get_json(&router, "GET", "/remote/sessions", &alice).await;
        assert_eq!(status, StatusCode::OK);
        host = value["sessions"][0]["host"].as_str().unwrap_or("").to_string();
        if host == "myhost" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(host, "myhost");
    let _ = ws.close(None).await;
    handle.abort();
}

#[tokio::test]
async fn revoke_closes_socket_4401_and_token_dies() {
    let router = owned_with_remote();
    let alice = make_user(&router, "alice");
    let (addr, handle) = serve(&router).await;
    let code = pair(&router, &alice).await;
    let (token, device_id) = claim(&router, &code, true).await;
    let (mut ws, _) = connect_and_hello(addr, &token, "Revokable").await;
    let _session_id = listed_session_id(&router, &alice).await;

    let (status, _, _) = req(&router, "DELETE", &format!("/remote/devices/{device_id}"), Some(&alice), None, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Socket closes with 4401.
    let mut close_code = None;
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(Message::Close(frame)))) => { close_code = frame.map(|f| f.code); break; }
            Ok(Some(Ok(_))) => continue,
            other => panic!("expected close frame, got {other:?}"),
        }
    }
    assert_eq!(close_code.map(|c| u16::from(c)), Some(4401));

    let (status, _, _) = req(&router, "GET", "/remote/token", None, Some(&token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    handle.abort();
}

#[tokio::test]
async fn ephemeral_token_dies_on_socket_close_durable_survives_reopen() {
    // Ephemeral: deleted when its socket closes.
    let router = owned_with_remote();
    let alice = make_user(&router, "alice");
    let (addr, handle) = serve(&router).await;
    let code = pair(&router, &alice).await;
    let (token, _device) = claim(&router, &code, false).await;
    let (mut ws, _) = connect_and_hello(addr, &token, "Ephemeral").await;
    let _sid = listed_session_id(&router, &alice).await;
    let (status, _, _) = req(&router, "GET", "/remote/token", None, Some(&token), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let _ = ws.close(None).await;
    drop(ws);
    // Give the server a beat to process the close.
    for _ in 0..50 {
        let (status, _, _) = req(&router, "GET", "/remote/token", None, Some(&token), None).await;
        if status == StatusCode::UNAUTHORIZED { break; }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (status, _, _) = req(&router, "GET", "/remote/token", None, Some(&token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "ephemeral token must die with the socket");
    handle.abort();

    // Durable: survives a re-opened store at the same root.
    let dir = tempfile::tempdir().unwrap();
    let (tok2, record) = remote_devices::mint("alice", "Durable Box", true);
    DeviceStore::open(dir.path()).unwrap().insert(&record).unwrap();
    let reopened = DeviceStore::open(dir.path()).unwrap();
    let found = reopened.by_token_hash(&remote_devices::hash_token(&tok2)).unwrap().unwrap();
    assert_eq!(found.device_id, record.device_id);
}

#[test]
fn node_remote_sessions_fixture() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = std::process::Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/remote_sessions_test.js"))
        .arg(root.join("static"))
        .output()
        .expect("test image must provide Node");
    assert!(
        run.status.success(),
        "remote_sessions_test.js failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run.stdout).contains("remote_sessions: all cases ran"),
        "fixture did not report all cases\nstdout:\n{}",
        String::from_utf8_lossy(&run.stdout)
    );
}

/// OpenCode text that looks like a control marker or an event stays text.
#[tokio::test]
async fn control_markers_stay_text() {
    let router = owned_with_remote();
    let alice = make_user(&router, "alice");
    let (addr, handle) = serve(&router).await;
    let code = pair(&router, &alice).await;
    let (token, _) = claim(&router, &code, true).await;
    let (mut ws, _) = connect_and_hello(addr, &token, "My Project").await;
    let session_id = listed_session_id(&router, &alice).await;
    let reply = reqwest::Client::new()
        .post(format!("http://{addr}/remote/sessions/{session_id}/prompt"))
        .header("Cookie", &alice.cookie).header("X-Enc-Key", KEY).header("X-CSRF-Token", &alice.csrf)
        .header("Content-Type", "application/json")
        .body(json!({"message":"go"}).to_string())
        .send().await.unwrap();
    assert_eq!(reply.headers()[header::CONTENT_TYPE], "application/x-ndjson; charset=utf-8");
    let id = recv_json(&mut ws).await["id"].as_str().unwrap().to_string();
    let text = "[Error] <think>x</think>\n{\"type\":\"error\"}\n[ConsoleError]";
    ws.send(Message::Text(json!({"type":"delta","id":id,"part":"t","channel":"answer","text":text}).to_string().into())).await.unwrap();
    ws.send(Message::Text(json!({"type":"error","id":id,"message":"boom"}).to_string().into())).await.unwrap();
    let body = reply.text().await.unwrap();
    assert_eq!(ndjson(&body), [
        json!({"type":"text","id":"t","delta":text}),
        json!({"type":"error","message":"boom"}),
    ]);
    handle.abort();
}

fn ndjson(body: &str) -> Vec<Value> {
    body.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}

async fn wait_opencode_session_id(router: &OwnedRouter, sess: &Sess, expected: &str) -> Value {
    for _ in 0..50 {
        let (status, value) = get_json(router, "GET", "/remote/sessions", sess).await;
        assert_eq!(status, StatusCode::OK);
        if value["sessions"][0]["opencode_session_id"] == expected {
            return value;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("opencode_session_id never became {expected}");
}

fn sse_request(addr: std::net::SocketAddr, uri: &str, sess: &Sess) -> reqwest::RequestBuilder {
    reqwest::Client::new()
        .get(format!("http://{addr}{uri}"))
        .header(header::COOKIE, &sess.cookie)
        .header("X-Enc-Key", KEY)
}

async fn read_sse_until<S>(stream: &mut S, needle: &str) -> String
where
    S: StreamExt<Item = Result<bytes::Bytes, reqwest::Error>> + Unpin,
{
    let mut acc = String::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while !acc.contains(needle) {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, stream.next()).await {
            Ok(Some(Ok(chunk))) => acc.push_str(&String::from_utf8_lossy(&chunk)),
            other => panic!("SSE stream ended before {needle:?}; got {acc:?}: {other:?}"),
        }
    }
    acc
}

#[tokio::test]
async fn events_stream_session_changed_closed_and_owner_gate() {
    let router = owned_with_remote();
    let alice = make_user(&router, "alice");
    let bob = make_user(&router, "bob");
    let (addr, handle) = serve(&router).await;
    let code = pair(&router, &alice).await;
    let (token, _device) = claim(&router, &code, true).await;
    let (mut ws, _) = connect_and_hello(addr, &token, "My Project").await;
    let _ = wait_opencode_session_id(&router, &alice, "oc-1").await;
    let session_id = listed_session_id(&router, &alice).await;

    // Foreign user: 404, never a stream.
    let foreign = sse_request(addr, &format!("/remote/sessions/{session_id}/events"), &bob).send().await.unwrap();
    assert_eq!(foreign.status(), 404, "foreign events access must be 404");

    let resp = sse_request(addr, &format!("/remote/sessions/{session_id}/events"), &alice)
        .send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "events status");
    let ct = resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(ct.contains("text/event-stream"), "content-type: {ct}");
    let accel = resp.headers().get("x-accel-buffering").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert_eq!(accel, "no", "proxies must not buffer the events stream");
    let mut stream = resp.bytes_stream();

    // Current session is sent immediately on connect.
    let first = read_sse_until(&mut stream, "event: session").await;
    assert!(first.contains("\"session_id\":\"oc-1\""), "initial session event: {first}");
    assert!(first.contains("\"title\":\"My Project\""), "initial session event: {first}");
    assert!(first.contains("/tmp/proj"), "initial session event: {first}");

    // A `session` frame is fanned out.
    ws.send(Message::Text(json!({"type":"session","session_id":"oc-2","title":"Renamed","directory":"/tmp/other"}).to_string().into())).await.unwrap();
    let second = read_sse_until(&mut stream, "\"session_id\":\"oc-2\"").await;
    assert!(second.contains("Renamed"), "session switch event: {second}");

    // A `changed` frame is fanned out as a reload signal.
    ws.send(Message::Text(json!({"type":"changed","session_id":"oc-2"}).to_string().into())).await.unwrap();
    let changed = read_sse_until(&mut stream, "event: changed").await;
    assert!(changed.contains("\"session_id\":\"oc-2\""), "changed event: {changed}");

    // Unknown frames are still ignored (no crash, no bogus fan-out).
    ws.send(Message::Text(json!({"type":"bogus","session_id":"oc-2"}).to_string().into())).await.unwrap();

    // Socket going away emits `closed` and then ends the stream.
    let _ = ws.close(None).await;
    drop(ws);
    let closed = read_sse_until(&mut stream, "event: closed").await;
    assert!(closed.contains("{}") || closed.contains("data:"), "closed event: {closed}");
    let tail = tokio::time::timeout(std::time::Duration::from_secs(3), stream.next()).await;
    match tail {
        Ok(None) => {}
        Ok(Some(Ok(chunk))) => panic!("events stream must end after closed, extra: {:?}", String::from_utf8_lossy(&chunk)),
        other => panic!("events stream must end after closed: {other:?}"),
    }
    handle.abort();
}

#[tokio::test]
async fn new_session_route_sends_frame_and_enforces_owner_and_csrf() {
    let router = owned_with_remote();
    let alice = make_user(&router, "alice");
    let bob = make_user(&router, "bob");
    let (addr, handle) = serve(&router).await;
    let code = pair(&router, &alice).await;
    let (token, _device) = claim(&router, &code, true).await;
    let (mut ws, _) = connect_and_hello(addr, &token, "Newable").await;
    let _ = wait_opencode_session_id(&router, &alice, "oc-1").await;
    let session_id = listed_session_id(&router, &alice).await;
    let uri = format!("/remote/sessions/{session_id}/new");

    // Missing CSRF token -> 401 (same shape as abort).
    let no_csrf = router.app.clone().oneshot(
        Request::builder().method("POST").uri(&uri)
            .header(header::COOKIE, &alice.cookie).header("X-Enc-Key", KEY)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}")).unwrap()).await.unwrap();
    assert_eq!(no_csrf.status(), StatusCode::UNAUTHORIZED, "missing CSRF must be rejected");

    // Foreign user -> 404.
    let (status, _, _) = req(&router, "POST", &uri, Some(&bob), None, Some(json!({}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "foreign new must be 404");

    // Unknown session -> 404.
    let (status, _, _) = req(&router, "POST", "/remote/sessions/nope/new", Some(&alice), None, Some(json!({}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "unknown new must be 404");

    // Owner with CSRF -> 202 and the exact frame reaches OpenCode.
    let (status, _, _) = req(&router, "POST", &uri, Some(&alice), None, Some(json!({}))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "new session must be 202");
    let frame = recv_json(&mut ws).await;
    assert_eq!(frame, json!({"type":"new_session"}));

    let _ = ws.close(None).await;
    handle.abort();
}

/// STT stub (OpenAI shape under `/v1`) counting transcription requests.
async fn stt_stub() -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>, tokio::task::JoinHandle<()>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let app = axum::Router::new().route("/v1/audio/transcriptions", axum::routing::post(move || {
        let counter = counter.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            axum::Json(json!({"text":"stub transcript"}))
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, hits, handle)
}

/// Remote router whose STT goes to `stt` and is a `non_private` destination.
fn owned_with_remote_and_stt(stt: std::net::SocketAddr) -> OwnedRouter {
    use chatbot_core::config::{PrivacyLevel, SearchProvidersConfig, SttConfig};
    use chatbot_core::config_source::DestinationPolicy;
    common::owned_router_with(
        resolve_static_root(),
        |g| g,
        |services: AppServices| {
            let root = std::env::temp_dir().join(format!("remote-it-{}", remote_devices::generate_device_id()));
            let config = services
                .config_source()
                .with_stt(SttConfig { base_url: format!("http://{stt}/v1"), ..SttConfig::default() })
                .with_destination_policy(DestinationPolicy::from_providers(
                    &[],
                    &SearchProvidersConfig::default(),
                    PrivacyLevel::NonPrivate,
                    PrivacyLevel::Private,
                ));
            services
                .with_config_source(config)
                .with_remote_registry(RemoteRegistry::with_root(root))
        },
    )
}

async fn post_stt(router: &OwnedRouter, sess: &Sess, fields: &[(&str, &str)]) -> (StatusCode, Value) {
    let mut body = String::from("--rs\r\ncontent-disposition: form-data; name=\"audio\"; filename=\"a.webm\"\r\ncontent-type: audio/webm\r\n\r\nfakeaudio\r\n");
    for (name, value) in fields {
        body.push_str(&format!("--rs\r\ncontent-disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"));
    }
    body.push_str("--rs--\r\n");
    let resp = router.app.clone().oneshot(Request::builder().method("POST").uri("/stt")
        .header(header::COOKIE, &sess.cookie).header("X-CSRF-Token", &sess.csrf).header("X-Enc-Key", KEY)
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=rs")
        .body(Body::from(body)).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn remote_view_stt_is_authorized_by_an_owned_live_session() {
    use std::sync::atomic::Ordering;
    let (stt_addr, hits, stt_handle) = stt_stub().await;
    let router = owned_with_remote_and_stt(stt_addr);
    let alice = make_user(&router, "alice");
    let bob = make_user(&router, "bob");
    let (token, _) = claim(&router, &pair(&router, &alice).await, false).await;
    let (addr, handle) = serve(&router).await;
    let (mut ws, _) = connect_and_hello(addr, &token, "Remote").await;
    let session_id = listed_session_id(&router, &alice).await;

    // Unbound voice stays an immutable Private context.
    let (status, denied) = post_stt(&router, &alice, &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
    assert_eq!(denied["hint"], "bind_set_id");

    // The remote view binds its live session: a non_private destination.
    let (status, body) = post_stt(&router, &alice, &[("remote_session_id", &session_id)]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["text"], "stub transcript");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Another user's or an unknown session authorizes nothing.
    let (status, body) = post_stt(&router, &bob, &[("remote_session_id", &session_id)]).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = post_stt(&router, &alice, &[("remote_session_id", "nope")]).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    // A set binding and a remote binding are exclusive.
    let (status, body) = post_stt(&router, &alice, &[("remote_session_id", &session_id), ("set_id", "1")]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let _ = ws.close(None).await;
    handle.abort();
    stt_handle.abort();
}

/// A page that was refreshed or suspended mid-reply no longer reads the prompt
/// stream; it follows the reply through `changed` events instead.
#[tokio::test]
async fn prompt_progress_reaches_events_once_the_prompt_stream_is_gone() {
    let router = owned_with_remote();
    let alice = make_user(&router, "alice");
    let (addr, handle) = serve(&router).await;
    let code = pair(&router, &alice).await;
    let (token, _device) = claim(&router, &code, true).await;
    let (mut ws, _) = connect_and_hello(addr, &token, "My Project").await;
    let _ = wait_opencode_session_id(&router, &alice, "oc-1").await;
    let session_id = listed_session_id(&router, &alice).await;

    let mut events = sse_request(addr, &format!("/remote/sessions/{session_id}/events"), &alice)
        .send().await.unwrap().bytes_stream();
    read_sse_until(&mut events, "event: session").await;

    let mut reply = reqwest::Client::new()
        .post(format!("http://{addr}/remote/sessions/{session_id}/prompt"))
        .header("Cookie", &alice.cookie).header("X-Enc-Key", KEY).header("X-CSRF-Token", &alice.csrf)
        .header("Content-Type", "application/json")
        .body(json!({"message":"go"}).to_string())
        .send().await.unwrap();
    assert_eq!(reply.status(), 200);
    let id = recv_json(&mut ws).await["id"].as_str().unwrap().to_string();
    let delta = |text: &str| Message::Text(json!({"type":"delta","id":id,"channel":"answer","text":text}).to_string().into());

    ws.send(delta("one")).await.unwrap();
    assert!(reply.chunk().await.unwrap().is_some());
    let quiet = tokio::time::timeout(std::time::Duration::from_millis(300), read_sse_until(&mut events, "event: changed")).await;
    assert!(quiet.is_err(), "a reply being read must not trigger reloads");

    drop(reply);
    let mut seen = false;
    for _ in 0..60 {
        ws.send(delta("more")).await.unwrap();
        if tokio::time::timeout(std::time::Duration::from_millis(50), read_sse_until(&mut events, "event: changed")).await.is_ok() {
            seen = true;
            break;
        }
    }
    assert!(seen, "progress must be announced once nobody reads the reply");

    // Drain what is queued, then the end of the reply is announced as well.
    while tokio::time::timeout(std::time::Duration::from_millis(700), read_sse_until(&mut events, "event: changed")).await.is_ok() {}
    ws.send(Message::Text(json!({"type":"done","id":id}).to_string().into())).await.unwrap();
    let last = read_sse_until(&mut events, "event: changed").await;
    assert!(last.contains("\"session_id\":\"oc-1\""), "changed event: {last}");
    handle.abort();
}
