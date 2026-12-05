//! Cross-user access on one router: user B, with B's own valid session, CSRF
//! token and encryption key, targets user A's set through every set/history
//! route. Routes keyed by `set_id` must reject B; routes keyed by name resolve
//! in B's own namespace by design. In every case A's set must be unchanged
//! and nothing of A's content may reach B, in the response or in B's sets.
//!
//! Each `set_id` row is also sent by A on a fresh fixture and must succeed,
//! which proves the body is valid and B's rejection came from ownership.

use std::io::Cursor;

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chatbot_core::{
    enc_key::EncryptionKey,
    history::{SetSnapshot, SetSummary},
};
use chatbot_server::resolve_static_root;
use image::{DynamicImage, ImageBuffer, ImageFormat, Rgb};
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::common::{self, OwnedRouter};

/// Fernet-format keys (base64url of 32 bytes), as clients derive them.
const KEY_A: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const KEY_B: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
const SET_NAME: &str = "Alpha Hidden Name";
const ANSWER: &str = "ALPHA-ANSWER-SECRET";
const MEMORY: &str = "ALPHA-MEMORY-SECRET";
const PROMPT: &str = "ALPHA-PROMPT-SECRET";

struct Session {
    cookie: String,
    csrf: String,
    key: Option<&'static str>,
}

struct Fixture {
    router: OwnedRouter,
    alice: Session,
    bob: Session,
    set_id: String,
    version: u64,
    user_message: String,
}

fn png_data_url() -> String {
    let image = DynamicImage::ImageRgb8(ImageBuffer::from_pixel(8, 8, Rgb([200, 30, 60])));
    let mut bytes = Cursor::new(Vec::new());
    image.write_to(&mut bytes, ImageFormat::Png).unwrap();
    format!("data:image/png;base64,{}", STANDARD.encode(bytes.into_inner()))
}

fn login(router: &OwnedRouter, username: &str, key: &'static str) -> Session {
    let enc = EncryptionKey::from_header_value(key).unwrap();
    let mut users = router.accounts.users().unwrap();
    users.create_user(username, "unused-password-hash").unwrap();
    users.ensure_key_verifier(username, enc.as_bytes()).unwrap();
    let login = router.identity.finalize_login(None, username).unwrap();
    Session { cookie: common::extract_cookie(&login.set_cookie), csrf: login.csrf_token, key: Some(key) }
}

fn fixture() -> Fixture {
    let router = common::owned_router(resolve_static_root());
    let alice = login(&router, "alice", KEY_A);
    let bob = login(&router, "bob", KEY_B);
    let key = EncryptionKey::from_header_value(KEY_A).unwrap();
    let history = router.chat.history().unwrap();
    history.ensure_default_set_id("alice", &key).unwrap();
    let summary = history.create_set("alice", SET_NAME, &key).unwrap();
    let id = summary.set_id;
    let user_message = format!("alpha question [IMAGE:{}]", png_data_url());
    let version = history.append_pair("alice", id, summary.version, &user_message, ANSWER, &key).unwrap();
    let version = history.update_memory("alice", id, version, MEMORY, &key).unwrap();
    let version = history.update_system_prompt("alice", id, version, PROMPT, &key).unwrap();
    Fixture { router, alice, bob, set_id: id.to_string(), version: version.get(), user_message }
}

struct Reply {
    status: StatusCode,
    content_type: String,
    text: String,
    json: Value,
}

impl Reply {
    fn succeeded(&self) -> bool {
        self.status.is_success() && self.json["status"] != "error"
    }
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text: String = self.text.chars().take(300).collect();
        write!(f, "{} {} {text}", self.status, self.content_type)
    }
}

async fn send(f: &Fixture, session: Option<&Session>, key: Option<&str>, method: &str, uri: &str, payload: Option<Value>) -> Reply {
    let mut builder = Request::builder().method(method).uri(uri).header(header::CONTENT_TYPE, "application/json");
    if let Some(session) = session {
        builder = builder.header(header::COOKIE, &session.cookie).header("X-CSRF-Token", &session.csrf);
    }
    if let Some(key) = key {
        builder = builder.header("X-Enc-Key", key);
    }
    let body = payload.map(|p| Body::from(p.to_string())).unwrap_or_else(Body::empty);
    let response = f.router.app.clone().oneshot(builder.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Reply { status, content_type, text, json }
}

async fn as_session(f: &Fixture, session: &Session, method: &str, uri: &str, payload: Option<Value>) -> Reply {
    send(f, Some(session), session.key, method, uri, payload).await
}

/// A's sets, plus A's target set in full.
fn alice_state(f: &Fixture) -> (Vec<SetSummary>, SetSnapshot) {
    let key = EncryptionKey::from_header_value(KEY_A).unwrap();
    let history = f.router.chat.history().unwrap();
    let id = chatbot_core::history::SetId::parse(&f.set_id).unwrap();
    (history.list_sets("alice", &key).unwrap(), history.load("alice", id, &key).unwrap())
}

/// Serialized content of every set B owns.
fn bob_content(f: &Fixture) -> String {
    let key = EncryptionKey::from_header_value(KEY_B).unwrap();
    let history = f.router.chat.history().unwrap();
    history
        .list_sets("bob", &key)
        .unwrap()
        .into_iter()
        .map(|summary| serde_json::to_string(&history.load("bob", summary.set_id, &key).unwrap()).unwrap())
        .collect()
}

fn leaks(text: &str) -> bool {
    [ANSWER, MEMORY, PROMPT].iter().any(|secret| text.contains(secret))
}

struct Row {
    name: &'static str,
    method: &'static str,
    /// POST path, or `/history_image` for the GET image route (with `query`).
    path: &'static str,
    query: &'static str,
    body: fn(&Fixture) -> Option<Value>,
    /// Keyed by name: resolves in the caller's namespace by design.
    by_name: bool,
}

impl Row {
    fn uri(&self, f: &Fixture) -> String {
        if self.path == "/history_image" {
            format!("/history_image/{}/{}/0/0{}", f.set_id, f.version, self.query)
        } else {
            self.path.into()
        }
    }
}

fn rows() -> Vec<Row> {
    let row = |name: &'static str, path: &'static str, body: fn(&Fixture) -> Option<Value>, by_name: bool| Row { name, method: "POST", path, query: "", body, by_name };
    vec![
        row("load_set by id", "/load_set", |f| Some(json!({"set_id": f.set_id})), false),
        row("delete_set by id", "/delete_set", |f| Some(json!({"set_id": f.set_id, "expected_version": f.version})), false),
        row("rename_set by id", "/rename_set",
            |f| Some(json!({"set_id": f.set_id, "new_name": "Renamed By Intruder", "expected_version": f.version})), false),
        row("set_privacy", "/set_privacy",
            |f| Some(json!({"set_id": f.set_id, "expected_version": f.version, "privacy_level": "standard"})), false),
        row("fork_set by id", "/fork_set",
            |f| Some(json!({"set_id": f.set_id, "expected_version": f.version, "pair_index": 0, "new_name": "Intruder Fork"})), false),
        row("history_pair by id", "/history_pair", |f| Some(json!({"set_id": f.set_id, "pair_index": 0})), false),
        row("history_pair image by id", "/history_pair",
            |f| Some(json!({"set_id": f.set_id, "pair_index": 0, "image_index": 0})), false),
        row("delete_message by id", "/delete_message",
            |f| Some(json!({"set_id": f.set_id, "pair_index": 0, "user_message": f.user_message, "expected_version": f.version})), false),
        row("update_memory by id", "/update_memory",
            |f| Some(json!({"set_id": f.set_id, "memory": "planted", "expected_version": f.version})), false),
        row("update_system_prompt by id", "/update_system_prompt",
            |f| Some(json!({"set_id": f.set_id, "system_prompt": "planted", "expected_version": f.version})), false),
        row("reset_chat by id", "/reset_chat", |f| Some(json!({"set_id": f.set_id, "expected_version": f.version})), false),
        Row { name: "history_image", method: "GET", path: "/history_image", query: "", body: |_| None, by_name: false },
        Row { name: "history_image thumb", method: "GET", path: "/history_image", query: "?size=thumb", body: |_| None,
            by_name: false },
        row("load_set by name", "/load_set", |_| Some(json!({"set_name": SET_NAME})), true),
        row("delete_set by name", "/delete_set", |_| Some(json!({"set_name": SET_NAME})), true),
        row("rename_set by name", "/rename_set", |_| Some(json!({"old_name": SET_NAME, "new_name": "Renamed By Intruder"})), true),
        row("fork_set by name", "/fork_set", |_| Some(json!({"set_name": SET_NAME, "pair_index": 0, "new_name": "Intruder Fork"})), true),
        row("history_pair by name", "/history_pair", |_| Some(json!({"set_name": SET_NAME, "pair_index": 0})), true),
        row("delete_message by name", "/delete_message",
            |f| Some(json!({"set_name": SET_NAME, "pair_index": 0, "user_message": f.user_message})), true),
        row("update_memory by name", "/update_memory", |_| Some(json!({"set_name": SET_NAME, "memory": "planted"})), true),
        row("update_system_prompt by name", "/update_system_prompt",
            |_| Some(json!({"set_name": SET_NAME, "system_prompt": "planted"})), true),
        row("reset_chat by name", "/reset_chat", |_| Some(json!({"set_name": SET_NAME})), true),
    ]
}

#[tokio::test]
async fn another_user_cannot_read_or_change_a_set_through_any_set_route() {
    let f = fixture();
    let before = alice_state(&f);
    let mut failures = Vec::new();
    for row in rows() {
        let uri = row.uri(&f);
        let reply = as_session(&f, &f.bob, row.method, &uri, (row.body)(&f)).await;
        if !row.by_name && reply.succeeded() {
            failures.push(format!("{}: bob was not rejected: {reply:?}", row.name));
        }
        if !row.by_name && (reply.content_type.starts_with("image/") || reply.text.contains(SET_NAME)) {
            failures.push(format!("{}: response carries alice's set: {reply:?}", row.name));
        }
        if leaks(&reply.text) {
            failures.push(format!("{}: response leaks alice's content: {reply:?}", row.name));
        }
        if alice_state(&f) != before {
            failures.push(format!("{}: alice's set changed after bob's request ({reply:?})", row.name));
        }
        if leaks(&bob_content(&f)) {
            failures.push(format!("{}: alice's content was copied into bob's sets", row.name));
        }
    }
    assert!(failures.is_empty(), "cross-user set access:\n{}", failures.join("\n"));

    let loaded = as_session(&f, &f.alice, "POST", "/load_set", Some(json!({"set_id": f.set_id}))).await;
    assert_eq!(loaded.status, StatusCode::OK, "{loaded:?}");
    assert_eq!(loaded.json["name"], SET_NAME);
    assert_eq!(loaded.json["privacy_level"], "private");
    assert_eq!(loaded.json["version"], f.version);
    assert_eq!(loaded.json["memory"], MEMORY);
    assert_eq!(loaded.json["system_prompt"], PROMPT);
    assert_eq!(loaded.json["history"], json!([[f.user_message, ANSWER]]));
    let image = as_session(&f, &f.alice, "GET", &format!("/history_image/{}/{}/0/0", f.set_id, f.version), None).await;
    assert_eq!((image.status, image.content_type.as_str()), (StatusCode::OK, "image/png"), "{image:?}");
}

#[tokio::test]
async fn the_owner_succeeds_with_each_set_id_request_the_other_user_was_denied() {
    let mut failures = Vec::new();
    for row in rows().into_iter().filter(|row| !row.by_name) {
        let f = fixture();
        let reply = as_session(&f, &f.alice, row.method, &row.uri(&f), (row.body)(&f)).await;
        if !reply.succeeded() {
            failures.push(format!("{}: alice's own request failed: {reply:?}", row.name));
        }
    }
    assert!(failures.is_empty(), "owner controls:\n{}", failures.join("\n"));
}

#[tokio::test]
async fn history_image_rejects_guests_and_missing_or_wrong_keys() {
    let f = fixture();
    let (guest_cookie, guest_csrf) = common::guest_session(&f.router.app).await;
    let guest = Session { cookie: guest_cookie, csrf: guest_csrf, key: None };
    let uri = format!("/history_image/{}/{}/0/0", f.set_id, f.version);
    let cases: [(&str, Option<&Session>, Option<&str>); 5] = [
        ("guest with alice's key", Some(&guest), Some(KEY_A)),
        ("guest without a key", Some(&guest), None),
        ("alice without a key", Some(&f.alice), None),
        ("alice with bob's key", Some(&f.alice), Some(KEY_B)),
        ("no session with alice's key", None, Some(KEY_A)),
    ];
    let mut failures = Vec::new();
    for (name, session, key) in cases {
        let reply = send(&f, session, key, "GET", &uri, None).await;
        if reply.status.is_success() || reply.content_type.starts_with("image/") {
            failures.push(format!("{name}: {reply:?}"));
        }
    }
    let own = as_session(&f, &f.alice, "GET", &uri, None).await;
    if own.status != StatusCode::OK || own.content_type != "image/png" {
        failures.push(format!("alice with her key: {own:?}"));
    }
    assert!(failures.is_empty(), "history_image access:\n{}", failures.join("\n"));
}
