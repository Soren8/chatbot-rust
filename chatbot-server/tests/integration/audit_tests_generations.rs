//! Generation ownership on one router: a generation is visible and stoppable
//! only by the session that admitted it. Every caller here shares the same
//! `GenerationRegistry`, so a 404 can only come from the registry's owner
//! filter, not from an id the router has never seen.

use std::time::Duration;

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, Response, StatusCode},
};
use chatbot_core::enc_key::EncryptionKey;
use chatbot_server::{generations::GenerationTiming, resolve_static_root};
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::common::{self, OwnedRouter};

struct Session {
    label: &'static str,
    cookie: String,
    csrf: String,
    key: Option<&'static str>,
}

fn router() -> OwnedRouter {
    common::owned_router_with(
        resolve_static_root(),
        |generation| {
            generation
                .with_fake_chunks(vec!["first".into(), "second".into(), "third".into()])
                .with_fake_chunk_delay_ms(400)
        },
        |services| {
            services.with_generation_timing(GenerationTiming {
                heartbeat: Duration::from_millis(10),
                deadline: Duration::from_secs(1800),
                grace: Duration::from_secs(120),
            })
        },
    )
}

fn user(router: &OwnedRouter, label: &'static str, username: &str, key: &'static str) -> Session {
    let enc = EncryptionKey::from_header_value(key).unwrap();
    let mut users = router.accounts.users().unwrap();
    users.create_user(username, "unused-password-hash").unwrap();
    users.ensure_key_verifier(username, enc.as_bytes()).unwrap();
    let login = router.identity.finalize_login(None, username).unwrap();
    Session {
        label,
        cookie: common::extract_cookie(&login.set_cookie),
        csrf: login.csrf_token,
        key: Some(key),
    }
}

async fn guest(router: &OwnedRouter, label: &'static str) -> Session {
    let (cookie, csrf) = common::guest_session(&router.app).await;
    Session { label, cookie, csrf, key: None }
}

async fn call(router: &OwnedRouter, session: &Session, method: &str, uri: &str, payload: Option<Value>) -> Response<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, &session.cookie)
        .header("X-CSRF-Token", &session.csrf)
        .header(header::CONTENT_TYPE, "application/json");
    if uri == "/chat" {
        builder = builder.header("X-Generation-Mode", "durable");
    }
    if let Some(key) = session.key {
        builder = builder.header("X-Enc-Key", key);
    }
    let body = payload.map(|p| Body::from(p.to_string())).unwrap_or_else(Body::empty);
    router.app.clone().oneshot(builder.body(body).unwrap()).await.unwrap()
}

async fn json_body(response: Response<Body>) -> Value {
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()))
}

async fn admit(router: &OwnedRouter, session: &Session, set_id: String, expected_version: u64) -> String {
    let response = call(
        router,
        session,
        "POST",
        "/chat",
        Some(json!({"kind":"chat", "set_id":set_id, "expected_version":expected_version, "message":"question"})),
    )
    .await;
    let status = response.status();
    let id = response.headers().get("X-Generation-Id").map(|v| v.to_str().unwrap().to_owned());
    assert_eq!(status, StatusCode::ACCEPTED, "{} admission: {}", session.label, json_body(response).await);
    id.expect("generation id header")
}

/// Every event of `id` until it settles, heartbeats removed.
async fn settled_events(router: &OwnedRouter, owner: &Session, id: &str) -> Vec<Value> {
    let response = call(router, owner, "GET", &format!("/generations/{id}/events"), None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| event["type"] != "heartbeat")
        .collect()
}

#[tokio::test]
async fn foreign_users_and_guests_cannot_view_stream_or_stop_a_generation_on_the_same_router() {
    let router = router();
    let alice = user(&router, "user alice", "alice", "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=");
    let bob = user(&router, "user bob", "bob", "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=");
    let guest_a = guest(&router, "guest A").await;
    let guest_b = guest(&router, "guest B").await;

    let alice_key = EncryptionKey::from_header_value(alice.key.unwrap()).unwrap();
    let history = router.chat.history().unwrap();
    let set_id = history.ensure_default_set_id("alice", &alice_key).unwrap();
    let version = history.load("alice", set_id, &alice_key).unwrap().version.get();

    let owned = [
        (&alice, admit(&router, &alice, set_id.to_string(), version).await),
        (&guest_a, admit(&router, &guest_a, String::new(), 0).await),
    ];
    let sessions = [&alice, &bob, &guest_a, &guest_b];

    let mut failures = Vec::new();
    for (owner, id) in &owned {
        for intruder in sessions.iter().filter(|s| s.label != owner.label) {
            for (method, uri) in [
                ("GET", format!("/generations/{id}")),
                ("GET", format!("/generations/{id}/events")),
                ("POST", format!("/generations/{id}/stop")),
            ] {
                let payload = (method == "POST").then(|| json!({}));
                let response = call(&router, intruder, method, &uri, payload).await;
                let status = response.status();
                let body = json_body(response).await;
                if status != StatusCode::NOT_FOUND || body["error"] != "generation not found" {
                    failures.push(format!(
                        "{} {method} {uri} on {}'s generation: {status} {body}",
                        intruder.label, owner.label
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "foreign generation access:\n{}", failures.join("\n"));

    for (owner, id) in &owned {
        let status = json_body(call(&router, owner, "GET", &format!("/generations/{id}"), None).await).await;
        assert_eq!(status["state"], "running", "{}'s generation after foreign stops: {status}", owner.label);
    }
    for (owner, id) in &owned {
        let events = settled_events(&router, owner, id).await;
        assert!(
            !events.iter().any(|e| e["type"] == "ended" && e["text"] == "stopped"),
            "{}'s generation was stopped by a foreign caller: {events:?}",
            owner.label
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| e["type"] == "delta")
                .map(|e| e["text"].as_str().unwrap())
                .collect::<String>(),
            "firstsecondthird",
            "{}'s generation ran to completion: {events:?}",
            owner.label
        );
        let status = json_body(call(&router, owner, "GET", &format!("/generations/{id}"), None).await).await;
        assert_eq!(status["state"], "completed", "{}: {status}", owner.label);
    }
}
