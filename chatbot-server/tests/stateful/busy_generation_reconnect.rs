//! A new generation from the same HTTP session is never refused as "busy":
//! after a lost connection the earlier generation is stopped (as an explicit
//! Stop would) and the new request is admitted.
use crate::common;

use std::{collections::HashMap, sync::Arc, time::Duration};

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, Response, StatusCode},
    Router,
};
use chatbot_core::{
    enc_key::EncryptionKey,
    history::SetId,
    session::{ChatService, ChatSessionStore},
    session_identity::HttpSessionStore,
};
use chatbot_server::{
    build_router_with_services, generation_deps::GenerationDeps, identity::RequestIdentity,
    resolve_static_root, services::AppServices,
};
use futures_util::StreamExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const KEY: &str = "busy-reconnect-encryption-key-material";
const BUSY_TEXT: &str = "A response is currently being generated";

struct Account {
    app: Router,
    identity: RequestIdentity,
    chat: ChatService,
    key: EncryptionKey,
    user: String,
    set_a: SetId,
    set_b: SetId,
}

struct Client {
    cookie: String,
    csrf: String,
}

fn deps(delay: u64) -> GenerationDeps {
    let provider = chatbot_core::config::get_provider_config(None).unwrap();
    GenerationDeps::new_with_fake(
        HashMap::from([("default".into(), provider)]),
        "default".into(),
        false,
        false,
        None,
        Some(vec!["first".into(), "second".into(), "third".into()]),
        None,
        None,
        delay,
        None,
    )
}

fn account(workspace: &common::TestWorkspace, user: &str) -> Account {
    let identity =
        RequestIdentity::with_store_and_csrf(Arc::new(HttpSessionStore::new(3600)), true);
    let root = workspace.path().to_path_buf();
    let key = EncryptionKey::from_header_value(KEY).unwrap();
    let mut users = chatbot_core::user_store::UserStore::open(&root).unwrap();
    users.create_user(user, "unused-hash").unwrap();
    users
        .ensure_key_verifier_with_secret(user, key.as_bytes(), b"test-secret")
        .unwrap();
    let chat = ChatService::with_storage(
        Arc::new(ChatSessionStore::new(3600, "test".into())),
        root.clone(),
        root,
        "test-secret".into(),
    );
    let history = chat.history().unwrap();
    let set_a = history.ensure_default_set(user, &key).unwrap().set_id;
    let set_b = history.create_set(user, "busy-other", &key).unwrap().set_id;
    let services = AppServices::with_owned_stores(identity.clone())
        .with_chat_service(chat.clone())
        .with_generation_deps(deps(400));
    Account {
        app: build_router_with_services(resolve_static_root(), services),
        identity,
        chat,
        key,
        user: user.into(),
        set_a,
        set_b,
    }
}

fn login(account: &Account) -> Client {
    let home = account.identity.prepare_home_context(None).unwrap();
    let login = account
        .identity
        .finalize_login(Some(&common::extract_cookie(&home.set_cookie)), &account.user)
        .unwrap();
    Client {
        cookie: common::extract_cookie(&login.set_cookie),
        csrf: login.csrf_token,
    }
}

fn request(
    client: &Client,
    method: &str,
    uri: &str,
    payload: Value,
    operation: Option<&str>,
    durable: bool,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, &client.cookie)
        .header("X-CSRF-Token", &client.csrf)
        .header("X-Enc-Key", KEY)
        .header(header::CONTENT_TYPE, "application/json");
    if durable {
        builder = builder.header("X-Generation-Mode", "durable");
    }
    if let Some(operation) = operation {
        builder = builder.header("Idempotency-Key", operation);
    }
    builder
        .body(if method == "GET" {
            Body::empty()
        } else {
            Body::from(serde_json::to_vec(&payload).unwrap())
        })
        .unwrap()
}

async fn call(app: &Router, request: Request<Body>) -> Response<Body> {
    app.clone().oneshot(request).await.unwrap()
}

fn chat(set_id: &str, version: u64, message: &str) -> Value {
    json!({"kind":"chat", "set_id":set_id, "expected_version":version, "message":message})
}

fn version(account: &Account, set_id: SetId) -> u64 {
    account
        .chat
        .history()
        .unwrap()
        .load(&account.user, set_id, &account.key)
        .unwrap()
        .version
        .0
}

fn last_answer(account: &Account, set_id: SetId) -> Option<(String, String)> {
    account
        .chat
        .history()
        .unwrap()
        .load(&account.user, set_id, &account.key)
        .unwrap()
        .history
        .last()
        .map(|pair| (pair.0.clone(), pair.1.clone()))
}

fn generation_id(response: &Response<Body>) -> String {
    response
        .headers()
        .get("X-Generation-Id")
        .expect("admitted generation id")
        .to_str()
        .unwrap()
        .to_owned()
}

async fn body_text(response: Response<Body>) -> String {
    String::from_utf8_lossy(&to_bytes(response.into_body(), 1024 * 1024).await.unwrap())
        .into_owned()
}

/// Reads the admission's event view until the first answer delta, then drops
/// it: the client's connection is lost while the generation keeps running.
async fn lose_connection_after_first_delta(response: Response<Body>) {
    let mut view = response.into_body().into_data_stream();
    let mut buffer = String::new();
    loop {
        let bytes = tokio::time::timeout(Duration::from_secs(5), view.next())
            .await
            .expect("first delta in time")
            .expect("stream open")
            .unwrap();
        buffer.push_str(std::str::from_utf8(&bytes).unwrap());
        if buffer
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .any(|event| event["type"] == "delta")
        {
            break;
        }
    }
    drop(view);
}

async fn events(app: &Router, client: &Client, id: &str) -> Vec<Value> {
    let response = call(
        app,
        request(client, "GET", &format!("/generations/{id}/events"), Value::Null, None, false),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let text = tokio::time::timeout(Duration::from_secs(10), body_text(response))
        .await
        .expect("generation settles");
    text.lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| event["type"] != "heartbeat")
        .collect()
}

fn answer(events: &[Value]) -> String {
    events
        .iter()
        .filter(|event| event["type"] == "delta")
        .map(|event| event["text"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn reconnect_send_in_other_set_stops_session_generation_and_admits() {
    let _lock = common::test_lock();
    let workspace = common::TestWorkspace::with_openai_provider();
    let account = account(&workspace, "busy_reconnect_sets");
    let client = login(&account);
    let (set_a, set_b) = (account.set_a.to_string(), account.set_b.to_string());

    let first = call(
        &account.app,
        request(&client, "POST", "/chat", chat(&set_a, version(&account, account.set_a), "question A"), None, true),
    )
    .await;
    assert_eq!(first.status(), StatusCode::ACCEPTED);
    let first_id = generation_id(&first);
    lose_connection_after_first_delta(first).await;

    let second_payload = chat(&set_b, version(&account, account.set_b), "question B");
    let second = call(
        &account.app,
        request(
            &client,
            "POST",
            "/chat",
            second_payload.clone(),
            Some("busy-reconnect-op-0001"),
            true,
        ),
    )
    .await;
    let status = second.status();
    if status != StatusCode::ACCEPTED {
        panic!("new request must be admitted, got {status}: {}", body_text(second).await);
    }
    let second_id = generation_id(&second);
    drop(second);
    assert_ne!(first_id, second_id);

    let replay = call(
        &account.app,
        request(
            &client,
            "POST",
            "/chat",
            second_payload,
            Some("busy-reconnect-op-0001"),
            true,
        ),
    )
    .await;
    assert_eq!(replay.status(), StatusCode::ACCEPTED);
    assert_eq!(generation_id(&replay), second_id, "a replay attaches, never re-admits");
    drop(replay);

    let first_events = events(&account.app, &client, &first_id).await;
    assert!(
        first_events.iter().any(|e| e["type"] == "ended" && e["text"] == "stopped"),
        "the earlier generation is stopped: {first_events:?}"
    );
    assert!(first_events.iter().any(|e| e["type"] == "saved"), "partial output is saved like Stop");
    let (question, partial) = last_answer(&account, account.set_a).expect("stopped turn persisted");
    assert_eq!(question, "question A");
    assert_eq!(partial, answer(&first_events));
    assert_ne!(partial, "firstsecondthird", "the earlier generation did not run to completion");

    let second_events = events(&account.app, &client, &second_id).await;
    assert!(
        second_events.iter().any(|e| e["type"] == "ended" && e["text"] == "completed"),
        "the replay did not stop the admitted generation: {second_events:?}"
    );
    assert!(second_events.iter().any(|e| e["type"] == "saved"));
    assert_eq!(answer(&second_events), "firstsecondthird");
    assert_eq!(
        last_answer(&account, account.set_b),
        Some(("question B".into(), "firstsecondthird".into()))
    );
}

#[tokio::test]
async fn reconnect_regenerate_in_other_set_stops_session_generation_and_admits() {
    let _lock = common::test_lock();
    let workspace = common::TestWorkspace::with_openai_provider();
    let account = account(&workspace, "busy_reconnect_regen");
    let client = login(&account);
    let (set_a, set_b) = (account.set_a.to_string(), account.set_b.to_string());
    account
        .chat
        .history()
        .unwrap()
        .append_pair(&account.user, account.set_b, chatbot_core::history::SetVersion(version(&account, account.set_b)), "question B", "old", &account.key)
        .unwrap();

    let first = call(
        &account.app,
        request(&client, "POST", "/chat", chat(&set_a, version(&account, account.set_a), "question A"), None, true),
    )
    .await;
    assert_eq!(first.status(), StatusCode::ACCEPTED);
    let first_id = generation_id(&first);
    lose_connection_after_first_delta(first).await;

    let regenerate = call(
        &account.app,
        request(
            &client,
            "POST",
            "/regenerate",
            json!({"kind":"regenerate", "set_id":set_b, "expected_version":version(&account, account.set_b),
                "message":"question B", "pair_index":0}),
            None,
            true,
        ),
    )
    .await;
    let status = regenerate.status();
    if status != StatusCode::ACCEPTED {
        panic!("regenerate must be admitted, got {status}: {}", body_text(regenerate).await);
    }
    let second_id = generation_id(&regenerate);
    drop(regenerate);

    let first_events = events(&account.app, &client, &first_id).await;
    assert!(first_events.iter().any(|e| e["type"] == "ended" && e["text"] == "stopped"));
    let second_events = events(&account.app, &client, &second_id).await;
    assert!(second_events.iter().any(|e| e["type"] == "saved"));
    assert_eq!(
        last_answer(&account, account.set_b),
        Some(("question B".into(), "firstsecondthird".into()))
    );
}

#[tokio::test]
/// An account's chat-session lock is keyed by username, so another device's
/// generation in another set holds the same lock and is stopped the same way.
async fn other_device_of_same_account_shares_the_lock_and_is_stopped() {
    let _lock = common::test_lock();
    let workspace = common::TestWorkspace::with_openai_provider();
    let account = account(&workspace, "busy_reconnect_devices");
    let phone = login(&account);
    let desktop = login(&account);
    let (set_a, set_b) = (account.set_a.to_string(), account.set_b.to_string());

    let first = call(
        &account.app,
        request(&phone, "POST", "/chat", chat(&set_a, version(&account, account.set_a), "question A"), None, true),
    )
    .await;
    assert_eq!(first.status(), StatusCode::ACCEPTED);
    let first_id = generation_id(&first);
    lose_connection_after_first_delta(first).await;

    let second = call(
        &account.app,
        request(&desktop, "POST", "/chat", chat(&set_b, version(&account, account.set_b), "question B"), None, true),
    )
    .await;
    assert_eq!(second.status(), StatusCode::ACCEPTED);
    let second_id = generation_id(&second);
    drop(second);

    let first_events = events(&account.app, &phone, &first_id).await;
    assert!(
        first_events.iter().any(|e| e["type"] == "ended" && e["text"] == "stopped"),
        "the account's earlier generation is stopped: {first_events:?}"
    );
    assert!(first_events.iter().any(|e| e["type"] == "saved"));
    let second_events = events(&account.app, &desktop, &second_id).await;
    assert_eq!(answer(&second_events), "firstsecondthird");
}

#[tokio::test]
async fn header_free_stream_holding_session_lock_is_retriable_not_busy_text() {
    let _lock = common::test_lock();
    let _workspace = common::TestWorkspace::with_openai_provider();
    let identity =
        RequestIdentity::with_store_and_csrf(Arc::new(HttpSessionStore::new(3600)), true);
    let home = identity.prepare_home_context(None).unwrap();
    let root = std::env::current_dir().unwrap();
    let chat_service = ChatService::with_storage(
        Arc::new(ChatSessionStore::new(3600, "test".into())),
        root.clone(),
        root,
        "test-secret".into(),
    );
    let services = AppServices::with_owned_stores(identity)
        .with_chat_service(chat_service.clone())
        .with_generation_deps(deps(400));
    let app = build_router_with_services(resolve_static_root(), services);
    let guest = Client {
        cookie: common::extract_cookie(&home.set_cookie),
        csrf: home.csrf_token,
    };
    let guest_request = |durable: bool, message: &str| {
        let mut request = request(&guest, "POST", "/chat", chat("", 0, message), None, durable);
        request.headers_mut().remove("X-Enc-Key");
        request
    };

    let legacy = call(&app, guest_request(false, "legacy")).await;
    assert_eq!(legacy.status(), StatusCode::OK);
    let mut legacy = legacy.into_body().into_data_stream();
    assert_eq!(legacy.next().await.unwrap().unwrap(), "first");

    let blocked = call(&app, guest_request(true, "durable")).await;
    let status = blocked.status();
    let retry_after = blocked.headers().get(header::RETRY_AFTER).cloned();
    let body = body_text(blocked).await;
    assert!(!body.contains(BUSY_TEXT), "the plain busy text is never returned: {status} {body}");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["error"], "generation_busy");
    assert!(retry_after.is_some(), "retriable rejection names a retry delay");

    drop(legacy);
    let admitted = call(&app, guest_request(true, "durable")).await;
    assert_eq!(admitted.status(), StatusCode::ACCEPTED);
    let id = generation_id(&admitted);
    drop(admitted);
    let output = events(&app, &guest, &id).await;
    assert_eq!(answer(&output), "firstsecondthird");
    assert_eq!(
        chat_service.session_history(&home.session_id).last().unwrap(),
        &("durable".to_string(), "firstsecondthird".to_string())
    );
}
