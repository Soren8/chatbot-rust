use axum::{
    body::Bytes,
    extract::Path,
    http::{header, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use chatbot_core::config::{ExternalConnectionsConfig, ExternalTarget};
use chatbot_server::opencode_remote::RemoteOpenCode;
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::{net::{IpAddr, Ipv4Addr}, sync::{Arc, Mutex}};
use tokio::net::TcpListener;

#[derive(Clone, Default)]
struct AppState(Arc<Mutex<Vec<(String, String, Value)>>>);

async fn create_session(axum::extract::State(state): axum::extract::State<AppState>, body: Bytes) -> Json<Value> {
    let value: Value = serde_json::from_slice(&body).unwrap();
    state.0.lock().unwrap().push(("POST".into(), "/session".into(), value));
    Json(json!({"id":"session-1"}))
}

async fn prompt(axum::extract::State(state): axum::extract::State<AppState>, Path(id): Path<String>, body: Bytes) -> StatusCode {
    let value: Value = serde_json::from_slice(&body).unwrap();
    state.0.lock().unwrap().push(("POST".into(), format!("/session/{id}/prompt_async"), value));
    StatusCode::NO_CONTENT
}

async fn abort(axum::extract::State(state): axum::extract::State<AppState>, Path(id): Path<String>) -> StatusCode {
    state.0.lock().unwrap().push(("POST".into(), format!("/session/{id}/abort"), Value::Null));
    StatusCode::NO_CONTENT
}

async fn permission(axum::extract::State(state): axum::extract::State<AppState>, Path((id, permission)): Path<(String, String)>, Json(body): Json<Value>) -> StatusCode {
    state.0.lock().unwrap().push(("POST".into(), format!("/session/{id}/permissions/{permission}"), body));
    StatusCode::NO_CONTENT
}

async fn messages(axum::extract::State(state): axum::extract::State<AppState>, Path(id): Path<String>) -> Json<Value> {
    state.0.lock().unwrap().push(("GET".into(), format!("/session/{id}/message"), Value::Null));
    Json(json!([{"info":{"id":"m1"},"parts":[]}]))
}

async fn events() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/event-stream")],
        "event: message\ndata: {\"type\":\"server.connected\"}\n\nevent: message\ndata: {\"type\":\"message.part.updated\",\"part\":{\"id\":\"p1\"}}\n\n",
    )
}

#[tokio::test]
async fn remote_opencode_calls_api_and_streams_sse_events() {
    let state = AppState(Arc::default());
    let app = Router::new()
        .route("/session", post(create_session))
        .route("/session/{id}/prompt_async", post(prompt))
        .route("/session/{id}/abort", post(abort))
        .route("/session/{id}/permissions/{permission}", post(permission))
        .route("/session/{id}/message", get(messages))
        .route("/event", get(events))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });

    let policy = ExternalConnectionsConfig {
        enabled: true,
        allowed_users: vec!["test-user".into()],
        allow_public_https: false,
        targets: vec![ExternalTarget {
            id: "test-opencode".into(),
            base_url: format!("http://{address}"),
            allowed_users: vec!["test-user".into()],
            allowed_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            allow_tunneled_http: true,
        }],
    }.validate().unwrap();
    let client = RemoteOpenCode::new(policy, "test-user", format!("http://{address}"), "opencode", "password");

    let session = client.create_session().await.unwrap();
    assert_eq!(session, "session-1");
    client.prompt_async(&session, "hello").await.unwrap();
    client.abort(&session).await.unwrap();
    client.answer_permission(&session, "perm-1", "always").await.unwrap();
    let history = client.messages(&session).await.unwrap();
    assert_eq!(history[0]["info"]["id"], "m1");

    let stream = client.events().await.unwrap();
    futures_util::pin_mut!(stream);
    assert_eq!(stream.next().await.unwrap().unwrap()["type"], "server.connected");
    assert_eq!(stream.next().await.unwrap().unwrap()["type"], "message.part.updated");

    let calls = state.0.lock().unwrap();
    assert_eq!(calls.len(), 5);
    assert!(calls.iter().any(|(_, path, _)| path == "/session"));
    assert!(calls.iter().any(|(_, path, _)| path == "/session/session-1/prompt_async"));
    assert!(calls.iter().any(|(_, path, body)| path == "/session/session-1/permissions/perm-1" && body == &json!({"response":"always"})));
}
