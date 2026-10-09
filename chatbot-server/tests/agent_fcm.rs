use axum::{extract::State, routing::post, Form, Json, Router};
use chatbot_server::agent_push::{FcmConfig, FcmSender, PushPayload, PushSender};
use serde_json::{json, Value};
use std::{sync::{Arc, Mutex}, time::Duration};
use tokio::net::TcpListener;

const PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQDdbRdBBwGUyPKE\n57OSRWEKVRGz1B+qnYh8qDE8PHYaGwmqr80eBkxWrl8GfLaaQtIatRFexv/ULq6j\n5by5L6a3gmjgM1NTBVY7JdN3mZQvXC2+3LX7yBWA3b0TeMACH5KsoRh8bi1EcRAG\nVx0Si52C31xiaxay8qqPgjCCZtRnbLsXXrw9NpIWct9z2/iVRtyHwoxAR68fovHB\nSBwVK5fkQJZfoSK60Gd4ItHAw3nwt2cYO5scEZsJyUZO2DQBRdMGk+tiFfK8OcGO\nHKiu3ckFO22fSo7n6XwFvwifDU7vgCkXW8B+WN+vVjfBzP45moyIotEDWR99bwPQ\nYKqesmWPAgMBAAECggEAa6Bt8Campxoxf1ZcG1nrvCjzTNRre/PMdsMOA3hj83Z2\n8Wc4LULkcjGZcL7Hxx15oI+oXMgfa5QxQOsXG3BE+efCcE+iTbVHX8KYEgctVwPY\nHHCNaE+t3BBrqf5EXgPYuF4pV7n5+M13+4z2TaBdNFK7Rf9Fbj+zlcOzLn8q+QWi\nSW2fjNFGzWcrKZpoZmCHw0NQbExuQDMTiMMNZTZ265rf0/Y6BU4+GYGmgkPFXBIr\ndGHZHa0iATLY1ygKJhwwdhbTIaQXtHQy9VYmS5jTfFPD9j13E9maj8iA90y770TX\ndAMcWJ0KcalS+xiu0hd6fahVf8DnEeK3rm1TYAufoQKBgQDvyqezo6v+md2Ac6Eh\nhl/qhUHVbSVTaKdXUzxbmLwRNUO/HHiknqyuaVCErPUm4T/qcZvTPxA9VGRRFcLE\neaLutYzDojpG4Nv1bJXY0R+7TgewYEjoz3Qh9tKFA+2G8TBDZGs61wuUX+smjk+3\n7EmcMm66c2aX5rIO6KFQEQXxXwKBgQDsZKPd7k+RWf63RlOwStJ7x5pw9ZJI+ALI\nKpl/NlGtg9NitBfuATMJevYks/5aZBHi5ttVp1HxE+NCBNkWeBVHENStQTHBLmAT\nj/ZP6ZQ9TEqqMRV8+H36xoPn9U+rGCzSDyUTzckDqwDJ2beeoc8CaNdg+IOUj7Ef\nXEiRriQJ0QKBgQCJXmdEGfdmG28xLwyX0AsSptRYF/bSGZoEBMMHFjBnC0SMLxtN\n8zipkdt2pj6qz092Vy8VjYMYH0h4yyaQt74HUioZyM3p3Ncledc+Jk8vVjxBZmde\nN7on2uYvHVjtfS5Q7S4gvyD7Fxf3Nn+ktdBVku6sEYAsdRR8Rfhjjd0BsQKBgQCX\nARLMSdb5+osDeCEtlB4wg6jcT4JKqmLcipnS8VfrhzIY8wH2Pz3i6HEjsPbhttrW\nHrItXNyzKwkYuxARklPFObMhmWu3A3DMDkJBeev/3CQ143Teh72x2+2W1tU1bhPz\ne0ksBWBKv4mZZ0IsSyB5YY9zmkwzMjbq2YBhzuOmgQKBgQC7dY0v0urCy4jLYFb5\nXq7HpePI/pX2DE2TfM2Kj98ScXAlYWG22FOM5+ENkygc41gkVxMtP96VY1Eeyub7\nznTlcs9bPDaZIBHpMnAVP7qwGtLFM7e5vbRWpT371nVhqQh8JYolCkSK44U5F4IF\nb05ggdzncV+RgXIjBPLr3cA+2g==\n-----END PRIVATE KEY-----";
#[derive(Clone)]
struct Captured(Arc<Mutex<Vec<Value>>>, Arc<Mutex<usize>>);

async fn token(State(state): State<Captured>, Form(_): Form<std::collections::HashMap<String, String>>) -> Json<Value> {
    *state.1.lock().unwrap() += 1;

    Json(json!({"access_token":"fake-oauth-token","expires_in":3600,"token_type":"Bearer"}))
}

async fn send(State(state): State<Captured>, Json(body): Json<Value>) -> Json<Value> {
    state.0.lock().unwrap().push(body);
    Json(json!({"name":"projects/test-project/messages/1"}))
}

async fn fake_server() -> (String, Captured, tokio::task::JoinHandle<()>) {
    let captured = Captured(Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(0)));
    let app = Router::new().route("/token", post(token)).route("/v1/projects/test-project/messages:send", post(send)).with_state(captured.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    (url, captured, task)
}

#[tokio::test]
async fn fcm_sender_exchanges_a_signed_service_account_assertion_and_sends_content_free_payload() {
    let (base, captured, task) = fake_server().await;
    let dir = tempfile::tempdir().unwrap();
    let account = json!({"type":"service_account","project_id":"test-project","client_email":"test@example.invalid","private_key":PRIVATE_KEY,"token_uri":format!("{base}/token")});
    let path = dir.path().join("service-account.json");
    std::fs::write(&path, account.to_string()).unwrap();
    let sender = FcmSender::new(FcmConfig { service_account_path: path, project_id: "test-project".into(), token_url: Some(format!("{base}/token")), fcm_base_url: base.clone() }).unwrap();
    sender.send("device-token", PushPayload { kind: "approval", thread_id: chatbot_core::agent_log::ThreadId::new(), request_id: None }).await;

    assert_eq!(*captured.1.lock().unwrap(), 1, "OAuth token exchange should reach the fake server");
    let messages = captured.0.lock().unwrap();
    assert_eq!(messages.len(), 1);
    let body = &messages[0];
    assert_eq!(body["message"]["token"], "device-token");
    assert_eq!(body["message"]["data"]["kind"], "approval");
    assert!(body["message"].get("notification").is_none());
    assert!(body.to_string().find("thread content").is_none());
    drop(messages);
    task.abort();
    tokio::time::sleep(Duration::from_millis(1)).await;
}

#[tokio::test]
async fn disabled_fcm_configuration_is_a_noop() {
    assert!(FcmSender::from_optional_config(None).is_none());
}
