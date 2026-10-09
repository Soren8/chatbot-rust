use std::{sync::Arc, sync::Mutex, sync::OnceLock};

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
    Router,
};
use chatbot_core::{
    account_service::AccountService,
    agent_log::AgentLog,
    agent_settings::AgentSettingsService,
    session::{ChatService, ChatSessionStore},
    session_identity::HttpSessionStore,
};
use chatbot_server::{
    build_router_with_services, identity::RequestIdentity, resolve_static_root,
    services::AppServices, threads::hub::ThreadHub,
};
use futures_util::{Stream, StreamExt};
use serde_json::{json, Value};
use tokio::time::{timeout, Duration};
use tower::ServiceExt;

mod common;

const ALICE: &str = "thread_alice";
const BOB: &str = "thread_bob";
const KEY_A: &str = "test-fernet-key-thread-alice";
const KEY_B: &str = "test-fernet-key-thread-bob";
const CAROL: &str = "thread_carol";
const KEY_C: &str = "test-fernet-key-thread-carol";

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

struct Actor {
    cookie: String,
    csrf: String,
    key: String,
}

struct Setup {
    _workspace: common::TestWorkspace,
    app: Router,
    identity: Arc<HttpSessionStore>,
    accounts: AccountService,
    chat: ChatService,
    hub: Arc<ThreadHub>,
}

fn test_generation_deps() -> chatbot_server::generation_deps::GenerationDeps {
    test_generation_deps_with_privacy(chatbot_core::config::PrivacyLevel::NonPrivate)
}

fn test_generation_deps_with_privacy(
    privacy: chatbot_core::config::PrivacyLevel,
) -> chatbot_server::generation_deps::GenerationDeps {
    let mut provider = chatbot_core::config::app_config()
        .provider("default")
        .unwrap()
        .clone();
    provider.privacy_level = privacy;
    let mut private_provider = provider.clone();
    private_provider.privacy_level = chatbot_core::config::PrivacyLevel::Private;
    let providers = [
        ("default".to_owned(), provider),
        ("gpt-test".to_owned(), private_provider.clone()),
        ("model-a".to_owned(), private_provider),
    ]
    .into_iter()
    .collect();
    chatbot_server::generation_deps::GenerationDeps::new(
        providers,
        "default".into(),
        false,
        false,
        None,
    )
}

impl Setup {
    fn new() -> Self {
        Self::with_master_key_and_provider(None, "https://api.openai.com/v1", "non_private")
    }

    fn with_master_key(master_key: Option<chatbot_core::enc_key::EncryptionKey>) -> Self {
        Self::with_master_key_and_provider(master_key, "https://api.openai.com/v1", "non_private")
    }

    fn with_master_key_and_provider(
        master_key: Option<chatbot_core::enc_key::EncryptionKey>,
        base_url: &str,
        provider_privacy: &str,
    ) -> Self {
        Self::with_master_key_and_provider_and_hub(master_key, base_url, provider_privacy, true)
    }

    fn with_master_key_and_provider_without_thread_hub(
        master_key: Option<chatbot_core::enc_key::EncryptionKey>,
        base_url: &str,
        provider_privacy: &str,
    ) -> Self {
        Self::with_master_key_and_provider_and_hub(master_key, base_url, provider_privacy, false)
    }

    fn with_master_key_and_provider_and_hub(
        master_key: Option<chatbot_core::enc_key::EncryptionKey>,
        base_url: &str,
        provider_privacy: &str,
        include_thread_hub: bool,
    ) -> Self {
        std::env::set_var("SECRET_KEY", "agent-thread-integration-test-secret");
        let config = format!(
            r#"
llms:
  - provider_name: default
    type: openai
    model_name: gpt-test
    privacy_level: {provider_privacy}
    base_url: {base_url}
    api_key: "${{OPENAI_API_KEY}}"
external_connections:
  enabled: true
  allowed_users: [{ALICE}, {BOB}]
  allow_public_https: true
  targets: []
"#
        );
        let workspace = common::TestWorkspace::with_config(&config);
        let accounts = AccountService::with_root_and_secret(
            workspace.path().join("accounts"),
            "agent-thread-verifier-secret",
        );
        let users = accounts.users().unwrap();
        users.ensure_key_verifier(ALICE, KEY_A.as_bytes()).unwrap();
        users.ensure_key_verifier(BOB, KEY_B.as_bytes()).unwrap();
        users.ensure_key_verifier(CAROL, KEY_C.as_bytes()).unwrap();
        let identity = Arc::new(HttpSessionStore::new(3600));
        let chat = ChatService::with_storage_and_accounts(
            Arc::new(ChatSessionStore::new(3600, "You are helpful".into())),
            workspace.path().to_path_buf(),
            accounts.clone(),
        );
        let log = Arc::new(AgentLog::open(workspace.path()).unwrap());
        let settings = AgentSettingsService::open(workspace.path(), accounts.clone()).unwrap();
        let hub = Arc::new(ThreadHub::with_server_master_key(log, master_key));
        let mut services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(
            identity.clone(),
            true,
        ))
        .with_generation_deps(test_generation_deps_with_privacy(if provider_privacy == "private" {
            chatbot_core::config::PrivacyLevel::Private
        } else {
            chatbot_core::config::PrivacyLevel::NonPrivate
        }))
        .with_chat_service(chat.clone())
.with_account_service(accounts.clone())
        .with_agent_settings_service(settings);
        if include_thread_hub {
            services = services.with_thread_hub(hub.clone());
        }
        let provider_privacy = if provider_privacy == "private" {
            chatbot_core::config::PrivacyLevel::Private
        } else {
            chatbot_core::config::PrivacyLevel::NonPrivate
        };
        let provider = chatbot_core::config::ProviderConfig {
            privacy_level: provider_privacy,
            provider_name: "default".into(), provider_type: "openai".into(), tier: None,
            model_name: "gpt-test".into(), context_size: None, base_url: base_url.into(), api_key: None,
            allowed_providers: Vec::new(), request_timeout: Some(5.0), rate_limit_retries: Some(0),
            rate_limit_max_wait_secs: None, test_chunks: None, search: false, xai_search: false,
            xai_zdr: false, agent: Default::default(),
        };
        let services = services.with_config_source(chatbot_core::config_source::ConfigSource::new(
            true, 3600, "You are helpful".into(), "http://127.0.0.1:1".into(),
        ).with_destination_policy(chatbot_core::config_source::DestinationPolicy::from_providers(
            &[provider], &chatbot_core::config::SearchProvidersConfig::default(),
            chatbot_core::config::PrivacyLevel::Private, chatbot_core::config::PrivacyLevel::Private,
        )));
        let app = build_router_with_services(resolve_static_root(), services);
        Self {
            _workspace: workspace,
            app,
            identity,
            accounts,
            chat,
            hub,
        }
    }

    fn actor(&self, username: &str, secret: &str) -> Actor {
        let login = self.identity.finalize_login(None, username, true).unwrap();
        Actor {
            cookie: common::extract_cookie(&login.set_cookie),
            csrf: login.csrf_token,
            key: secret.into(),
        }
    }

    async fn call(
        &self,
        actor: Option<&Actor>,
        method: Method,
        path: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(actor) = actor {
            request = request
                .header(header::COOKIE, &actor.cookie)
                .header("X-Enc-Key", &actor.key);
            if method != Method::GET {
                request = request.header("X-CSRF-Token", &actor.csrf);
            }
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| json!({"raw":String::from_utf8_lossy(&bytes)}))
        };
        (status, value)
    }

    async fn call_without_csrf(
        &self,
        actor: &Actor,
        method: Method,
        path: &str,
        body: Value,
    ) -> StatusCode {
        self.app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &actor.cookie)
                    .header("X-Enc-Key", &actor.key)
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    async fn create_set(&self, actor: &Actor, name: &str) -> Value {
        let (status, result) = self
            .call(Some(actor), Method::POST, "/create_set", json!({"set_name":name}))
            .await;
        assert_eq!(status, StatusCode::OK, "{result}");
        assert_eq!(result["status"], "success", "{result}");
        result
    }

    async fn create(&self, actor: &Actor, title: &str, model: &str) -> Value {
        let (status, result) = self
            .call(
                Some(actor),
                Method::POST,
                "/threads",
                json!({
                    "runtime":"native", "privacy":"private", "custody":"attended",
                    "title":title, "settings":{"model":model}
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{result}");
        result
    }
}

fn thread_path(result: &Value) -> String {
    format!("/threads/{}", result["thread"]["id"].as_str().unwrap())
}

#[tokio::test]
async fn run_key_restart_resumes_automatically_when_events_attach() {
    use chatbot_core::{
        agent_log::{CustodyMode, NewThread, RuntimeKind, TurnId},
        agent_thread::{EventBody, EventOrigin, TurnStatus, TurnSummary},
        config::PrivacyLevel,
        enc_key::EncryptionKey,
    };

    let _guard = serial();
    let mut setup = Setup::new();
    let _alice = setup.actor(ALICE, KEY_A);
    let key = EncryptionKey::from_header_value(KEY_A).unwrap();
    let (index, _) = setup.hub.log().create_thread(
        NewThread {
            owner: ALICE.into(),
            conversation_id: None,
            runtime: RuntimeKind::Native,
            privacy: PrivacyLevel::Private,
            custody: CustodyMode::RunKey,
            parent_thread_id: None,
            agent_path: None,
        },
        &key,
        1,
    ).unwrap();
    let loaded = setup.hub.load(ALICE, index.id, &key).await.unwrap();
    let interrupted_turn = TurnId::new();
    loaded.emit_many(setup.hub.log(), None, EventOrigin::Control, vec![
        EventBody::ThreadStarted { thread: chatbot_core::agent_thread::ThreadSummary {
            id: index.id, runtime: RuntimeKind::Native, privacy: "private".into(),
            custody: CustodyMode::RunKey,
            settings: chatbot_core::agent_thread::ThreadSettings {
                model: "gpt-test".into(), reasoning_effort: None,
                collaboration_mode: None, permission_profile: None, model_profile: None,
            },
            status: chatbot_core::agent_log::ThreadStatus::Running,
            created_at_ms: 1, updated_at_ms: 1,
            parent_thread_id: None, agent_path: None,
        }},
        EventBody::TurnStarted { turn: TurnSummary {
            id: interrupted_turn, ordinal: 0, status: TurnStatus::InProgress,
            started_at_ms: 2, completed_at_ms: None, usage: Default::default(), model: "model-a".into(),
        }},
    ], 2).await.unwrap();

    let log = setup.hub.log();
    setup.hub = Arc::new(ThreadHub::new(log.clone()));
    let services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(
        setup.identity.clone(), true,
    ))
    .with_generation_deps(test_generation_deps())
    .with_chat_service(setup.chat.clone())
    .with_account_service(setup.accounts.clone())
    .with_thread_hub(setup.hub.clone());
    setup.app = build_router_with_services(resolve_static_root(), services);
    let alice = setup.actor(ALICE, KEY_A);

    let response = setup.app.clone().oneshot(
        Request::builder()
            .method(Method::GET)
            .uri(format!("/threads/{}/events?after_seq=0", index.id))
            .header(header::COOKIE, &alice.cookie)
            .header("X-Enc-Key", &alice.key)
            .body(Body::empty()).unwrap(),
    ).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    drop(response);

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let records = log.read(ALICE, index.id, &loaded.run_key, 0, usize::MAX).unwrap();
            let events = records.iter().map(|record| chatbot_core::agent_thread::decode(index.id, record).unwrap()).collect::<Vec<_>>();
            if events.iter().any(|event| matches!(&event.body,
                EventBody::ItemCompleted { item: chatbot_core::agent_thread::ThreadItem::UserMessage { content, .. } }
                    if content.iter().any(|input| matches!(input, chatbot_core::agent_thread::UserInput::Text { text } if text.contains("The previous turn was interrupted by a server restart")))
            )) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("restart continuation should start without a new POST");
}

#[tokio::test]
async fn chat_bridge_creates_native_thread_and_keeps_legacy_stream() {
    use tokio::net::TcpListener;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let _guard = serial();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0; 4096];
                let header_end = loop {
                    let Ok(count) = socket.read(&mut chunk).await else { return };
                    if count == 0 { return; }
                    request.extend_from_slice(&chunk[..count]);
                    if let Some(index) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                        break index + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&request[..header_end]);
                let content_length = headers.lines()
                    .find_map(|line| line.strip_prefix("content-length:").or_else(|| line.strip_prefix("Content-Length:")))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while request.len() < header_end + content_length {
                    let Ok(count) = socket.read(&mut chunk).await else { return };
                    if count == 0 { return; }
                    request.extend_from_slice(&chunk[..count]);
                }
                assert!(serde_json::from_slice::<Value>(&request[header_end..header_end + content_length]).is_ok());
                let body = concat!(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"Bridge reply\"},\"finish_reason\":null}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
                    "data: [DONE]\n\n"
                );
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    std::env::set_var("OPENAI_API_KEY", "test");
    let setup = Setup::with_master_key_and_provider(None, &format!("http://127.0.0.1:{port}/v1"), "private");
    let alice = setup.actor(ALICE, KEY_A);
    let set = setup.create_set(&alice, "Bridge set").await;
    let response = setup.app.clone().oneshot(Request::builder()
        .method(Method::POST).uri("/chat")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &alice.cookie)
        .header("X-Enc-Key", &alice.key)
        .header("X-CSRF-Token", &alice.csrf)
        .body(Body::from(json!({"message":"hello","set_id":set["set_id"],"model_name":"default"}).to_string())).unwrap())
        .await.unwrap();
    let (response_parts, response_body) = response.into_parts();
    let response_body = to_bytes(response_body, 1024 * 1024).await.unwrap();
    assert_eq!(response_parts.status, StatusCode::OK, "{}", String::from_utf8_lossy(&response_body));
    let response = axum::http::Response::from_parts(response_parts, Body::from(response_body));

    let thread_id = response.headers().get("X-Thread-Id").expect("bridge thread header").to_str().unwrap().to_owned();
    let turn_id = response.headers().get("X-Turn-Id").expect("bridge turn header").to_str().unwrap().to_owned();
    drop(response.into_body());
    assert!(!turn_id.is_empty());
    let history = setup.chat.history().unwrap();
    let key = chatbot_core::enc_key::EncryptionKey::from_header_value(KEY_A).unwrap();
    let set_id = chatbot_core::history::SetId::from_uuid(uuid::Uuid::parse_str(set["set_id"].as_str().unwrap()).unwrap());
    let snapshot = timeout(Duration::from_secs(5), async {
        loop {
            let snapshot = history.load(ALICE, set_id, &key).unwrap();
            if snapshot.history.last().is_some_and(|pair| pair.1 == "Bridge reply") {
                break snapshot;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.expect("bridge turn should persist after body drop");
    assert_eq!(snapshot.history.last().unwrap().1, "Bridge reply");
    assert_eq!(snapshot.thread_refs.len(), 1);
    assert_eq!(snapshot.thread_refs[0].thread_id.to_string(), thread_id);

    let second = setup.app.clone().oneshot(Request::builder()
        .method(Method::POST).uri("/chat")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &alice.cookie)
        .header("X-Enc-Key", &alice.key)
        .header("X-CSRF-Token", &alice.csrf)
        .body(Body::from(json!({"message":"hello again","set_id":set["set_id"],"model_name":"default"}).to_string())).unwrap())
        .await.unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(second.headers().get("X-Thread-Id").unwrap().to_str().unwrap(), thread_id);
    drop(second.into_body());
    timeout(Duration::from_secs(5), async {
        loop {
            let snapshot = history.load(ALICE, set_id, &key).unwrap();
            if snapshot.history.len() >= 2 { break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.expect("second bridge turn should persist to the same set");

    let legacy_setup = Setup::with_master_key_and_provider_without_thread_hub(
        None, &format!("http://127.0.0.1:{port}/v1"), "private",
    );
    let carol = legacy_setup.actor(ALICE, KEY_A);
    let carol_set = legacy_setup.create_set(&carol, "Legacy set").await;
    let legacy = legacy_setup.app.clone().oneshot(Request::builder()
        .method(Method::POST).uri("/chat")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &carol.cookie)
        .header("X-Enc-Key", &carol.key)
        .header("X-CSRF-Token", &carol.csrf)
        .body(Body::from(json!({"message":"legacy hello","set_id":carol_set["set_id"],"model_name":"default"}).to_string())).unwrap())
        .await.unwrap();
    assert_eq!(legacy.status(), StatusCode::OK, "{:?}", legacy.headers());
    assert!(legacy.headers().get("X-Thread-Id").is_none());
    let mut legacy_body = to_bytes(legacy.into_body(), 1024 * 1024).await.unwrap();
    assert!(String::from_utf8_lossy(&legacy_body).contains("Bridge reply"));

}

#[tokio::test]
async fn create_thread_with_owned_conversation_references_it_in_the_set() {
    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let history = setup.chat.history().unwrap();
    let key = chatbot_core::enc_key::EncryptionKey::from_header_value(KEY_A).unwrap();
    let set = history.create_set(ALICE, "Thread conversation", &key).unwrap();
    let version = history
        .append_pair(ALICE, set.set_id, set.version, "hello", "hi", &key)
        .unwrap();
    let (status, created) = setup
        .call(
            Some(&alice),
            Method::POST,
            "/threads",
            json!({
                "runtime":"native", "privacy":"private", "custody":"attended",
                "settings":{"model":"m"}, "conversation_id":set.set_id.to_string()
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let thread_id = created["thread"]["id"].as_str().unwrap();
    let loaded = history
        .load_page(ALICE, set.set_id, &key, None, None, false)
        .unwrap();
    assert_eq!(loaded.history.len(), 1);
    assert_eq!(version.get(), set.version.get() + 1);
    assert_eq!(loaded.thread_refs.len(), 1);
    assert_eq!(loaded.thread_refs[0].thread_id.to_string(), thread_id);
    assert_eq!(loaded.thread_refs[0].after_pair_index, 1);
}

#[tokio::test]
async fn create_thread_with_unknown_conversation_is_not_found() {
    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let (status, error) = setup
        .call(
            Some(&alice),
            Method::POST,
            "/threads",
            json!({
                "runtime":"native", "privacy":"private", "custody":"attended",
                "settings":{"model":"m"}, "conversation_id":uuid::Uuid::new_v4()
            }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{error}");
    assert_eq!(error["error"], "set_not_found");
}

#[tokio::test]
async fn history_events_are_filtered_but_advance_live_and_replay_cursors() {
    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let created = setup.create(&alice, "History", "model-a").await;
    let path = thread_path(&created);
    let id: chatbot_core::agent_log::ThreadId =
        serde_json::from_value(created["thread"]["id"].clone()).unwrap();
    let loaded = setup
        .hub
        .load(
            ALICE,
            id,
            &chatbot_core::enc_key::EncryptionKey::from_header_value(KEY_A).unwrap(),
        )
        .await
        .unwrap();
    let mut live = loaded.events.subscribe();
    let events = loaded
        .emit_many(
            setup.hub.log(),
            None,
            chatbot_core::agent_thread::EventOrigin::Control,
            vec![
                chatbot_core::agent_thread::EventBody::HistoryAppend { items: vec![] },
                chatbot_core::agent_thread::EventBody::Warning {
                    message: "visible".into(),
                },
            ],
            10,
        )
        .await
        .unwrap();
    assert_eq!(
        events.iter().map(|event| event.seq).collect::<Vec<_>>(),
        vec![2, 3]
    );
    assert_eq!(live.recv().await.unwrap().seq, 2);
    assert_eq!(live.recv().await.unwrap().seq, 3);

    let response = setup
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{path}/events?after_seq=0"))
                .header(header::COOKIE, &alice.cookie)
                .header("X-Enc-Key", &alice.key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.into_body().into_data_stream();
    let mut pending = Vec::new();
    let first: Value = serde_json::from_str(&next_line(&mut stream, &mut pending).await).unwrap();
    let second: Value = serde_json::from_str(&next_line(&mut stream, &mut pending).await).unwrap();
    assert_eq!(first["seq"], 1);
    assert_eq!(first["body"]["type"], "thread_started");
    assert_eq!(second["seq"], 3);
    assert_eq!(second["body"]["type"], "warning");
    drop(stream);

    let response = setup
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{path}/events?after_seq=2"))
                .header(header::COOKIE, &alice.cookie)
                .header("X-Enc-Key", &alice.key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let mut stream = response.into_body().into_data_stream();
    let replayed: Value =
        serde_json::from_str(&next_line(&mut stream, &mut Vec::new()).await).unwrap();
    assert_eq!(replayed["seq"], 3);
    assert_eq!(replayed["body"]["type"], "warning");
}

#[tokio::test]
async fn thread_lifecycle_authorization_patch_events_and_delete() {
    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let bob = setup.actor(BOB, KEY_B);
    let created = setup.create(&alice, "Private title", "model-a").await;
    let path = thread_path(&created);
    assert_eq!(created["thread"]["settings"]["model"], "model-a");
    assert_eq!(created["version"], 1);
    assert_eq!(created["title"], "Private title");

    let (status, listed) = setup
        .call(Some(&alice), Method::GET, "/threads", Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["thread"]["id"], created["thread"]["id"]);
    assert_eq!(listed[0]["thread"]["settings"]["model"], "model-a");
    assert_eq!(listed[0]["title"], "Private title");

    let (status, detail) = setup
        .call(Some(&alice), Method::GET, &path, Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["thread"]["settings"]["model"], "model-a");
    assert_eq!(detail["title"], "Private title");

    let (status, _) = setup
        .call(Some(&bob), Method::GET, &path, Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        setup
            .call(
                Some(&bob),
                Method::PATCH,
                &path,
                json!({"expected_version":1,"title":"no"})
            )
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        setup
            .call(Some(&bob), Method::DELETE, &path, Value::Null)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        setup
            .call(
                Some(&bob),
                Method::GET,
                &format!("{path}/events"),
                Value::Null
            )
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        setup
            .call(Some(&alice), Method::GET, &path, Value::Null)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        setup
            .call(Some(&bob), Method::GET, "/threads", Value::Null)
            .await
            .1
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let (status, updated) = setup.call(Some(&alice), Method::PATCH, &path, json!({
        "expected_version":1, "title":"Renamed", "settings":{"model":"model-b"}, "status":"running"
    })).await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["version"], 2);
    assert_eq!(updated["thread"]["settings"]["model"], "model-b");
    assert_eq!(updated["title"], "Renamed");
    let (status, conflict) = setup
        .call(
            Some(&alice),
            Method::PATCH,
            &path,
            json!({"expected_version":1,"status":"idle"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["current_version"], 2);
    let (_, reread) = setup
        .call(Some(&alice), Method::GET, &path, Value::Null)
        .await;
    assert_eq!(reread["thread"]["settings"]["model"], "model-b");
    assert_eq!(reread["title"], "Renamed");
    assert_eq!(reread["thread"]["status"], "running");

    let response = setup
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{path}/events?after_seq=0"))
                .header(header::COOKIE, &alice.cookie)
                .header("X-Enc-Key", &alice.key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/x-ndjson"
    );
    let mut first_stream = response.into_body().into_data_stream();
    let mut pending = Vec::new();
    let first: Value =
        serde_json::from_str(&next_line(&mut first_stream, &mut pending).await).unwrap();
    let second: Value =
        serde_json::from_str(&next_line(&mut first_stream, &mut pending).await).unwrap();
    assert_eq!(first["seq"], 1);
    assert_eq!(first["body"]["type"], "thread_started");
    assert_eq!(second["seq"], 2);
    assert_eq!(second["body"]["type"], "thread_settings_changed");

    let (status, changed) = setup
        .call(
            Some(&alice),
            Method::PATCH,
            &path,
            json!({
                "expected_version":2, "settings":{"model":"model-c"}
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    let third: Value =
        serde_json::from_str(&next_line(&mut first_stream, &mut pending).await).unwrap();
    assert_eq!(third["seq"], 3);
    assert_eq!(third["body"]["type"], "thread_settings_changed");

    let response = setup
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{path}/events?after_seq=2"))
                .header(header::COOKIE, &alice.cookie)
                .header("X-Enc-Key", &alice.key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut second_stream = response.into_body().into_data_stream();
    let replayed: Value =
        serde_json::from_str(&next_line(&mut second_stream, &mut Vec::new()).await).unwrap();
    assert_eq!(replayed["seq"], 3);
    assert_eq!(replayed["body"]["type"], "thread_settings_changed");
    drop(first_stream);
    drop(second_stream);

    let mut invalid = Actor {
        cookie: alice.cookie.clone(),
        csrf: "bad".into(),
        key: alice.key.clone(),
    };
    let (status, error) = setup
        .call(Some(&invalid), Method::DELETE, &path, Value::Null)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{error}");
    assert_eq!(setup.call(Some(&invalid), Method::POST, "/threads", json!({"runtime":"native","privacy":"private","custody":"attended","settings":{"model":"m"}})).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        setup
            .call(
                Some(&invalid),
                Method::PATCH,
                &path,
                json!({"expected_version":2,"status":"idle"})
            )
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        setup
            .call_without_csrf(
                &alice,
                Method::POST,
                "/threads",
                json!({"runtime":"native","privacy":"private","custody":"attended","settings":{"model":"m"}}),
            )
            .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        setup
            .call_without_csrf(
                &alice,
                Method::PATCH,
                &path,
                json!({"expected_version":2,"status":"idle"}),
            )
            .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        setup
            .call_without_csrf(&alice, Method::DELETE, &path, Value::Null)
            .await,
        StatusCode::UNAUTHORIZED
    );
    invalid.csrf = alice.csrf.clone();
    assert_eq!(
        setup
            .call(None, Method::GET, "/threads", Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, _) = setup
        .call(Some(&alice), Method::DELETE, &path, Value::Null)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        setup
            .call(Some(&alice), Method::GET, &path, Value::Null)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        setup
            .call(Some(&alice), Method::DELETE, &path, Value::Null)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn unsupported_turn_mode_is_rejected() {
    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let created = setup.create(&alice, "Turn mode", "model-a").await;
    let (status, error) = setup
        .call(
            Some(&alice),
            Method::POST,
            &format!("{}/turns", thread_path(&created)),
            json!({"input": [], "mode": "Unsupported"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["error"], "unsupported_mode");
}

#[tokio::test]
async fn turn_rejects_unknown_model_profile() {
    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let created = setup.create(&alice, "Model profile", "model-a").await;
    let path = thread_path(&created);
    let (status, updated) = setup
        .call(
            Some(&alice),
            Method::PATCH,
            &path,
            json!({
                "expected_version": 1,
                "settings": {
                    "model": "model-a",
                    "model_profile": "missing"
                }
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");

    let (status, error) = setup
        .call(
            Some(&alice),
            Method::POST,
            &format!("{path}/turns"),
            json!({"input": []}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["error"], "unknown_model_profile");
}

#[tokio::test]
async fn turn_with_user_model_profile_uses_profile_model() {
    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let (status, settings) = setup
        .call(
            Some(&alice),
            Method::PUT,
            "/agent/settings",
            json!({
                "model_profiles": {
                    "careful": {"model": "default", "effort": "high"}
                }
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{settings}");

    let (status, created) = setup
        .call(
            Some(&alice),
            Method::POST,
            "/threads",
            json!({
                "runtime": "native",
                "privacy": "non_private",
                "custody": "attended",
                "title": "Model profile",
                "settings": {"model": "model-a"}
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let path = thread_path(&created);
    let (status, updated) = setup
        .call(
            Some(&alice),
            Method::PATCH,
            &path,
            json!({
                "expected_version": 1,
                "settings": {
                    "model": "model-a",
                    "model_profile": "careful"
                }
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");

    let (status, accepted) = setup
        .call(
            Some(&alice),
            Method::POST,
            &format!("{path}/turns"),
            json!({"input": []}),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");

    let thread_id: chatbot_core::agent_log::ThreadId =
        serde_json::from_value(created["thread"]["id"].clone()).unwrap();
    let loaded = setup
        .hub
        .load(
            ALICE,
            thread_id,
            &chatbot_core::enc_key::EncryptionKey::from_header_value(KEY_A).unwrap(),
        )
        .await
        .unwrap();
    let turn_started = timeout(Duration::from_secs(2), async {
        loop {
            let events = setup
                .hub
                .log()
                .read(ALICE, thread_id, &loaded.run_key, 0, usize::MAX)
                .unwrap();
            if let Some(turn) = events.iter().filter_map(|record| {
                chatbot_core::agent_thread::decode(thread_id, record).ok()
            }).find_map(|event| match event.body {
                chatbot_core::agent_thread::EventBody::TurnStarted { turn } => Some(turn),
                _ => None,
            }) {
                break turn;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("accepted turn should have a TurnStarted event");
    assert_eq!(turn_started.model, "gpt-test");
}

#[tokio::test]
async fn patch_rejects_non_private_model_on_private_thread() {
    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let created = setup.create(&alice, "Private", "model-a").await;
    let path = thread_path(&created);
    let (status, error) = setup
        .call(
            Some(&alice),
            Method::PATCH,
            &path,
            json!({"expected_version":1, "settings":{"model":"default"}, "status":"running"}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{error}");
    assert_eq!(error["error"], "privacy_denied");
    let (status, detail) = setup.call(Some(&alice), Method::GET, &path, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["thread"]["settings"]["model"], "model-a");
    assert_eq!(detail["version"], 1);
    assert_eq!(detail["thread"]["status"], created["thread"]["status"]);
}

#[tokio::test]
async fn turn_routes_parse_turn_id_before_action_segment() {
    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let created = setup.create(&alice, "Turn routes", "model-a").await;
    let path = thread_path(&created);
    let turn_id = chatbot_core::agent_log::TurnId::new();

    let (status, _) = setup
        .call(
            Some(&alice),
            Method::POST,
            &format!("{path}/turns/{turn_id}/steer"),
            json!({"input": []}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, result) = setup
        .call(
            Some(&alice),
            Method::POST,
            &format!("{path}/turns/{turn_id}/interrupt"),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{result}");
    assert_eq!(result["accepted"], false);
}

#[tokio::test]
async fn forbidden_users_and_invalid_keys_are_rejected() {
    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let carol = setup.actor(CAROL, KEY_C);
    let (status, error) = setup
        .call(Some(&carol), Method::GET, "/threads", Value::Null)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{error}");
    assert_eq!(error["error"], "agent_threads_forbidden");
    let (status, error) = setup.call(Some(&carol), Method::POST, "/threads", json!({"runtime":"native","privacy":"private","custody":"attended","settings":{"model":"m"}})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{error}");
    assert_eq!(error["error"], "agent_threads_forbidden");
    let created = setup.create(&alice, "title", "model").await;
    let mut bad_key = Actor {
        cookie: alice.cookie.clone(),
        csrf: alice.csrf.clone(),
        key: KEY_B.into(),
    };
    let (status, error) = setup
        .call(Some(&bad_key), Method::GET, "/threads", Value::Null)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{error}");
    bad_key.key = KEY_A.into();
    assert_eq!(setup.call(Some(&alice), Method::POST, "/threads", json!({"runtime":"native","privacy":"private","custody":"attended","settings":{"model":"m"}})).await.0, StatusCode::CREATED);
    assert_eq!(created["thread"]["id"].is_string(), true);
}

#[tokio::test]
async fn server_managed_thread_create_and_get_with_master_key() {
    let _guard = serial();
    let master_key = chatbot_core::enc_key::EncryptionKey::from_header_value("server-master-key").unwrap();
    let setup = Setup::with_master_key(Some(master_key));
    let alice = setup.actor(ALICE, KEY_A);
    let (status, created) = setup.call(Some(&alice), Method::POST, "/threads", json!({
        "runtime":"native", "privacy":"private", "custody":"server_managed",
        "title":"Server managed", "settings":{"model":"model-a"}
    })).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["thread"]["custody"], "server_managed");
    let (status, detail) = setup
        .call(Some(&alice), Method::GET, &thread_path(&created), Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["thread"]["custody"], "server_managed");
    assert_eq!(detail["title"], "Server managed");
}

#[tokio::test]
async fn server_managed_thread_create_without_master_key_is_rejected() {
    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let (status, error) = setup.call(Some(&alice), Method::POST, "/threads", json!({
        "runtime":"native", "privacy":"private", "custody":"server_managed",
        "settings":{"model":"model-a"}
    })).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{error}");
    assert_eq!(error["error"], "thread_storage_unavailable");
}

#[tokio::test]
async fn server_managed_restart_recovery_queues_continuation() {
    use chatbot_core::{
        agent_log::{CustodyMode, NewThread, RuntimeKind, TurnId},
        agent_thread::{EventBody, EventOrigin, TurnStatus, TurnSummary},
        config::PrivacyLevel,
    };

    let _guard = serial();
    let master_key = chatbot_core::enc_key::EncryptionKey::from_header_value("server-master-recovery-key").unwrap();
    let setup = Setup::with_master_key(Some(master_key.clone()));
    let data_key = chatbot_core::enc_key::EncryptionKey::from_header_value(KEY_A).unwrap();
    let (index, _) = setup.hub.log().create_thread_with_master_key(
        NewThread {
            owner: ALICE.into(),
            conversation_id: None,
            runtime: RuntimeKind::Native,
            privacy: PrivacyLevel::Private,
            custody: CustodyMode::ServerManaged,
            parent_thread_id: None,
            agent_path: None,
        },
        &data_key,
        Some(&master_key),
        1,
    ).unwrap();
    let turn_id = TurnId::new();
    let loaded = setup.hub.load(ALICE, index.id, &data_key).await.unwrap();
    loaded.emit(
        setup.hub.log(),
        Some(turn_id),
        EventOrigin::Native,
        EventBody::TurnStarted {
            turn: TurnSummary {
                id: turn_id,
                ordinal: 0,
                status: TurnStatus::InProgress,
                started_at_ms: 2,
                completed_at_ms: None,
                usage: Default::default(),
                model: "local".into(),
            },
        },
        2,
    ).await.unwrap();

    let restarted = ThreadHub::with_server_master_key(setup.hub.log(), Some(master_key));
    let recovered = restarted.load(ALICE, index.id, &data_key).await.unwrap();
    assert!(recovered.take_resume_pending().await);
    assert!(!recovered.take_resume_pending().await);
    let events = restarted.log().read(ALICE, index.id, &recovered.run_key, 0, usize::MAX).unwrap();
    let events: Vec<_> = events.iter().map(|record| chatbot_core::agent_thread::decode(index.id, record).unwrap()).collect();
    assert!(events.iter().any(|event| matches!(&event.body,
        EventBody::TurnCompleted { turn } if turn.id == turn_id && turn.status == TurnStatus::Interrupted
    )));
}

async fn next_line<S>(stream: &mut S, pending: &mut Vec<u8>) -> String
where
    S: Stream<Item = Result<axum::body::Bytes, axum::Error>> + Unpin,
{
    loop {
        if let Some(newline) = pending.iter().position(|byte| *byte == b'\n') {
            let line = pending.drain(..=newline).collect::<Vec<_>>();
            return String::from_utf8(line[..line.len() - 1].to_vec()).unwrap();
        }
        let frame = timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("timed out waiting for event frame")
            .expect("event stream ended")
            .expect("event stream failed");
        pending.extend_from_slice(&frame);
    }
}

#[tokio::test]
async fn user_input_requests_are_listed_and_answered_by_owner_only() {
    use chatbot_agent::requests::{UserInputBroker, UserInputRequest};
    use chatbot_core::agent_log::{RequestId, ThreadId, TurnId};

    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let bob = setup.actor(BOB, KEY_B);
    let created = setup.create(&alice, "Questions", "model-a").await;
    let path = thread_path(&created);
    let thread_id: ThreadId =
        serde_json::from_value(created["thread"]["id"].clone()).unwrap();
    let key = chatbot_core::enc_key::EncryptionKey::from_header_value(KEY_A).unwrap();
    let loaded = setup.hub.load(ALICE, thread_id, &key).await.unwrap();
    let request_id = RequestId::new();
    let future = loaded.requests.ask(
        TurnId::new(),
        UserInputRequest {
            request_id,
            questions: vec![],
        },
    );

    let (status, listed) = setup
        .call(Some(&alice), Method::GET, "/requests", Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["requests"].as_array().unwrap().len(), 1);
    let (status, listed) = setup
        .call(Some(&bob), Method::GET, "/requests", Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert!(listed["requests"].as_array().unwrap().is_empty());

    let answer = json!({"answers":[{"question_id":"q","selected":["yes"],"text":null}]});
    let (status, _) = setup
        .call(
            Some(&bob),
            Method::POST,
            &format!("{path}/user_input/{request_id}"),
            answer.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, error) = setup
        .call(
            Some(&alice),
            Method::POST,
            &format!("{path}/user_input/{}", RequestId::new()),
            answer.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(error["error"], "request_not_found");
    let (status, error) = setup
        .call(
            Some(&alice),
            Method::POST,
            &format!("{path}/user_input/not-an-id"),
            answer.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");

    let (status, result) = setup
        .call(
            Some(&alice),
            Method::POST,
            &format!("{path}/user_input/{request_id}"),
            answer,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let answers = timeout(Duration::from_secs(3), future)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answers[0].question_id, "q");
    let (_, listed) = setup
        .call(Some(&alice), Method::GET, "/requests", Value::Null)
        .await;
    assert!(listed["requests"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn approval_decisions_are_validated_and_delivered() {
    use chatbot_agent::requests::ApprovalBroker;
    use chatbot_core::agent_log::{RequestId, ThreadId, TurnId};
    use chatbot_core::agent_thread::{ApprovalKind, ApprovalRequest, ReviewDecision};

    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let created = setup.create(&alice, "Approvals", "model-a").await;
    let path = thread_path(&created);
    let thread_id: ThreadId =
        serde_json::from_value(created["thread"]["id"].clone()).unwrap();
    let key = chatbot_core::enc_key::EncryptionKey::from_header_value(KEY_A).unwrap();
    let loaded = setup.hub.load(ALICE, thread_id, &key).await.unwrap();
    let request_id = RequestId::new();
    let future = loaded.requests.request_approval(ApprovalRequest {
        id: request_id,
        thread_id,
        turn_id: TurnId::new(),
        agent_path: None,
        kind: ApprovalKind::McpTool {
            server: "srv".into(),
            tool: "tool".into(),
            args: json!({}),
        },
        policy_version: 1,
        sandbox_profile: "default".into(),
        cwd: "/".into(),
        created_at_ms: 1,
        expires_at_ms: None,
    });
    let url = format!("{path}/approvals/{request_id}");

    for invalid in [
        json!({}),
        json!({"decision":{}}),
        json!({"decision":{"network_amendment":{"host":"example.com","scope":"forever"}}}),
        json!({"decision":"maybe"}),
        json!("approved"),
    ] {
        let (status, error) = setup
            .call(Some(&alice), Method::POST, &url, invalid.clone())
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}: {error}");
    }

    let (status, result) = setup
        .call(Some(&alice), Method::POST, &url, json!({"decision":{"denied":{"reason":null}}}))
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let decision = timeout(Duration::from_secs(3), future)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decision, ReviewDecision::Denied { reason: None });

    let (status, error) = setup
        .call(Some(&alice), Method::POST, &url, json!({"decision":"approved"}))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "approval_stale");
}
