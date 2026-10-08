use std::sync::{Arc, Mutex, OnceLock};

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
    Router,
};
use chatbot_core::{
    account_service::AccountService,
    session::{ChatService, ChatSessionStore},
    session_identity::HttpSessionStore,
    workspaces::WorkspaceService,
};
use chatbot_server::{
    build_router_with_services, identity::RequestIdentity, resolve_static_root,
    services::AppServices,
};
use serde_json::{json, Value};
use tower::ServiceExt;

mod common;
const ALICE: &str = "workspace_alice";
const BOB: &str = "workspace_bob";
const KEY_A: &str = "test-fernet-key-workspace-alice";
const KEY_B: &str = "test-fernet-key-workspace-bob";

#[derive(Clone)]
struct Actor {
    cookie: String,
    csrf: String,
    key: String,
}
struct Setup {
    _workspace: common::TestWorkspace,
    app: Router,
    identity: Arc<HttpSessionStore>,
}
impl Setup {
    fn new() -> Self {
        std::env::set_var("SECRET_KEY", "workspace-integration-test-secret");
        let config = format!("\nllms:\n  - provider_name: default\n    type: openai\n    model_name: gpt-test\n    base_url: https://api.openai.com/v1\n    api_key: \"${{OPENAI_API_KEY}}\"\nexternal_connections:\n  enabled: true\n  allowed_users: [{ALICE}, {BOB}]\n  allow_public_https: true\n  targets: []\n");
        let workspace = common::TestWorkspace::with_config(&config);
        let accounts = AccountService::with_root_and_secret(
            workspace.path().join("accounts"),
            "workspace-verifier-secret",
        );
        let users = accounts.users().unwrap();
        for (user, key) in [(ALICE, KEY_A), (BOB, KEY_B)] {
            users.ensure_key_verifier(user, key.as_bytes()).unwrap();
        }
        let records = WorkspaceService::open(workspace.path(), accounts.clone()).unwrap();
        let identity = Arc::new(HttpSessionStore::new(3600));
        let chat = ChatService::with_storage_and_accounts(
            Arc::new(ChatSessionStore::new(3600, "You are helpful".into())),
            workspace.path().to_path_buf(),
            accounts.clone(),
        );
        let services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(
            identity.clone(),
            true,
        ))
        .with_chat_service(chat)
        .with_account_service(accounts)
        .with_workspace_service(records);
        let app = build_router_with_services(resolve_static_root(), services);
        Self {
            _workspace: workspace,
            app,
            identity,
        }
    }
    fn actor(&self, user: &str, key: &str) -> Actor {
        let login = self.identity.finalize_login(None, user, true).unwrap();
        Actor {
            cookie: common::extract_cookie(&login.set_cookie),
            csrf: login.csrf_token,
            key: key.into(),
        }
    }
    async fn call(
        &self,
        actor: &Actor,
        method: Method,
        path: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &actor.cookie)
            .header("X-Enc-Key", &actor.key);
        if method != Method::GET {
            request = request.header("X-CSRF-Token", &actor.csrf);
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (
            status,
            if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes).unwrap()
            },
        )
    }
}
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}
fn path(record: &Value) -> String {
    format!("/workspaces/{}", record["id"].as_str().unwrap())
}

#[tokio::test]
async fn workspace_routes_create_list_get_quota_delete_and_isolate() {
    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let bob = setup.actor(BOB, KEY_B);
    let (status, created) = setup
        .call(
            &alice,
            Method::POST,
            "/workspaces",
            json!({"name":" Project ","privacy":"private"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let record = &created["workspace"];
    assert_eq!(record["name"], "Project");
    let target = path(record);
    let (status, list) = setup
        .call(&alice, Method::GET, "/workspaces", Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["workspaces"].as_array().unwrap().len(), 1);
    let (status, found) = setup.call(&alice, Method::GET, &target, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(found["workspace"], *record);
    for n in 2..=3 {
        let result = setup
            .call(
                &alice,
                Method::POST,
                "/workspaces",
                json!({"name":format!("Project {n}"),"privacy":"private"}),
            )
            .await;
        assert_eq!(result.0, StatusCode::CREATED, "{:?}", result.1);
    }
    let (status, error) = setup
        .call(
            &alice,
            Method::POST,
            "/workspaces",
            json!({"name":"Fourth","privacy":"private"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"], "workspace_limit");
    let (status, error) = setup
        .call(
            &alice,
            Method::DELETE,
            &target,
            json!({"expected_revision":1,"confirm_name":"Wrong"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["error"], "confirmation_mismatch");
    assert_eq!(
        setup.call(&bob, Method::GET, &target, Value::Null).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        setup
            .call(
                &alice,
                Method::DELETE,
                &target,
                json!({"expected_revision":1,"confirm_name":"Project"})
            )
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        setup
            .call(&alice, Method::GET, &target, Value::Null)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}
