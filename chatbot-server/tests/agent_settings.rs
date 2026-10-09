use std::sync::Arc;

use axum::{body::{to_bytes, Body}, http::{header, Method, Request, StatusCode}, Router};
use chatbot_core::{account_service::AccountService, agent_settings::{AgentSettingsService, ModelProfile}, enc_key::EncryptionKey, session::{ChatService, ChatSessionStore}, session_identity::HttpSessionStore};
use chatbot_server::{build_router_with_services, identity::RequestIdentity, resolve_static_root, services::AppServices};
use serde_json::{json, Value};
use tower::ServiceExt;

mod common;

const ALICE: &str = "settings_alice";
const KEY: &str = "test-fernet-key-settings-alice";

struct Setup {
    _workspace: common::TestWorkspace,
    app: Router,
    identity: Arc<HttpSessionStore>,
}

impl Setup {
    fn new() -> Self {
        std::env::set_var("SECRET_KEY", "agent-settings-integration-test-secret");
        let workspace = common::TestWorkspace::with_config(&format!(
            r#"
llms:
  - provider_name: default
    type: openai
    model_name: gpt-test
    base_url: https://api.openai.com/v1
    api_key: "${{OPENAI_API_KEY}}"
external_connections:
  enabled: true
  allowed_users: [{ALICE}]
  allow_public_https: true
  targets: []
"#
        ));
        let accounts = AccountService::with_root_and_secret(workspace.path().join("accounts"), "settings-verifier-secret");
        let users = accounts.users().unwrap();
        users.ensure_key_verifier(ALICE, KEY.as_bytes()).unwrap();
        let settings = AgentSettingsService::open(workspace.path(), accounts.clone()).unwrap();
        let identity = Arc::new(HttpSessionStore::new(3600));
        let chat = ChatService::with_storage_and_accounts(
            Arc::new(ChatSessionStore::new(3600, "You are helpful".into())),
            workspace.path().to_path_buf(), accounts.clone(),
        );
        let services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(identity.clone(), true))
            .with_chat_service(chat).with_account_service(accounts).with_agent_settings_service(settings);
        let app = build_router_with_services(resolve_static_root(), services);
        Self { _workspace: workspace, app, identity }
    }

    fn actor(&self) -> (String, String) {
        let login = self.identity.finalize_login(None, ALICE, true).unwrap();
        (common::extract_cookie(&login.set_cookie), login.csrf_token)
    }

    async fn call(&self, method: Method, body: Value, actor: &(String, String)) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method.clone()).uri("/agent/settings")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &actor.0).header("X-Enc-Key", KEY);
        if method != Method::GET { request = request.header("X-CSRF-Token", &actor.1); }
        let response = self.app.clone().oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (status, if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap() })
    }
}

#[tokio::test]
async fn user_settings_put_get_roundtrip_and_invalid_profile() {
    let setup = Setup::new();
    let actor = setup.actor();
    let value = json!({
        "default_permission_profile":"read-only",
        "disabled_tools":["apply_patch"],
        "model_profiles":{"careful":{"model":"gpt-test","effort":"high"}}
    });
    let (status, response) = setup.call(Method::PUT, value.clone(), &actor).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response, value);
    let (status, response) = setup.call(Method::GET, json!({}), &actor).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response, value);

    let (status, response) = setup.call(Method::PUT, json!({
        "model_profiles":{"not a name":{"model":"gpt-test"}}
    }), &actor).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert_eq!(response["error"], "invalid_agent_settings_profile");
}

#[test]
fn model_profile_serializes_with_optional_effort() {
    let profile = ModelProfile { model: "gpt-test".into(), effort: None };
    assert_eq!(serde_json::to_value(profile).unwrap(), json!({"model":"gpt-test","effort":null}));
}
