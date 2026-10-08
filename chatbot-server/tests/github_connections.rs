use std::sync::{Arc, Mutex, OnceLock};

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
    Router,
};
use chatbot_core::{
    account_service::AccountService,
    github::{GithubError, GithubHttp},
    github_connections::GithubConnectionService,
    session::{ChatService, ChatSessionStore},
    session_identity::HttpSessionStore,
};
use chatbot_server::{
    build_router_with_services, identity::RequestIdentity, resolve_static_root,
    services::AppServices,
};
use serde_json::{json, Value};
use tower::ServiceExt;

mod common;

const ALICE: &str = "github_alice";
const BOB: &str = "github_bob";
const KEY_A: &str = "test-fernet-key-github-alice";
const KEY_B: &str = "test-fernet-key-github-bob";

#[derive(Clone)]
struct Actor {
    cookie: String,
    csrf: String,
    key: String,
}

struct FakeGithubHttp {
    status: u16,
    body: Value,
    requests: Arc<Mutex<usize>>,
}
impl GithubHttp for FakeGithubHttp {
    fn request(
        &self,
        method: &str,
        url: &str,
        bearer: &str,
        _: Option<&Value>,
    ) -> Result<(u16, Value), GithubError> {
        assert_eq!(method, "GET");
        assert!(url.ends_with("/user"));
        assert_eq!(bearer, "ghp-test-token");
        *self.requests.lock().unwrap() += 1;
        Ok((self.status, self.body.clone()))
    }
}

struct Setup {
    _workspace: common::TestWorkspace,
    app: Router,
    identity: Arc<HttpSessionStore>,
}
impl Setup {
    fn new(http: Option<Arc<dyn GithubHttp + Send + Sync>>) -> Self {
        std::env::set_var("SECRET_KEY", "github-integration-test-secret");
        let config = format!(
            r#"
llms:
  - provider_name: default
    type: openai
    model_name: gpt-test
    base_url: https://api.openai.com/v1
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
            "github-verifier-secret",
        );
        let users = accounts.users().unwrap();
        for (user, secret) in [(ALICE, KEY_A), (BOB, KEY_B)] {
            users.ensure_key_verifier(user, secret.as_bytes()).unwrap();
        }
        let connections =
            GithubConnectionService::open(workspace.path(), accounts.clone()).unwrap();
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
        .with_github_connection_service(connections)
        .with_github_http(http, "https://github.test/api".into());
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
        let payload = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}))
        };
        (status, payload)
    }
    async fn create(&self, actor: &Actor, kind: Value) -> Value {
        let (status, record) = self
            .call(Some(actor), Method::POST, "/github_connections", kind)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{record}");
        record
    }
}
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}
fn path(record: &Value) -> String {
    format!("/github_connections/{}", record["id"].as_str().unwrap())
}
fn assert_error(result: &(StatusCode, Value), status: StatusCode, error: &str) {
    assert_eq!(result.0, status, "{:?}", result.1);
    assert_eq!(result.1["error"], error);
}

#[tokio::test]
async fn github_connection_crud_redacts_token_and_isolates_users() {
    let _guard = serial();
    let setup = Setup::new(None);
    let alice = setup.actor(ALICE, KEY_A);
    let bob = setup.actor(BOB, KEY_B);
    let record = setup
        .create(
            &alice,
            json!({"name":"work","kind":"token","account_login":"octo","token":"ghp-test-token"}),
        )
        .await;
    assert_eq!(record["revision"], 1);
    assert!(record["has_token"].as_bool().unwrap());
    assert!(!record.to_string().contains("ghp-test-token"));
    let p = path(&record);
    let (status, records) = setup
        .call(
            Some(&alice),
            Method::GET,
            "/github_connections",
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(records.as_array().unwrap().len(), 1);
    assert!(!records.to_string().contains("ghp-test-token"));
    let (status, bob_records) = setup
        .call(Some(&bob), Method::GET, "/github_connections", Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bob_records, json!([]));
    assert_error(
        &setup
            .call(
                Some(&bob),
                Method::PATCH,
                &p,
                json!({"expected_revision":1,"name":"foreign"}),
            )
            .await,
        StatusCode::NOT_FOUND,
        "connection_not_found",
    );
    assert_error(
        &setup
            .call(
                Some(&bob),
                Method::DELETE,
                &p,
                json!({"expected_revision":1}),
            )
            .await,
        StatusCode::NOT_FOUND,
        "connection_not_found",
    );
    let (status, updated) = setup
        .call(
            Some(&alice),
            Method::PATCH,
            &p,
            json!({"expected_revision":1,"name":"renamed"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["revision"], 2);
    assert!(!updated.to_string().contains("ghp-test-token"));
    assert_eq!(
        setup
            .call(
                Some(&alice),
                Method::DELETE,
                &p,
                json!({"expected_revision":2})
            )
            .await
            .0,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn token_checks_record_login_and_failure() {
    let _guard = serial();
    let requests = Arc::new(Mutex::new(0));
    let http: Arc<dyn GithubHttp + Send + Sync> = Arc::new(FakeGithubHttp {
        status: 200,
        body: json!({"login":"octo"}),
        requests: requests.clone(),
    });
    let setup = Setup::new(Some(http));
    let alice = setup.actor(ALICE, KEY_A);
    let record = setup
        .create(
            &alice,
            json!({"name":"work","kind":"token","account_login":"octo","token":"ghp-test-token"}),
        )
        .await;
    let p = path(&record);
    let (status, checked) = setup
        .call(
            Some(&alice),
            Method::POST,
            &format!("{p}/check"),
            json!({"expected_revision":1}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{checked}");
    assert_eq!(checked["login"], "octo");
    let (status, list) = setup
        .call(
            Some(&alice),
            Method::GET,
            "/github_connections",
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list[0]["last_check"]["login"], "octo");
    assert_eq!(*requests.lock().unwrap(), 1);

    let fail_http: Arc<dyn GithubHttp + Send + Sync> = Arc::new(FakeGithubHttp {
        status: 401,
        body: json!({}),
        requests,
    });
    let failed = Setup::new(Some(fail_http));
    let alice = failed.actor(ALICE, KEY_A);
    let record = failed
        .create(
            &alice,
            json!({"name":"failed","kind":"token","account_login":"octo","token":"ghp-test-token"}),
        )
        .await;
    let (status, result) = failed
        .call(
            Some(&alice),
            Method::POST,
            &format!("{}/check", path(&record)),
            json!({"expected_revision":1}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{result}");
    assert_eq!(result["status"], "failed");
    let (_, list) = failed
        .call(
            Some(&alice),
            Method::GET,
            "/github_connections",
            Value::Null,
        )
        .await;
    assert_eq!(list[0]["last_check"]["status"], "failed");
}

#[tokio::test]
async fn app_check_is_conflict_without_recording_check() {
    let _guard = serial();
    let setup = Setup::new(None);
    let alice = setup.actor(ALICE, KEY_A);
    let record = setup
        .create(
            &alice,
            json!({"name":"installation","kind":"app","account_login":"octo","installation_id":42}),
        )
        .await;
    assert_error(
        &setup
            .call(
                Some(&alice),
                Method::POST,
                &format!("{}/check", path(&record)),
                json!({"expected_revision":1}),
            )
            .await,
        StatusCode::CONFLICT,
        "github_app_not_configured",
    );
    let (_, list) = setup
        .call(
            Some(&alice),
            Method::GET,
            "/github_connections",
            Value::Null,
        )
        .await;
    assert_eq!(list[0]["last_check"], Value::Null);
}
