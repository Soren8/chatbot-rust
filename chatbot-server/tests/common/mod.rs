#![allow(dead_code)]

pub use chatbot_test_support::*;

mod mock_upstream;
pub use mock_upstream::*;

mod owned_router;
pub use owned_router::*;

use std::path::PathBuf;

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
    Router,
};
use chatbot_core::user_store::{CreateOutcome, UserStore};
use chatbot_server::{build_router_with_services, compose_services, services::AppServices};
use tower::ServiceExt;

/// `chatbot_test_support::test_lock` that also clears the global 5xx counter,
/// so a test only sees errors it caused.
pub fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    let guard = chatbot_test_support::test_lock();
    chatbot_server::test_instrumentation::take_error_count();
    guard
}

pub fn workspace_router(static_root: PathBuf) -> (Router, AppServices) {
    let services = compose_services(&chatbot_core::config::app_config())
        .expect("compose workspace services");
    let router = build_router_with_services(static_root, services.clone());
    (router, services)
}

pub fn setup_workspace() -> TestWorkspace {
    std::env::set_var("SECRET_KEY", "integration_test_secret");
    TestWorkspace::with_openai_provider()
}

/// [`setup_workspace`] with the provider and Brave pointed at `mock`.
pub fn setup_mock_workspace(mock: &MockUpstream) -> TestWorkspace {
    std::env::set_var("SECRET_KEY", "integration_test_secret");
    mock.workspace()
}

/// Creates `username` in the workspace user store; an existing user is kept.
pub fn seed_user(username: &str, password: &str) {
    let mut store = UserStore::new().expect("initialise user store");
    let hashed = bcrypt::hash(password, bcrypt::DEFAULT_COST).expect("hash password");
    match store.create_user(username, &hashed) {
        Ok(CreateOutcome::Created) | Ok(CreateOutcome::AlreadyExists) => {}
        Err(err) => panic!("failed to create test user: {err}"),
    }
}

pub fn csrf_from_home(html: &str) -> String {
    extract_meta_csrf_token(html).expect("home csrf token present")
}

/// New guest session from `GET /`: (cookie, csrf token).
pub async fn guest_session(app: &Router) -> (String, String) {
    let home = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /");
    assert_eq!(home.status(), StatusCode::OK);
    let cookie = home
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .map(extract_cookie)
        .expect("session cookie");
    let body = to_bytes(home.into_body(), 256 * 1024)
        .await
        .expect("home body");
    let csrf = csrf_from_home(std::str::from_utf8(&body).expect("home utf8"));
    (cookie, csrf)
}
