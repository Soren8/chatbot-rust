//! Rate-limit keying: rotating unknown session cookies must not escape the
//! per-client budget.

use std::env;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use chatbot_core::{config, rate_limit};
use chatbot_server::{build_router, resolve_static_root};
use tower::ServiceExt;

use crate::common;

struct DisabledLimitsOnDrop;

impl Drop for DisabledLimitsOnDrop {
    fn drop(&mut self) {
        env::set_var("RATE_LIMIT_PER_USER_PER_MINUTE", "0");
        env::set_var("RATE_LIMIT_GLOBAL_PER_MINUTE", "0");
        config::reset();
        rate_limit::reset();
    }
}

#[tokio::test]
async fn rotating_unknown_session_cookies_share_the_client_budget() {
    let _guard = common::test_lock();
    env::set_var("SECRET_KEY", "integration_test_secret");
    env::set_var("RATE_LIMIT_PER_USER_PER_MINUTE", "2");
    env::set_var("RATE_LIMIT_GLOBAL_PER_MINUTE", "0");
    config::reset();
    rate_limit::reset();
    let _restore = DisabledLimitsOnDrop;
    let _workspace = common::TestWorkspace::with_openai_provider();

    let app = build_router(resolve_static_root());
    let mut statuses = Vec::new();
    for i in 0..3 {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/login")
                    .header(header::COOKIE, format!("session=audit-rotating-{i}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("GET /login");
        statuses.push(response.status());
    }

    assert_eq!(
        statuses,
        vec![StatusCode::OK, StatusCode::OK, StatusCode::TOO_MANY_REQUESTS],
        "unknown cookies must fall back to the client IP bucket"
    );
}
