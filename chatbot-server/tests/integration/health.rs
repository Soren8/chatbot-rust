use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use chatbot_server::resolve_static_root;
use serde_json::json;
use tower::ServiceExt;

use crate::common;

#[tokio::test]
async fn health_route_returns_status_payload() {
    common::init_tracing();

    let router = common::owned_router(resolve_static_root());
    let app = router.app.clone();

    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /health");

    assert_eq!(response.status(), StatusCode::OK);

    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("read body");
    let payload: serde_json::Value =
        serde_json::from_slice(&body).expect("health response JSON payload");

    assert_eq!(payload, json!({ "status": "healthy" }));
}

#[tokio::test]
async fn deep_health_route_includes_dependency_checks() {
    common::init_tracing();

    let router = common::owned_router(resolve_static_root());
    let app = router.app.clone();

    let response = app
        .oneshot(
            Request::builder()
                .uri("/health?deep=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /health?deep=true");

    let http_status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("read body");
    let payload: serde_json::Value =
        serde_json::from_slice(&body).expect("deep health response JSON payload");

    // The owned config has no voice health URL, so nothing is probed and the
    // voice component reports ok; history opens under the temporary root.
    assert_eq!(
        payload,
        json!({
            "status": "healthy",
            "checks": { "history": "ok", "voice_service": "ok" }
        })
    );
    assert_eq!(http_status, StatusCode::OK);
}
