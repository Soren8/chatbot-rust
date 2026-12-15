use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, Response, StatusCode},
};
use chatbot_core::user_store::UserStore;
use chatbot_server::{build_router, resolve_static_root};
use tower::ServiceExt;

use crate::common;

const REMEMBER_MAX_AGE: &str = "2592000";

fn build_app() -> axum::Router {
    build_router(resolve_static_root())
}

fn set_cookie_values(headers: &axum::http::HeaderMap) -> Vec<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(str::to_owned)
        .collect()
}

fn cookie_pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap_or(set_cookie).trim().to_owned()
}

fn find_set_cookie(cookies: &[String], name: &str) -> Option<String> {
    cookies
        .iter()
        .find(|cookie| cookie.starts_with(&format!("{name}=")))
        .cloned()
}

async fn login_page(app: &axum::Router, cookie: Option<&str>) -> (String, String) {
    let mut request = Request::builder().uri("/login");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .expect("GET /login");
    assert_eq!(response.status(), StatusCode::OK);
    let guest = find_set_cookie(&set_cookie_values(response.headers()), "session")
        .map(|c| cookie_pair(&c))
        .expect("guest session cookie");
    let body = to_bytes(response.into_body(), 64 * 1024).await.expect("body");
    let csrf = common::extract_csrf_token(std::str::from_utf8(&body).expect("utf8"))
        .expect("csrf token");
    (guest, csrf)
}

async fn post_login(
    app: &axum::Router,
    username: &str,
    password: &str,
    remember: bool,
    storage_key: Option<&str>,
) -> Response<Body> {
    let (guest, csrf) = login_page(app, None).await;
    let mut payload = format!(
        "username={}&password={}&csrf_token={}",
        urlencoding::encode(username),
        urlencoding::encode(password),
        urlencoding::encode(&csrf)
    );
    if remember {
        payload.push_str("&remember_me=on");
    }
    if let Some(key) = storage_key {
        payload.push_str(&format!("&storage_key={}", urlencoding::encode(key)));
    }
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, guest)
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .expect("POST /login")
}

async fn get_home(app: &axum::Router, cookie: &str) -> Response<Body> {
    app.clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /")
}

fn register_verifier(username: &str, password: &str) {
    let store = UserStore::new().expect("user store");
    let key = store.derive_encryption_key(username, password).expect("derive key");
    store.ensure_key_verifier(username, &key).expect("register verifier");
}

#[tokio::test]
async fn home_slides_unremembered_enc_key_cookie_with_session() {
    common::init_tracing();
    let _guard = common::test_lock();
    let _workspace = common::setup_workspace();
    let username = "audit_slide";
    let password = "Sup3rS3cret!";
    common::seed_user(username, password);
    let app = build_app();

    let login = post_login(&app, username, password, false, None).await;
    assert_eq!(login.status(), StatusCode::FOUND);
    let cookies = set_cookie_values(login.headers());
    let session = cookie_pair(&find_set_cookie(&cookies, "session").expect("session"));
    let login_enc = find_set_cookie(&cookies, "enc_key").expect("enc_key Set-Cookie");

    let home = get_home(&app, &format!("{session}; {}", cookie_pair(&login_enc))).await;
    assert_eq!(home.status(), StatusCode::OK);
    let refreshed = find_set_cookie(&set_cookie_values(home.headers()), "enc_key")
        .expect("GET / must slide the unremembered enc_key cookie");
    assert_eq!(
        refreshed, login_enc,
        "refreshed enc_key must carry the same value and the session max-age"
    );
}

#[tokio::test]
async fn home_never_slides_unverified_enc_key_cookie() {
    common::init_tracing();
    let _guard = common::test_lock();
    let _workspace = common::setup_workspace();
    let username = "audit_slide_bad";
    let password = "Sup3rS3cret!";
    common::seed_user(username, password);
    let app = build_app();

    let login = post_login(&app, username, password, false, None).await;
    let cookies = set_cookie_values(login.headers());
    let session = cookie_pair(&find_set_cookie(&cookies, "session").expect("session"));

    let home = get_home(&app, &format!("{session}; enc_key=not-the-right-key")).await;
    assert_eq!(home.status(), StatusCode::OK);
    let cookies = set_cookie_values(home.headers());
    assert!(
        cookies.iter().all(|c| !c.starts_with("enc_key")),
        "unverified key must not be re-emitted: {cookies:?}"
    );
}

#[tokio::test]
async fn home_auto_restore_refreshes_enc_key_cookies_for_remember_lifetime() {
    common::init_tracing();
    let _guard = common::test_lock();
    let _workspace = common::setup_workspace();
    let username = "audit_restore";
    let password = "Sup3rS3cret!";
    common::seed_user(username, password);
    let app = build_app();

    let login = post_login(&app, username, password, true, None).await;
    assert_eq!(login.status(), StatusCode::FOUND);
    let cookies = set_cookie_values(login.headers());
    let remember = cookie_pair(&find_set_cookie(&cookies, "remember").expect("remember"));
    let account_name = format!("enc_key-{username}");
    let account_enc =
        cookie_pair(&find_set_cookie(&cookies, &account_name).expect("account enc_key"));
    let key_value = account_enc
        .strip_prefix(&format!("{account_name}="))
        .expect("account value")
        .to_owned();

    let home = get_home(&app, &format!("{remember}; {account_enc}")).await;
    assert_eq!(home.status(), StatusCode::OK);
    let cookies = set_cookie_values(home.headers());
    for name in ["enc_key", account_name.as_str()] {
        let set = find_set_cookie(&cookies, name)
            .unwrap_or_else(|| panic!("restore must re-emit {name}: {cookies:?}"));
        assert_eq!(cookie_pair(&set), format!("{name}={key_value}"));
        assert!(
            set.contains(&format!("Max-Age={REMEMBER_MAX_AGE}")),
            "{name} must get a fresh remember lifetime: {set}"
        );
    }
}

#[tokio::test]
async fn home_auto_restore_skips_unverified_enc_key() {
    common::init_tracing();
    let _guard = common::test_lock();
    let _workspace = common::setup_workspace();
    let username = "audit_restore_bad";
    let password = "Sup3rS3cret!";
    common::seed_user(username, password);
    let app = build_app();

    let login = post_login(&app, username, password, true, None).await;
    let cookies = set_cookie_values(login.headers());
    let remember = cookie_pair(&find_set_cookie(&cookies, "remember").expect("remember"));

    let home = get_home(&app, &format!("{remember}; enc_key-{username}=wrong-key")).await;
    assert_eq!(home.status(), StatusCode::OK);
    let cookies = set_cookie_values(home.headers());
    assert!(
        cookies.iter().all(|c| !c.starts_with("enc_key")),
        "unverified key must not be emitted on restore: {cookies:?}"
    );
}

#[tokio::test]
async fn salt_rejects_invalid_username_with_400() {
    common::init_tracing();
    let _guard = common::test_lock();
    let _workspace = common::setup_workspace();
    let app = build_app();

    let response = app
        .oneshot(
            Request::builder()
                .uri("/auth/salt/a.b")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /auth/salt/a.b");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(chatbot_server::test_instrumentation::take_error_count(), 0);
}

#[tokio::test]
async fn login_with_mismatched_storage_key_is_invalid_credentials() {
    common::init_tracing();
    let _guard = common::test_lock();
    let _workspace = common::setup_workspace();
    let username = "audit_mismatch";
    let password = "Sup3rS3cret!";
    common::seed_user(username, password);
    register_verifier(username, password);
    let app = build_app();

    let response = post_login(&app, username, password, false, Some("some-other-key")).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = to_bytes(response.into_body(), 16 * 1024).await.expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json body");
    assert_eq!(json["error"], "Invalid credentials");
}

#[tokio::test]
async fn logout_clears_site_cache() {
    common::init_tracing();
    let _guard = common::test_lock();
    let _workspace = common::setup_workspace();
    let username = "audit_logout";
    let password = "Sup3rS3cret!";
    common::seed_user(username, password);
    let app = build_app();

    let login = post_login(&app, username, password, false, None).await;
    let session = cookie_pair(
        &find_set_cookie(&set_cookie_values(login.headers()), "session").expect("session"),
    );
    let response = app
        .oneshot(
            Request::builder()
                .uri("/logout")
                .header(header::COOKIE, session)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /logout");
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers().get("Clear-Site-Data").and_then(|v| v.to_str().ok()),
        Some("\"cache\"")
    );
}

#[tokio::test]
async fn forget_clears_site_cache() {
    common::init_tracing();
    let _guard = common::test_lock();
    let _workspace = common::setup_workspace();
    let username = "audit_forget";
    let password = "Sup3rS3cret!";
    common::seed_user(username, password);
    let app = build_app();

    let login = post_login(&app, username, password, true, None).await;
    let remember = cookie_pair(
        &find_set_cookie(&set_cookie_values(login.headers()), "remember").expect("remember"),
    );
    let (guest, csrf) = login_page(&app, Some(&remember)).await;
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/login/forget")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("{guest}; {remember}"))
                .body(Body::from(format!(
                    "csrf_token={}&username={}",
                    urlencoding::encode(&csrf),
                    urlencoding::encode(username)
                )))
                .unwrap(),
        )
        .await
        .expect("POST /login/forget");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("Clear-Site-Data").and_then(|v| v.to_str().ok()),
        Some("\"cache\"")
    );
}
