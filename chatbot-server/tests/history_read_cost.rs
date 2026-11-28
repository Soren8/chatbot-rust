//! Request paths decrypt only the history blobs they need.
//!
//! Counts come from the thread-local history blob counters, so every request
//! here runs on the test's `current_thread` runtime.

mod common;

use std::{collections::HashMap, env, io::Cursor, net::SocketAddr, sync::Arc};

use axum::{body::{to_bytes, Body}, http::{header, Method, Request, StatusCode}, routing::post, Router};
use base64::Engine;
use bcrypt::{hash, DEFAULT_COST};
use image::{DynamicImage, ImageBuffer, ImageFormat, Rgb};

use chatbot_core::{
    account_service::AccountService,
    enc_key::EncryptionKey,
    history::{cost::{take_blob_opens, take_policy_opens}, SetId, SetVersion},
    session::{ChatService, ChatSessionStore},
    session_identity::HttpSessionStore,
    user_store::UserStore,
};
use chatbot_server::{build_router_with_services, generation_deps::GenerationDeps, identity::RequestIdentity, resolve_static_root, services::AppServices};
use chatbot_test_support::TestWorkspace;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tower::ServiceExt;

const USER: &str = "cost-owner";
const PASSWORD: &str = "CostPassword!42";
const IMAGES: u64 = 3;

fn png_data_url() -> String {
    let image = DynamicImage::ImageRgb8(ImageBuffer::from_pixel(1, 1, Rgb([20, 40, 60])));
    let mut bytes = Cursor::new(Vec::new());
    image.write_to(&mut bytes, ImageFormat::Png).unwrap();
    format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes.into_inner())
    )
}

struct Session { cookie: String, csrf: String, key: String }

fn home_csrf(html: &[u8]) -> String {
    let html = std::str::from_utf8(html).unwrap();
    chatbot_test_support::extract_meta_csrf_token(html).unwrap()
}

async fn login(app: &Router) -> Session {
    let page = app.clone().oneshot(Request::builder().uri("/login").body(Body::empty()).unwrap()).await.unwrap();
    let cookie = common::extract_cookie(page.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap());
    let html = to_bytes(page.into_body(), 64 * 1024).await.unwrap();
    let csrf = common::extract_csrf_token(std::str::from_utf8(&html).unwrap()).unwrap();
    let form = format!("username={USER}&password={}&csrf_token={}", urlencoding::encode(PASSWORD), urlencoding::encode(&csrf));
    let response = app.clone().oneshot(Request::builder().method(Method::POST).uri("/login")
        .header(header::COOKIE, cookie).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form)).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    let cookie = common::extract_cookie(response.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap());
    let page = app.clone().oneshot(Request::builder().uri("/").header(header::COOKIE, &cookie).body(Body::empty()).unwrap()).await.unwrap();
    let html = to_bytes(page.into_body(), 256 * 1024).await.unwrap();
    Session { cookie, csrf: home_csrf(&html), key: common::derive_encryption_key_header(USER, PASSWORD) }
}

fn json_request(session: &Session, uri: &str, payload: Value) -> Request<Body> {
    Request::builder().method(Method::POST).uri(uri).header(header::COOKIE, &session.cookie)
        .header("X-CSRF-Token", &session.csrf).header("X-Enc-Key", &session.key)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap())).unwrap()
}

async fn voice_stub() -> SocketAddr {
    let router = Router::new().route("/v1/audio/transcriptions", post(|| async { axum::Json(json!({"text":"stub transcript"})) }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    address
}

/// A signed-in user owning one set whose history holds `IMAGES` image pairs.
async fn fixture() -> (TestWorkspace, Router, Session, String) {
    let voice = voice_stub().await;
    env::set_var("SECRET_KEY", "privacy_read_cost_secret");
    let workspace = TestWorkspace::with_config(&format!(r#"
llms:
  - provider_name: default
    type: openai
    model_name: gpt-test
    base_url: https://api.openai.com/v1
    api_key: "${{OPENAI_API_KEY}}"
    context_size: 4096
tts_codec: wav
tts:
  base_url: "http://{0}:{1}/v1"
  voice: af_heart
  health_url: "http://{0}:{1}/health"
  privacy_level: non_private
stt:
  base_url: "http://{0}:{1}/v1"
  health_url: "http://{0}:{1}/health"
  privacy_level: non_private
"#, voice.ip(), voice.port()));
    UserStore::new().unwrap().create_user(USER, &hash(PASSWORD, DEFAULT_COST).unwrap()).unwrap();
    let root: std::path::PathBuf = env::var("HOST_DATA_DIR").unwrap().into();
    let accounts = AccountService::with_root_and_secret(root.clone(), "privacy_read_cost_secret");
    let chat = ChatService::with_storage_and_accounts(Arc::new(ChatSessionStore::new(3600, String::new())), root, accounts.clone());
    let provider = chatbot_core::config::get_provider_config(None).unwrap();
    let generation = GenerationDeps::new_with_fake(
        HashMap::from([("default".into(), provider)]), "default".into(), false, false,
        None, Some(vec!["answer".into()]), None, None, 0, None,
    );
    let services = AppServices::with_owned_stores(RequestIdentity::with_store(Arc::new(HttpSessionStore::new(3600))))
        .with_chat_service(chat.clone()).with_account_service(accounts).with_generation_deps(generation);
    let app = build_router_with_services(resolve_static_root(), services);
    let session = login(&app).await;
    let response = app.clone().oneshot(json_request(&session, "/create_set", json!({"set_name":"costly"}))).await.unwrap();
    let created: Value = serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap();
    let set_id = created["set_id"].as_str().unwrap().to_owned();
    let key = EncryptionKey::from_header_value(&session.key).unwrap();
    let history = chat.history().unwrap();
    let png = png_data_url();
    let mut version = SetVersion(created["version"].as_u64().unwrap());
    for turn in 0..IMAGES {
        version = history.append_pair(USER, SetId::parse(&set_id).unwrap(), version,
            &format!("picture {turn} [IMAGE:{png}]"), "seen", &key).unwrap();
    }
    let response = app.clone().oneshot(json_request(&session, "/set_privacy",
        json!({"set_id":set_id,"expected_version":version.0,"privacy_level":"non_private"}))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    (workspace, app, session, set_id)
}

#[tokio::test(flavor = "current_thread")]
async fn bound_tts_admission_decrypts_no_history_images() {
    let _guard = chatbot_test_support::test_lock();
    let (_workspace, app, session, set_id) = fixture().await;
    take_blob_opens();
    let response = app.clone().oneshot(json_request(&session, "/tts", json!({"text":"One sentence.","set_id":set_id}))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let opens = take_blob_opens();
    assert_eq!((opens.images, opens.pairs), (0, 0), "a sentence admission only needs the set's privacy policy: {opens:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn bound_stt_decrypts_no_history_images() {
    let _guard = chatbot_test_support::test_lock();
    let (_workspace, app, session, set_id) = fixture().await;
    let body = format!("--cost\r\ncontent-disposition: form-data; name=\"audio\"; filename=\"a.webm\"\r\ncontent-type: audio/webm\r\n\r\nfakeaudio\r\n--cost\r\ncontent-disposition: form-data; name=\"set_id\"\r\n\r\n{set_id}\r\n--cost--\r\n");
    take_blob_opens();
    let response = app.clone().oneshot(Request::builder().method(Method::POST).uri("/stt")
        .header(header::COOKIE, &session.cookie).header("X-CSRF-Token", &session.csrf).header("X-Enc-Key", &session.key)
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=cost")
        .body(Body::from(body)).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let opens = take_blob_opens();
    assert_eq!((opens.images, opens.pairs), (0, 0), "transcription only needs the set's privacy policy: {opens:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn chat_privacy_binding_adds_no_history_materialization() {
    let _guard = chatbot_test_support::test_lock();
    let (_workspace, app, session, set_id) = fixture().await;
    take_blob_opens();
    let response = app.clone().oneshot(json_request(&session, "/chat", json!({"message":"next","set_id":set_id}))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let opens = take_blob_opens();
    assert!(opens.images <= IMAGES, "prepare may materialize the set once; the privacy binding must not add another: {opens:?}");
    to_bytes(response.into_body(), 64 * 1024).await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn chat_prompt_decrypts_only_the_full_resolution_image() {
    let _guard = chatbot_test_support::test_lock();
    let (_workspace, app, session, set_id) = fixture().await;
    take_blob_opens();
    let response = app.clone().oneshot(json_request(&session, "/chat", json!({"message":"next","set_id":set_id}))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let opens = take_blob_opens();
    assert_eq!(opens.images, 1, "only the newest image is sent at full resolution: {opens:?}");
    assert_eq!(opens.thumbs, IMAGES - 1, "older images come from stored thumbnails: {opens:?}");
    to_bytes(response.into_body(), 64 * 1024).await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn regenerate_prompt_decrypts_only_the_edited_pair_image() {
    let _guard = chatbot_test_support::test_lock();
    let (_workspace, app, session, set_id) = fixture().await;
    let last = IMAGES - 1;
    take_blob_opens();
    let response = app.clone().oneshot(json_request(&session, "/regenerate", json!({
        "message": format!("picture {last} [IMAGE:{}]", png_data_url()), "set_id": set_id, "pair_index": last,
    }))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let opens = take_blob_opens();
    assert_eq!(opens.images, 1, "the edited pair's stored image is the only full-resolution read: {opens:?}");
    assert_eq!(opens.thumbs, IMAGES - 1, "the history prefix uses stored thumbnails: {opens:?}");
    to_bytes(response.into_body(), 64 * 1024).await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn committing_a_turn_decrypts_no_unchanged_pairs() {
    let _guard = chatbot_test_support::test_lock();
    let (_workspace, app, session, set_id) = fixture().await;
    let response = app.clone().oneshot(json_request(&session, "/chat", json!({"message":"next","set_id":set_id}))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    take_blob_opens();
    to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let opens = take_blob_opens();
    assert_eq!(opens.pairs, 0, "the append is compared against the cached snapshot it was prepared from: {opens:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_history_page_decrypts_only_its_pairs() {
    let _guard = chatbot_test_support::test_lock();
    let (_workspace, app, session, set_id) = fixture().await;
    take_blob_opens();
    let response = app.clone().oneshot(json_request(&session, "/load_set", json!({"set_id":set_id,"limit":1,"thumbnails":true}))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let page: Value = serde_json::from_slice(&to_bytes(response.into_body(), 256 * 1024).await.unwrap()).unwrap();
    assert_eq!(page["history"].as_array().map(Vec::len), Some(1), "{page}");
    let opens = take_blob_opens();
    assert_eq!((opens.pairs, opens.images), (1, 0), "a one-pair text page reads one pair: {opens:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_history_pair_decrypts_only_that_pair() {
    let _guard = chatbot_test_support::test_lock();
    let (_workspace, app, session, set_id) = fixture().await;
    take_blob_opens();
    let response = app.clone().oneshot(json_request(&session, "/history_pair", json!({"set_id":set_id,"pair_index":0}))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let opens = take_blob_opens();
    assert_eq!((opens.pairs, opens.images), (1, 1), "one pair and its image: {opens:?}");
}

const EXTRA_SETS: usize = 50;

async fn seed_sets(app: &Router, session: &Session) {
    for i in 0..EXTRA_SETS {
        let response = app.clone().oneshot(json_request(session, "/create_set", json!({"set_name":format!("extra {i}")}))).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn bound_tts_admission_opens_one_set_policy_not_every_set() {
    let _guard = chatbot_test_support::test_lock();
    let (_workspace, app, session, set_id) = fixture().await;
    seed_sets(&app, &session).await;
    take_policy_opens();
    let response = app.clone().oneshot(json_request(&session, "/tts", json!({"text":"One sentence.","set_id":set_id}))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let opens = take_policy_opens();
    assert!(opens <= 2, "a bound sentence reads only its own set's policy, not all {EXTRA_SETS} others: {opens}");
}

#[tokio::test(flavor = "current_thread")]
async fn name_only_set_listing_decrypts_no_history_images() {
    let _guard = chatbot_test_support::test_lock();
    let (_workspace, app, session, _set_id) = fixture().await;
    seed_sets(&app, &session).await;
    take_blob_opens();
    let response = app.clone().oneshot(Request::builder().uri("/get_sets").header(header::COOKIE, &session.cookie).header("X-Enc-Key", &session.key).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let opens = take_blob_opens();
    assert_eq!(opens.images, 0, "name-only listing should not open history images: {opens:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn bound_stt_opens_one_set_policy_not_every_set() {
    let _guard = chatbot_test_support::test_lock();
    let (_workspace, app, session, set_id) = fixture().await;
    seed_sets(&app, &session).await;
    let body = format!("--cost\r\ncontent-disposition: form-data; name=\"audio\"; filename=\"a.webm\"\r\ncontent-type: audio/webm\r\n\r\nfakeaudio\r\n--cost\r\ncontent-disposition: form-data; name=\"set_id\"\r\n\r\n{set_id}\r\n--cost--\r\n");
    take_policy_opens();
    let response = app.clone().oneshot(Request::builder().method(Method::POST).uri("/stt")
        .header(header::COOKIE, &session.cookie).header("X-CSRF-Token", &session.csrf).header("X-Enc-Key", &session.key)
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=cost")
        .body(Body::from(body)).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let opens = take_policy_opens();
    assert!(opens <= 2, "transcription reads only its own set's policy, not all {EXTRA_SETS} others: {opens}");
}

#[tokio::test(flavor = "current_thread")]
async fn chat_binding_opens_one_set_policy_not_every_set() {
    let _guard = chatbot_test_support::test_lock();
    let (_workspace, app, session, set_id) = fixture().await;
    seed_sets(&app, &session).await;
    take_policy_opens();
    let response = app.clone().oneshot(json_request(&session, "/chat", json!({"message":"next","set_id":set_id}))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let opens = take_policy_opens();
    assert!(opens <= 2, "binding a turn reads only its own set's policy, not all {EXTRA_SETS} others: {opens}");
    to_bytes(response.into_body(), 64 * 1024).await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn rename_set_by_id_decrypts_no_history_images() {
    let _guard = chatbot_test_support::test_lock();
    let (_workspace, app, session, set_id) = fixture().await;
    take_blob_opens();
    let response = app.clone().oneshot(json_request(&session, "/rename_set", json!({"set_id":set_id,"new_name":"renamed"}))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["status"], "success", "{body}");
    let opens = take_blob_opens();
    assert_eq!(opens.images, 0, "a rename needs the set's name, version and default flag only: {opens:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn delete_set_by_id_decrypts_no_history_images() {
    let _guard = chatbot_test_support::test_lock();
    let (_workspace, app, session, set_id) = fixture().await;
    take_blob_opens();
    let response = app.clone().oneshot(json_request(&session, "/delete_set", json!({"set_id":set_id}))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["status"], "success", "{body}");
    let opens = take_blob_opens();
    assert_eq!(opens.images, 0, "a delete needs the set's version and default flag only: {opens:?}");
}
