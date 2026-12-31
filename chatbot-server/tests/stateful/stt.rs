//! STT API tests with a provider-accurate voice-service stub (no live backend).

use crate::common;

use std::{net::SocketAddr, sync::Arc, thread::JoinHandle};

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    routing::post,
    Json, Router,
};
use bcrypt::{hash, DEFAULT_COST};
use chatbot_core::user_store::{CreateOutcome, UserStore};
use chatbot_server::{build_router, resolve_static_root};
use chatbot_test_support::TestWorkspace;
use serde_json::{json, Value};
use tokio::{net::TcpListener, sync::oneshot};
use tower::ServiceExt;

fn stt_test_config(voice_host: &str, voice_port: u16) -> String {
    format!(
        r#"
llms:
  - provider_name: "default"
    type: "openai"
    model_name: "gpt-test"
    base_url: "https://api.openai.com/v1"
    api_key: "${{OPENAI_API_KEY}}"
    context_size: 4096
tts:
  base_url: "http://{voice_host}:{voice_port}/v1"
  voice: af_heart
  health_url: "http://{voice_host}:{voice_port}/health"
stt:
  base_url: "http://{voice_host}:{voice_port}/v1"
  health_url: "http://{voice_host}:{voice_port}/health"
"#
    )
}

async fn spawn_voice_stub(router: Router) -> (SocketAddr, oneshot::Sender<()>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind voice stub");
    let addr = listener.local_addr().expect("stub addr");
    let std_listener = listener.into_std().expect("listener into std");

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let handle = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async move {
            let listener = TcpListener::from_std(std_listener).expect("listener from std");
            let server = axum::serve(listener, router).with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            });
            let _ = server.await;
        });
    });

    (addr, shutdown_tx, handle)
}

fn stt_error_router() -> (Router, Arc<std::sync::Mutex<bool>>) {
    let hit = Arc::new(std::sync::Mutex::new(false));
    let route_hit = hit.clone();
    (
        Router::new().route(
            "/v1/audio/transcriptions",
            post(move || {
                let hit = route_hit.clone();
                async move {
                    *hit.lock().unwrap() = true;
                    let body = serde_json::to_vec(&json!({
                        "detail": "ffmpeg conversion failed: invalid audio stream"
                    }))
                    .unwrap();
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        [(header::CONTENT_TYPE, "application/json")],
                        body,
                    )
                }
            }),
        ),
        hit,
    )
}

#[tokio::test]
async fn stt_returns_clean_error_when_voice_service_fails() {
    common::init_tracing();
    let _lock = common::test_lock();

    let (router, hit) = stt_error_router();
    let (addr, shutdown, handle) = spawn_voice_stub(router).await;
    let _workspace = TestWorkspace::with_config(&stt_test_config(
        &addr.ip().to_string(),
        addr.port(),
    ));

    let static_root = resolve_static_root();
    let app = build_router(static_root);

    let home_response = app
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

    let set_cookie = home_response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .expect("session cookie")
        .to_owned();
    let body_bytes = axum::body::to_bytes(home_response.into_body(), 256 * 1024)
        .await
        .expect("home body");
    let body_text = std::str::from_utf8(&body_bytes).expect("utf8");
    let csrf = chatbot_test_support::extract_meta_csrf_token(body_text)
        .expect("csrf token");
    let cookie = common::extract_cookie(&set_cookie);

    // Minimal valid multipart body with an "audio" field.
    let boundary = "----sttboundary";
    let multipart_body = format!(
        "--{b}\r\ncontent-disposition: form-data; name=\"audio\"; filename=\"a.webm\"\r\ncontent-type: audio/webm\r\n\r\nfakeaudio\r\n--{b}--\r\n",
        b = boundary
    );

    let stt_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/stt")
                .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
                .header("X-CSRF-Token", &csrf)
                .header(header::COOKIE, &cookie)
                .body(Body::from(multipart_body))
                .unwrap(),
        )
        .await
        .expect("POST /stt response");

    assert!(*hit.lock().unwrap(), "voice service stub must be reached");
    assert_eq!(stt_response.status(), StatusCode::BAD_GATEWAY);

    let body_bytes = axum::body::to_bytes(stt_response.into_body(), 128 * 1024)
        .await
        .expect("read error body");
    let payload: Value = serde_json::from_slice(&body_bytes).expect("json body");
    assert_eq!(payload["error"], "STT backend provider error");
    let error_text = payload["error"].as_str().expect("error is a string");
    assert!(
        !error_text.contains("ffmpeg"),
        "raw upstream detail must stay in server logs, not the client body: {error_text}"
    );

    shutdown.send(()).ok();
    handle.join().expect("join voice stub thread");
}

fn stt_success_router() -> (Router, Arc<std::sync::Mutex<usize>>) {
    let received_bytes = Arc::new(std::sync::Mutex::new(0));
    let bytes_clone = received_bytes.clone();
    (
        Router::new().route(
            "/v1/audio/transcriptions",
            post(move |mut multipart: axum::extract::Multipart| {
                let bytes_clone = bytes_clone.clone();
                async move {
                    while let Ok(Some(field)) = multipart.next_field().await {
                        if field.name() == Some("file") {
                            if let Ok(bytes) = field.bytes().await {
                                *bytes_clone.lock().unwrap() = bytes.len();
                            }
                        }
                    }
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        serde_json::to_vec(&json!({ "text": "transcribed speech" })).unwrap(),
                    )
                }
            })
            .layer(axum::extract::DefaultBodyLimit::disable()),
        ),
        received_bytes,
    )
}

#[tokio::test]
async fn stt_replays_transcript_without_second_backend_call() {
    let _lock = common::test_lock();
    let calls = Arc::new(std::sync::Mutex::new(0));
    let count = calls.clone();
    let router = Router::new().route("/v1/audio/transcriptions", post(move || {
        let count = count.clone();
        async move { *count.lock().unwrap() += 1; Json(json!({"text":"one transcript"})) }
    }));
    let (addr, shutdown, handle) = spawn_voice_stub(router).await;
    let _workspace = TestWorkspace::with_config(&stt_test_config(&addr.ip().to_string(), addr.port()));
    let app = build_router(resolve_static_root());
    let home = app.clone().oneshot(Request::builder().uri("/").body(Body::empty()).unwrap()).await.unwrap();
    let cookie = common::extract_cookie(home.headers()[header::SET_COOKIE].to_str().unwrap());
    let body = axum::body::to_bytes(home.into_body(), 256 * 1024).await.unwrap();
    let csrf = chatbot_test_support::extract_meta_csrf_token(std::str::from_utf8(&body).unwrap()).unwrap();
    let multipart = "--receipt\r\nContent-Disposition: form-data; name=\"audio\"; filename=\"audio.wav\"\r\nContent-Type: audio/wav\r\n\r\naudio\r\n--receipt--\r\n";
    for _ in 0..2 {
        let result = app.clone().oneshot(Request::builder().method(Method::POST).uri("/stt")
            .header(header::CONTENT_TYPE, "multipart/form-data; boundary=receipt")
            .header(header::COOKIE, &cookie).header("X-CSRF-Token", &csrf)
            .header("Idempotency-Key", "stt-utterance-00001")
            .body(Body::from(multipart)).unwrap()).await.unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        let body = axum::body::to_bytes(result.into_body(), 128 * 1024).await.unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["text"], "one transcript");
    }
    assert_eq!(*calls.lock().unwrap(), 1);
    shutdown.send(()).ok(); handle.join().unwrap();
}

#[derive(Debug, Default, Clone)]
struct CapturedTranscription {
    authorization: Option<String>,
    model: Option<String>,
    file_bytes: Option<usize>,
    provider: Option<String>,
}

fn capturing_transcription_router(captured: Arc<std::sync::Mutex<Vec<CapturedTranscription>>>) -> Router {
    Router::new().route(
        "/api/v1/audio/transcriptions",
        post(move |headers: axum::http::HeaderMap, mut multipart: axum::extract::Multipart| {
            let captured = captured.clone();
            async move {
                let mut seen = CapturedTranscription {
                    authorization: headers
                        .get(header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned),
                    ..Default::default()
                };
                while let Ok(Some(field)) = multipart.next_field().await {
                    match field.name() {
                        Some("model") => seen.model = field.text().await.ok(),
                        Some("file") => seen.file_bytes = field.bytes().await.ok().map(|b| b.len()),
                        Some("provider") => seen.provider = field.text().await.ok(),
                        _ => {}
                    }
                }
                captured.lock().unwrap().push(seen);
                Json(json!({ "text": "remote transcript" }))
            }
        }),
    )
}

async fn post_stt_audio(app: &Router) -> (StatusCode, Value) {
    let home = app.clone().oneshot(Request::builder().uri("/").body(Body::empty()).unwrap()).await.unwrap();
    let cookie = common::extract_cookie(home.headers()[header::SET_COOKIE].to_str().unwrap());
    let body = axum::body::to_bytes(home.into_body(), 256 * 1024).await.unwrap();
    let csrf = chatbot_test_support::extract_meta_csrf_token(std::str::from_utf8(&body).unwrap()).unwrap();
    let multipart = "--remote\r\nContent-Disposition: form-data; name=\"audio\"; filename=\"audio.wav\"\r\nContent-Type: audio/wav\r\n\r\naudio\r\n--remote--\r\n";
    let result = app.clone().oneshot(Request::builder().method(Method::POST).uri("/stt")
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=remote")
        .header(header::COOKIE, &cookie).header("X-CSRF-Token", &csrf)
        .body(Body::from(multipart)).unwrap()).await.unwrap();
    let status = result.status();
    let body = axum::body::to_bytes(result.into_body(), 128 * 1024).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn stt_sends_openai_multipart_with_model_and_optional_bearer() {
    common::init_tracing();
    let _lock = common::test_lock();
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (addr, shutdown, handle) = spawn_voice_stub(capturing_transcription_router(captured.clone())).await;
    let base = format!("http://{}:{}/api/v1", addr.ip(), addr.port());
    let config = |api_key: &str| format!(
        r#"
llms:
  - provider_name: "default"
    type: "openai"
    model_name: "gpt-test"
    base_url: "https://api.openai.com/v1"
    api_key: "${{OPENAI_API_KEY}}"
    context_size: 4096
stt:
  base_url: "{base}"
  model_name: openai/whisper-large-v3-turbo
  # Local stub: no retention.
  privacy_level: private
{api_key}"#
    );

    std::env::set_var("REMOTE_STT_TEST_KEY", "remote-stt-key");
    {
        let _workspace = TestWorkspace::with_config(&config("  api_key: '${REMOTE_STT_TEST_KEY}'\n"));
        let (status, payload) = post_stt_audio(&build_router(resolve_static_root())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(payload, json!({ "text": "remote transcript" }));
    }
    {
        let _workspace = TestWorkspace::with_config(&config(""));
        let (status, _) = post_stt_audio(&build_router(resolve_static_root())).await;
        assert_eq!(status, StatusCode::OK);
    }
    std::env::remove_var("REMOTE_STT_TEST_KEY");

    let seen = captured.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].authorization.as_deref(), Some("Bearer remote-stt-key"));
    assert_eq!(seen[1].authorization, None, "no bearer without a configured key");
    for request in &seen {
        assert_eq!(request.model.as_deref(), Some("openai/whisper-large-v3-turbo"));
        assert_eq!(request.file_bytes, Some(5));
        assert_eq!(request.provider, None, "no provider routing without allowed_providers");
    }

    shutdown.send(()).ok();
    handle.join().expect("join voice stub thread");
}

#[tokio::test]
async fn stt_allowed_providers_restrict_transcription_provider_routing() {
    common::init_tracing();
    let _lock = common::test_lock();
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (addr, shutdown, handle) = spawn_voice_stub(capturing_transcription_router(captured.clone())).await;
    let config = format!(
        r#"
llms:
  - provider_name: "default"
    type: "openai"
    model_name: "gpt-test"
    base_url: "https://api.openai.com/v1"
    api_key: "${{OPENAI_API_KEY}}"
    context_size: 4096
stt:
  base_url: "http://{}:{}/api/v1"
  model_name: openai/whisper-large-v3-turbo
  allowed_providers: ["DeepInfra"]
"#,
        addr.ip(),
        addr.port()
    );
    {
        let _workspace = TestWorkspace::with_config(&config);
        let (status, _) = post_stt_audio(&build_router(resolve_static_root())).await;
        assert_eq!(status, StatusCode::OK);
    }

    let seen = captured.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let provider: Value = serde_json::from_str(seen[0].provider.as_deref().expect("provider field"))
        .expect("provider field is JSON");
    assert_eq!(provider, json!({ "only": ["DeepInfra"] }));

    shutdown.send(()).ok();
    handle.join().expect("join voice stub thread");
}

#[tokio::test]
async fn stt_accepts_audio_larger_than_two_megabytes() {
    common::init_tracing();
    let _lock = common::test_lock();

    let (router, received) = stt_success_router();
    let (addr, shutdown, handle) = spawn_voice_stub(router).await;
    let _workspace = TestWorkspace::with_config(&stt_test_config(
        &addr.ip().to_string(),
        addr.port(),
    ));

    let static_root = resolve_static_root();
    let app = build_router(static_root);

    let home_response = app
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

    let set_cookie = home_response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .expect("session cookie")
        .to_owned();
    let body_bytes = axum::body::to_bytes(home_response.into_body(), 256 * 1024)
        .await
        .expect("home body");
    let body_text = std::str::from_utf8(&body_bytes).expect("utf8");
    let csrf = chatbot_test_support::extract_meta_csrf_token(body_text)
        .expect("csrf token");
    let cookie = common::extract_cookie(&set_cookie);

    // Audio payload larger than Axum's default 2MB (2,097,152 bytes) limit: 3.5 MB
    let large_audio_size = 3500 * 1024;
    let fake_audio = vec![b'a'; large_audio_size];

    let boundary = "----sttboundarylarge";
    let header_part = format!(
        "--{b}\r\ncontent-disposition: form-data; name=\"audio\"; filename=\"recording.wav\"\r\ncontent-type: audio/wav\r\n\r\n",
        b = boundary
    );
    let footer_part = format!("\r\n--{b}--\r\n", b = boundary);

    let mut body_vec = Vec::with_capacity(header_part.len() + fake_audio.len() + footer_part.len());
    body_vec.extend_from_slice(header_part.as_bytes());
    body_vec.extend_from_slice(&fake_audio);
    body_vec.extend_from_slice(footer_part.as_bytes());

    let stt_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/stt")
                .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
                .header("X-CSRF-Token", &csrf)
                .header(header::COOKIE, &cookie)
                .body(Body::from(body_vec))
                .unwrap(),
        )
        .await
        .expect("POST /stt response");

    assert_eq!(stt_response.status(), StatusCode::OK, "STT must accept audio > 2MB without 400 error");
    assert_eq!(*received.lock().unwrap(), large_audio_size, "voice service must receive the full audio payload");

    let body_bytes = axum::body::to_bytes(stt_response.into_body(), 128 * 1024)
        .await
        .expect("read response body");
    let payload: Value = serde_json::from_slice(&body_bytes).expect("json body");
    assert_eq!(payload["text"], "transcribed speech");

    shutdown.send(()).ok();
    handle.join().expect("join voice stub thread");
}

#[tokio::test]
async fn stt_rejects_audio_exceeding_max_audio_bytes() {
    common::init_tracing();
    let _lock = common::test_lock();

    let (router, _received) = stt_success_router();
    let (addr, shutdown, handle) = spawn_voice_stub(router).await;
    let _workspace = TestWorkspace::with_config(&stt_test_config(
        &addr.ip().to_string(),
        addr.port(),
    ));

    let static_root = resolve_static_root();
    let app = build_router(static_root);

    let home_response = app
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

    let set_cookie = home_response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .expect("session cookie")
        .to_owned();
    let body_bytes = axum::body::to_bytes(home_response.into_body(), 256 * 1024)
        .await
        .expect("home body");
    let body_text = std::str::from_utf8(&body_bytes).expect("utf8");
    let csrf = chatbot_test_support::extract_meta_csrf_token(body_text)
        .expect("csrf token");
    let cookie = common::extract_cookie(&set_cookie);

    let over_limit_size = chatbot_server::stt::MAX_AUDIO_BYTES + 1024;
    let fake_audio = vec![b'x'; over_limit_size];

    let boundary = "----sttboundaryoverlimit";
    let header_part = format!(
        "--{b}\r\ncontent-disposition: form-data; name=\"audio\"; filename=\"recording.wav\"\r\ncontent-type: audio/wav\r\n\r\n",
        b = boundary
    );
    let footer_part = format!("\r\n--{b}--\r\n", b = boundary);

    let mut body_vec = Vec::with_capacity(header_part.len() + fake_audio.len() + footer_part.len());
    body_vec.extend_from_slice(header_part.as_bytes());
    body_vec.extend_from_slice(&fake_audio);
    body_vec.extend_from_slice(footer_part.as_bytes());

    let stt_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/stt")
                .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
                .header("X-CSRF-Token", &csrf)
                .header(header::COOKIE, &cookie)
                .body(Body::from(body_vec))
                .unwrap(),
        )
        .await
        .expect("POST /stt response");

    assert_eq!(stt_response.status(), StatusCode::BAD_REQUEST);

    let body_bytes = axum::body::to_bytes(stt_response.into_body(), 128 * 1024)
        .await
        .expect("read response body");
    let payload: Value = serde_json::from_slice(&body_bytes).expect("json body");
    assert_eq!(payload["error"], "audio file too large");

    shutdown.send(()).ok();
    handle.join().expect("join voice stub thread");
}

#[tokio::test]
async fn authenticated_legacy_stt_requires_valid_user_key_before_dispatch() {
    common::init_tracing();
    let _lock = common::test_lock();
    let (router, received) = stt_success_router();
    let (addr, shutdown, handle) = spawn_voice_stub(router).await;
    let config = stt_test_config(&addr.ip().to_string(), addr.port());
    let _workspace = TestWorkspace::with_config(&config.replace(
        "stt:\n", "stt:\n  # Local stub: no retention.\n  privacy_level: private\n",
    ));
    let app = build_router(resolve_static_root());
    let mut users = UserStore::new().unwrap();
    let hashed = hash("password123", DEFAULT_COST).unwrap();
    assert!(matches!(users.create_user("legacystt", &hashed), Ok(CreateOutcome::Created)));

    let login_page = app.clone().oneshot(Request::builder().uri("/login").body(Body::empty()).unwrap()).await.unwrap();
    let guest_cookie = common::extract_cookie(login_page.headers()[header::SET_COOKIE].to_str().unwrap());
    let body = axum::body::to_bytes(login_page.into_body(), 64 * 1024).await.unwrap();
    let login_csrf = common::extract_csrf_token(std::str::from_utf8(&body).unwrap()).unwrap();
    let form = format!("username=legacystt&password=password123&csrf_token={login_csrf}");
    let login = app.clone().oneshot(Request::builder().method(Method::POST).uri("/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, guest_cookie).body(Body::from(form)).unwrap()).await.unwrap();
    assert_eq!(login.status(), StatusCode::FOUND);
    let cookie = common::extract_cookie(login.headers()[header::SET_COOKIE].to_str().unwrap());
    let home = app.clone().oneshot(Request::builder().uri("/").header(header::COOKIE, &cookie)
        .body(Body::empty()).unwrap()).await.unwrap();
    let body = axum::body::to_bytes(home.into_body(), 256 * 1024).await.unwrap();
    let csrf = chatbot_test_support::extract_meta_csrf_token(std::str::from_utf8(&body).unwrap()).unwrap();
    let valid_key = common::derive_encryption_key_header("legacystt", "password123");
    let boundary = "legacyvoice";
    let multipart = format!("--{boundary}\r\ncontent-disposition: form-data; name=\"audio\"; filename=\"a.webm\"\r\ncontent-type: audio/webm\r\n\r\nfakeaudio\r\n--{boundary}--\r\n");

    for key in [None, Some("invalid-key"), Some(valid_key.as_str())] {
        let mut request = Request::builder().method(Method::POST).uri("/stt")
            .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
            .header("X-CSRF-Token", &csrf).header(header::COOKIE, &cookie);
        if let Some(key) = key {
            request = request.header("X-Enc-Key", key);
        }
        let response = app.clone().oneshot(request.body(Body::from(multipart.clone())).unwrap()).await.unwrap();
        assert_eq!(response.status(), if key == Some(valid_key.as_str()) {
            StatusCode::OK
        } else {
            StatusCode::UNAUTHORIZED
        }, "key case {key:?}");
        assert_eq!(*received.lock().unwrap(), if key == Some(valid_key.as_str()) { 9 } else { 0 });
    }
    shutdown.send(()).ok();
    handle.join().unwrap();
}

fn counting_transcription_router() -> (Router, Arc<std::sync::Mutex<usize>>) {
    let calls = Arc::new(std::sync::Mutex::new(0));
    let count = calls.clone();
    let router = Router::new().route("/v1/audio/transcriptions", post(move || {
        let count = count.clone();
        async move { *count.lock().unwrap() += 1; Json(json!({"text":"one transcript"})) }
    }));
    (router, calls)
}

fn stt_upload(cookie: &str, csrf: &str, file_name: &str, content_type: &str, audio: &str, key: Option<&str>) -> Request<Body> {
    let multipart = format!("--upload\r\nContent-Disposition: form-data; name=\"audio\"; filename=\"{file_name}\"\r\nContent-Type: {content_type}\r\n\r\n{audio}\r\n--upload--\r\n");
    let mut request = Request::builder().method(Method::POST).uri("/stt")
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=upload")
        .header(header::COOKIE, cookie).header("X-CSRF-Token", csrf);
    if let Some(key) = key {
        request = request.header("Idempotency-Key", key);
    }
    request.body(Body::from(multipart)).unwrap()
}

/// STT receipts live in their own store: an Idempotency-Key already used for
/// a transcript is not an id reuse on a durable chat request from the same
/// guest, and the transcript still replays afterwards.
#[tokio::test]
async fn stt_idempotency_key_does_not_collide_with_chat_generation_receipts() {
    let _lock = common::test_lock();
    let (router, calls) = counting_transcription_router();
    let (addr, shutdown, handle) = spawn_voice_stub(router).await;
    let _workspace = TestWorkspace::with_config(&stt_test_config(&addr.ip().to_string(), addr.port()));
    let app = build_router(resolve_static_root());
    let (cookie, csrf) = common::guest_session(&app).await;
    const KEY: &str = "shared-operation-0001";

    let first = app.clone().oneshot(stt_upload(&cookie, &csrf, "a.wav", "audio/wav", "audio", Some(KEY))).await.unwrap();
    assert_eq!(first.status(), StatusCode::OK);

    let chat = app.clone().oneshot(Request::builder().method(Method::POST).uri("/chat")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie).header("X-CSRF-Token", &csrf)
        .header("X-Generation-Mode", "durable")
        .header("Idempotency-Key", KEY)
        .body(Body::from(json!({"set_id": "", "expected_version": 0}).to_string())).unwrap()).await.unwrap();
    let chat_status = chat.status();
    let chat_body = axum::body::to_bytes(chat.into_body(), 64 * 1024).await.unwrap();
    assert_ne!(chat_status, StatusCode::CONFLICT, "chat saw the STT receipt: {}", String::from_utf8_lossy(&chat_body));

    let replay = app.clone().oneshot(stt_upload(&cookie, &csrf, "a.wav", "audio/wav", "audio", Some(KEY))).await.unwrap();
    assert_eq!(replay.status(), StatusCode::OK);
    let body = axum::body::to_bytes(replay.into_body(), 64 * 1024).await.unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["text"], "one transcript");
    assert_eq!(*calls.lock().unwrap(), 1, "replay must not reach the backend");

    // The same key with different audio is a reuse inside the STT store.
    let reused = app.clone().oneshot(stt_upload(&cookie, &csrf, "a.wav", "audio/wav", "other", Some(KEY))).await.unwrap();
    assert_eq!(reused.status(), StatusCode::CONFLICT);

    shutdown.send(()).ok();
    handle.join().unwrap();
}

/// Host logs show at INFO which codec arrived, with `compressed=false` only
/// for the client's WAV fallback.
#[tokio::test]
async fn stt_logs_received_codec_and_compression_flag_at_info() {
    let _lock = common::test_lock();
    let (router, _calls) = counting_transcription_router();
    let (addr, shutdown, handle) = spawn_voice_stub(router).await;
    let _workspace = TestWorkspace::with_config(&stt_test_config(&addr.ip().to_string(), addr.port()));
    let app = build_router(resolve_static_root());
    let (cookie, csrf) = common::guest_session(&app).await;
    let (logs, _capture) = common::capture_logs();

    for (file_name, content_type, compressed) in [("a.webm", "audio/webm", true), ("a.wav", "audio/wav", false)] {
        let response = app.clone().oneshot(stt_upload(&cookie, &csrf, file_name, content_type, "audio", None)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let output = logs.contents();
        let line = output.lines().filter(|line| line.contains("STT audio received")).last()
            .unwrap_or_else(|| panic!("no STT receipt log for {file_name}: {output}"));
        assert!(line.contains(" INFO "), "codec log must be INFO: {line}");
        assert!(line.contains(&format!("content_type={content_type}")), "{line}");
        assert!(line.contains(&format!("compressed={compressed}")), "{line}");
    }

    shutdown.send(()).ok();
    handle.join().unwrap();
}

#[tokio::test]
async fn streaming_can_be_turned_off() {
    common::init_tracing();
    let _lock = common::test_lock();
    let config = stt_test_config("127.0.0.1", 9) + "  streaming: false\n";
    let _workspace = TestWorkspace::with_config(&config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(resolve_static_root());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    match tokio_tungstenite::connect_async(format!("ws://{addr}/stt/stream")).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
        other => panic!("expected a refused handshake, got {other:?}"),
    }
    server.abort();
}
