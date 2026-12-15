//! Voice HTTP as the page sends it: `static/activity-sync.js`
//! `createVoiceHttp` (`fetchVoiceRetry`, `postVoiceSttXhr`) over the real
//! `request()`. Transient and network failures retry under one idempotency
//! key, 429 retries only on voice routes, 400s and user stops do not retry,
//! and a session 401 refreshes once.

use std::path::Path;
use std::process::Command;

#[test]
fn voice_http_real_path_behavior() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/voice_http_real_path_test.js"))
        .arg(root.join("static"))
        .output()
        .expect("test image must provide Node");
    assert!(
        run.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
