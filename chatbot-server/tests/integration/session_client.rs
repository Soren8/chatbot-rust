//! Contract for `static/session-client.js`: the browser HTTP/session client.
//! It owns CSRF headers and refresh, the single shared session bootstrap
//! with error recovery, 401 classification and the global fetch
//! interceptor's allowlist, all behind explicit dependencies.

use std::path::Path;
use std::process::Command;

#[test]
fn session_client_behavior() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/session_client_test.js"))
        .arg(root.join("static/session-client.js"))
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
