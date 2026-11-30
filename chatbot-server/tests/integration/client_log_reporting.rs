//! JS error bridge that feeds Android client log reporting.

use std::path::Path;
use std::process::Command;

/// Global errors and unhandled rejections reach the native Logger in the
/// Android app; browsers without the Capacitor bridge stay silent.
#[test]
fn js_global_errors_bridge_to_native_reporter() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/page_native_bridge_test.js"))
        .arg(root.join("static/native-bridge.js"))
        .arg("errors")
        .output()
        .expect("test image must provide Node");
    assert!(
        run.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

/// The Voice log keeps the last reported lines in the page for browsers and
/// older APKs, and reads the native buffer instead when the app provides it.
#[test]
fn js_voice_log_buffers_lines_and_prefers_native_buffer() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/page_native_bridge_test.js"))
        .arg(root.join("static/native-bridge.js"))
        .arg("client-log")
        .output()
        .expect("test image must provide Node");
    assert!(
        run.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
