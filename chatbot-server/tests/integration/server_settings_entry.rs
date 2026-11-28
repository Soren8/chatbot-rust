//! The Android server-selection entry: hidden in browsers, revealed and wired
//! to the native ServerSettings plugin only inside the app. The served pages'
//! hidden-by-default markup is checked in `static_assets`; layout still needs
//! on-device review.

use std::path::Path;
use std::process::Command;

#[test]
fn server_entry_is_revealed_and_opens_native_settings_only_in_app() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/page_native_bridge_test.js"))
        .arg(root.join("static/native-bridge.js"))
        .arg("server-entry")
        .output()
        .expect("test image must provide Node");
    assert!(
        run.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
