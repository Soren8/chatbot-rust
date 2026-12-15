//! Contract for `static/stream-decoder.js`: incremental decoding and
//! whole-text projection for the chat wire protocol. Chat strips console
//! detail and flushes at EOF; regenerate does not. TTS text selection and
//! thinking-toggle labels stay in the callers.

use std::path::Path;
use std::process::Command;

#[test]
fn stream_decoder_projects_wire_behavior() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/stream_decoder_test.js"))
        .arg(root.join("static/stream-decoder.js"))
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
