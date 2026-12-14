//! Contract for `static/chat-renderer.js`: message rendering (escaping,
//! image allowlists, user/system/error/AI chrome, markdown and history
//! projection, the user-message image wire format) behind explicit
//! sanitizer/markdown/highlighter dependencies.

use std::path::Path;
use std::process::Command;

#[test]
fn chat_renderer_projects_untrusted_text_as_text() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/chat_renderer_test.js"))
        .arg(root.join("static/chat-renderer.js"))
        .arg(root.join("static/stream-decoder.js"))
        .arg(root.join("static/deps/marked/marked.min.js"))
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
