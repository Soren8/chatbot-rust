//! `static/conversation-mutations.js`: the branch button stays disabled
//! through its version-conflict retry, and a logged-in delete that ends in
//! 401 reports the failure.

use std::path::Path;
use std::process::Command;

#[test]
fn conversation_mutation_feedback_behavior() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/conversation_mutation_feedback_test.js"))
        .arg(root.join("static"))
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
