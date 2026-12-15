//! Contract for `static/conversation-state.js`: set-version transitions
//! (reads advance only, mutations/409 authoritative), exact set-identity
//! payloads, retry-once decisions, stale fencing (request sequence + set
//! generation), ghost-turn routing, history-window offsets/pagination and
//! the three abort behaviors.

use std::path::Path;
use std::process::Command;

#[test]
fn conversation_state_behavior() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/conversation_state_test.js"))
        .arg(root.join("static/conversation-state.js"))
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
