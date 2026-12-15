//! Conversation request application over the real page units in `static/`
//! (generation, mutations, history view, privacy gate, set context, session
//! client, activity sync, stream decoder) composed as `chat.js` composes them.
//!
//! Chat and regenerate admit through the durable activity sync; a set switch
//! mid-flight settles the old ownership without touching the new selection, a
//! replacement request stays usable, and version conflicts replay once with
//! the authoritative version against the initiating set.

use std::path::Path;
use std::process::Command;

#[test]
fn conversation_request_application_fences_stale_responses() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/conversation_request_application_test.js"))
        .arg(root.join("static"))
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "JS conversation-request application: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}
