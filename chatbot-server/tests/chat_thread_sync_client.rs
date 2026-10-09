use std::path::Path;
use std::process::Command;

#[test]
fn chat_thread_sync_client_behavior() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/chat_thread_sync_test.js"))
        .arg(root.join("static/thread-chat-sync.js"))
        .arg(root.join("static/chat.js"))
        .output()
        .expect("test image must provide Node");
    assert!(run.status.success(), "{}\n{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}
