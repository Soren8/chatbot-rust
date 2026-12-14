//! The real `static/chat.js` page script in a Node VM page: a second image
//! attachment replaces the preview, saving an edit waits while a reply is
//! generating, activity reconcile reads one pair, and startup never logs the
//! app-data template.

use std::path::Path;
use std::process::Command;

#[test]
fn chat_page_script_handles_previews_edits_reconcile_and_startup_logging() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/page_chat_test.js"))
        .arg(root.join("static"))
        .env_remove("MUTATE")
        .output()
        .expect("test image must provide Node");
    assert!(
        run.status.success(),
        "page_chat_test.js failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run.stdout).contains("page_chat: all 4 cases ran"),
        "fixture did not report all cases\nstdout:\n{}",
        String::from_utf8_lossy(&run.stdout)
    );
}
