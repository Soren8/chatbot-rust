//! Durable activity sync (`static/activity-sync.js`): admission identity,
//! reconnect cursors, recovery, ordered mutation lanes and stall timers.

use std::path::Path;
use std::process::Command;

#[test]
fn activity_sync_behavior() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/activity_sync_test.js"))
        .arg(root.join("static/activity-sync.js"))
        .output()
        .expect("test image must provide Node");
    assert!(
        run.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
