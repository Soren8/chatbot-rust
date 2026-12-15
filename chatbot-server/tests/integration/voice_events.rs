//! `static/voice-events.js`: the idempotence gate for native voice-mode
//! transitions delivered twice (Capacitor listener plus evalJs fallback).
//! Only strictly newer transition IDs apply, so duplicates collapse and a
//! reordered stale event cannot invalidate a newer session.

use std::path::Path;
use std::process::Command;

#[test]
fn transition_gate_collapses_duplicates_and_stale_delivery() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/voice_events_test.js"))
        .arg(root.join("static/voice-events.js"))
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "voice-events behavior:\n{}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
