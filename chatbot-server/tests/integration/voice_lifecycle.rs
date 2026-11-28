//! `static/voice-lifecycle.js`: the single browser voice lifecycle owner for
//! desktop and native TTS (current audio/button, desktop session, voice
//! session flags, barge-in frame gate, listen cooldown, native-generation
//! stale guards, registered clip disposers).

use std::path::Path;
use std::process::Command;

#[test]
fn voice_lifecycle_owns_stale_guards_cooldown_and_barge_gate() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/voice_lifecycle_test.js"))
        .arg(root.join("static/voice-lifecycle.js"))
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "voice-lifecycle behavior:\n{}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
