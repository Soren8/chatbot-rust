//! `static/voice-capture.js`: native recorder sessions (Silero opt-in,
//! permission before start, fail-closed metadata, stale-bridge stops and
//! stop/start rendezvous) and desktop capture segmenting vad-web frame scores
//! with the shared Silero utterance gate.

use std::path::Path;
use std::process::Command;

fn run_group(group: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/voice_capture_test.js"))
        .arg(root.join("static/voice-capture.js"))
        .arg(root.join("static/native-audio.js"))
        .arg(root.join("static/voice-lifecycle.js"))
        .arg(group)
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "voice capture ({group}):\n{}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn native_recorder_session_starts_stops_and_fails_closed() {
    run_group("native-session");
}

#[test]
fn desktop_capture_segments_frame_scores_with_the_shared_gate() {
    run_group("desktop");
}
