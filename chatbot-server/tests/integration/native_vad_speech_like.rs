//! Native voice capture consumes Silero probabilities produced on Android's
//! microphone thread. PCM chunks carry audio; only fresh 32 ms model scores
//! advance the speech-start, end-silence and barge-in gates, using the
//! timing thresholds from `static/native-audio.js`. PCM amplitude never
//! classifies speech.

use std::path::Path;
use std::process::Command;

#[test]
fn native_capture_gates_follow_fresh_silero_confidence_only() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/voice_capture_test.js"))
        .arg(root.join("static/voice-capture.js"))
        .arg(root.join("static/native-audio.js"))
        .arg(root.join("static/voice-lifecycle.js"))
        .arg("native-gate")
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "native Silero gates:\n{}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
