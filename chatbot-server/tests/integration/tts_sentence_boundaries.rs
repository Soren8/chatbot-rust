//! Streaming TTS sentence boundaries and retry exhaustion on the real desktop
//! and native queues (`static/tts-playback.js`).
//!
//! Extendable trailing fragments (colon, digit period, initialism, known
//! abbreviations/honorifics) wait while generation continues so each
//! sentence is spoken once; a chunk that only appends punctuation/closers to
//! a queued sentence is ignored. A transient failure retries the same
//! sentence; exhausted retries end the session with a visible chat error
//! instead of advancing.

use std::path::Path;
use std::process::Command;

fn run_fixture(fixture: &str, scenario: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures").join(fixture))
        .arg(root.join("static/tts-playback.js"))
        .arg(root.join("static/voice-text.js"))
        .arg(root.join("static/conversation-state.js"))
        .arg(root.join("static/voice-lifecycle.js"))
        .arg(root.join("static/playback-source.js"))
        .arg(scenario)
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "{fixture} ({scenario}):\n{}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn desktop_queue_speaks_each_streamed_sentence_once() {
    run_fixture("tts_sentence_boundary_test.js", "desktop");
}

#[test]
fn native_queue_speaks_each_streamed_sentence_once() {
    run_fixture("tts_sentence_boundary_test.js", "native");
}

#[test]
fn desktop_transient_failure_retries_and_continues() {
    run_fixture("tts_exhaustion_test.js", "desktop-transient");
}

#[test]
fn desktop_retry_exhaustion_ends_session_with_visible_error() {
    run_fixture("tts_exhaustion_test.js", "desktop");
}

#[test]
fn fixed_list_retry_exhaustion_ends_session_with_visible_error() {
    run_fixture("tts_exhaustion_test.js", "fixed-list");
}

#[test]
fn native_retry_exhaustion_ends_session_with_visible_error() {
    run_fixture("tts_exhaustion_test.js", "native");
}

#[test]
fn native_stale_failure_never_disturbs_the_replacement() {
    run_fixture("tts_exhaustion_test.js", "native-stale-failure");
}
