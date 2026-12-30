//! Voice mode must recover without a driver reading errors or tapping again.
//! Each test executes the shipped `static/` units through a
//! `fixtures/voice_mode_*_test.js` scenario group with leaf fakes.

use std::path::Path;
use std::process::Command;

fn run_fixture(fixture: &str, extra: &[&str]) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let out = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures").join(fixture))
        .arg(root.join("static"))
        .args(extra)
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        out.status.success(),
        "{fixture} {extra:?} failed ({}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Permission prompt, audio focus, start retry vs explicit stop, speakerphone
/// route and wake lock for the session, lock-screen stop, reload resume and
/// phone-call pause/resume.
#[test]
fn voice_mode_session_lifecycle() {
    run_fixture("voice_mode_session_test.js", &["session"]);
}

/// STT upload and failure visibility, user-stop silence, amend window,
/// barge-in pause with stop on STT text or resume on any other outcome, and
/// follow-up utterances captured during STT.
#[test]
fn voice_mode_turn_routing() {
    run_fixture("voice_mode_session_test.js", &["turns"]);
}

/// Live recognition: start message, PCM batches, text, abort, and failures
/// that hand the recording back to the upload path; dictation into the input.
#[test]
fn voice_stream_client() {
    run_fixture("voice_stream_test.js", &[]);
}

/// Native Silero utterance capture: stop rendezvous, dropped PCM after stop,
/// short-sound rejection, mid-sentence pauses, pre-roll and listen cooldown.
#[test]
fn voice_mode_native_capture() {
    run_fixture("voice_mode_capture_test.js", &[]);
}

/// STT encoder probe order, Ogg/opus container, 500 kbps wire budget and
/// codec telemetry reaching the server log.
#[test]
fn voice_mode_stt_encoding() {
    run_fixture("voice_mode_stt_encoding_test.js", &[]);
}

/// Android native TTS queue: stale startup, token abort/release, bounded
/// retries, single renewal, stale ended events, stop UI, barge-in pause and
/// non-voice use.
#[test]
fn voice_mode_native_tts() {
    run_fixture("voice_mode_native_tts_test.js", &[]);
}

/// Desktop TTS clip retries, autoplay handling, failure logging, preload
/// ownership and look-ahead, sentence requeue and streaming discovery.
#[test]
fn voice_mode_desktop_tts() {
    run_fixture("voice_mode_desktop_tts_test.js", &[]);
}

/// Sticky chat scrolling pins new voice text and yields to upward scrolls.
#[test]
fn voice_mode_chat_scroll() {
    run_fixture("voice_mode_scroll_test.js", &[]);
}
