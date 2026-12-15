//! Per-message playback source (`static/playback-source.js`) and what the
//! desktop and native TTS queues (`static/tts-playback.js`) speak from it,
//! on the real voice-text, conversation-state and voice-lifecycle units.

use std::path::Path;
use std::process::Command;

fn run_fixture(fixture: &str, units: &[&str], scenario: Option<&str>) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut command = Command::new("node");
    command.arg(root.join("chatbot-server/tests/fixtures").join(fixture));
    for unit in units {
        command.arg(root.join("static").join(unit));
    }
    command.args(scenario);
    let run = command
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "{fixture} {scenario:?}:\n{}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

fn unit(group: &str) {
    run_fixture(
        "playback_source_unit_test.js",
        &["playback-source.js", "voice-text.js", "conversation-state.js"],
        Some(group),
    );
}

const QUEUE_UNITS: &[&str] = &[
    "tts-playback.js",
    "voice-text.js",
    "conversation-state.js",
    "voice-lifecycle.js",
    "playback-source.js",
];

fn queue(scenario: &str) {
    run_fixture("playback_source_queue_test.js", QUEUE_UNITS, Some(scenario));
}

#[test]
fn source_projects_answer_text_without_think_or_placeholders() {
    unit("projection");
}

#[test]
fn source_progress_follows_its_own_request_and_finish() {
    unit("progress");
}

#[test]
fn source_notifies_subscribers_until_disconnected() {
    unit("subscribe");
}

#[test]
fn registry_binds_retargets_and_settles_sources_per_message_host() {
    unit("registry");
}

#[test]
fn streaming_and_historical_messages_speak_the_same_sentences() {
    queue("parity");
}

#[test]
fn reasoning_placeholders_and_errors_are_not_spoken() {
    queue("thinking");
}

#[test]
fn trailing_fragment_waits_while_generating() {
    queue("hold");
}

#[test]
fn sentence_click_list_speaks_exact_strings() {
    queue("fixed");
}

#[test]
fn finished_message_completes_while_another_request_generates() {
    queue("historical");
}

#[test]
fn stop_suffix_in_the_bubble_is_not_spoken() {
    queue("stop");
}

#[test]
fn sentence_discovery_scans_only_unconsumed_text() {
    queue("incremental");
}

#[test]
fn queues_poll_fast_only_without_a_source_subscription() {
    queue("poll-fallback");
}

#[test]
fn native_play_without_bridge_or_on_active_button_starts_no_session() {
    queue("native-early-exit");
}

#[test]
fn retargeting_a_finished_source_restarts_without_stale_text() {
    run_fixture("playback_source_retarget_test.js", QUEUE_UNITS, None);
}
