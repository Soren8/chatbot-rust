//! Desktop playback cancellation through the real desktop playback controller
//! (`static/tts-playback.js`) and voice lifecycle over fake audio/fetch/timers:
//! every stop path settles the active clip and disposes queue timers,
//! observers and subscriptions with no later work, and a replacement play
//! keeps its own order while the stopped session stays silent.

use std::path::Path;
use std::process::Command;

fn run_scenario(scenario: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/desktop_playback_cancellation_test.js"))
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
        "desktop playback cancellation ({scenario}):\n{}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn controller_stop_midclip_settles_clip_and_disposes_queue() {
    run_scenario("controller-stop-midclip");
}

#[test]
fn controller_stop_all_midclip_settles_clip_and_disposes_queue() {
    run_scenario("controller-stop-all-midclip");
}

#[test]
fn direct_lifecycle_stop_midclip_settles_registered_clip() {
    run_scenario("lifecycle-stop-midclip");
}

#[test]
fn stop_during_clip_retry_backoff_clears_without_later_work() {
    run_scenario("clip-retry");
}

#[test]
fn stop_during_sentence_retry_backoff_clears_without_later_work() {
    run_scenario("sentence-retry");
}

#[test]
fn direct_lifecycle_stop_clears_sentence_retry_immediately() {
    run_scenario("lifecycle-stop-sentence-retry");
}

#[test]
fn direct_lifecycle_stop_clears_idle_poll_immediately() {
    run_scenario("lifecycle-stop-idle-poll");
}

#[test]
fn stop_during_fixed_list_retry_clears_without_later_work() {
    run_scenario("fixed-list-retry");
}

#[test]
fn replacement_play_keeps_order_with_stopped_session_silent() {
    run_scenario("replacement");
}

#[test]
fn immediate_replacement_only_plays_the_new_message() {
    run_scenario("immediate-replacement");
}

#[test]
fn expired_clip_token_readmits_with_same_sentence_identity() {
    run_scenario("expired-token-readmission");
}
