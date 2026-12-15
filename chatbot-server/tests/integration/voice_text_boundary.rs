//! Shared voice text (`static/voice-text.js`) used by the desktop and native
//! voice paths: fragment joining, amend-vs-new-turn, caret-offset lookup,
//! sentence termination and splitting, and TTS normalization.

use std::path::Path;
use std::process::Command;

fn run_group(group: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/voice_text_boundary_test.js"))
        .arg(root.join("static/voice-text.js"))
        .arg(group)
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "voice text ({group}):\n{}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn late_voice_fragments_join_without_repeating_overlap() {
    run_group("join");
}

#[test]
fn follow_up_amends_only_within_the_window_of_an_in_flight_turn() {
    run_group("amend");
}

#[test]
fn caret_offset_resolves_to_its_sentence() {
    run_group("offset");
}

#[test]
fn extendable_endings_wait_while_ordinary_endings_stream() {
    run_group("terminator");
}

#[test]
fn split_keeps_numbers_titles_and_breaks_in_one_sentence() {
    run_group("split");
}

#[test]
fn tts_sanitize_strips_markdown_and_expands_speech_forms() {
    run_group("sanitize");
}
