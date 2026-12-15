//! `static/native-audio.js` (Capacitor STT audio): WAV/ADTS encoding and
//! sample conversion, and the STT codec choice with every WAV fallback logged
//! with a machine-readable reason to the console, logcat and the server.

use std::path::Path;
use std::process::Command;

fn run_group(group: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/native_audio_wav_test.js"))
        .arg(root.join("static/native-audio.js"))
        .arg(group)
        .output()
        .expect("test image must provide Node");
    assert!(
        run.status.success(),
        "native-audio.js ({group}):\n{}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn wav_and_adts_encoding_round_trip_samples() {
    run_group("wav");
}

#[test]
fn stt_codec_choice_and_wav_fallbacks_are_logged_with_reasons() {
    run_group("stt-codec");
}
