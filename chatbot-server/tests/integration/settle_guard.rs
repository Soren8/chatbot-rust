//! `fixtures/lib/settle_guard.js`: a JS fixture that never reaches `done()`,
//! or that hits an unhandled rejection or uncaught exception, must exit
//! non-zero with a message instead of draining the event loop and passing.

use std::path::Path;
use std::process::{Command, Output};

fn run(mode: &str) -> Output {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/settle_guard_selftest.js"))
        .arg(mode)
        .output()
        .expect("test image must provide the JS behavior-test runtime")
}

fn describe(run: &Output) -> String {
    format!(
        "status {:?}\n{}\n{}",
        run.status.code(),
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    )
}

fn assert_fails_with(mode: &str, message: &str) {
    let run = run(mode);
    assert!(!run.status.success(), "{mode} must exit non-zero: {}", describe(&run));
    assert!(
        String::from_utf8_lossy(&run.stderr).contains(message),
        "{mode} must print {message:?}: {}",
        describe(&run)
    );
}

#[test]
fn completed_fixture_exits_zero() {
    let run = run("complete");
    assert!(run.status.success(), "complete: {}", describe(&run));
    assert!(run.stderr.is_empty(), "complete prints nothing: {}", describe(&run));
}

#[test]
fn never_settling_fixture_fails() {
    assert_fails_with("hang", "settle_guard: settle_guard_selftest hang did not run to completion");
}

#[test]
fn unhandled_rejection_fails() {
    assert_fails_with(
        "unhandled-rejection",
        "settle_guard: settle_guard_selftest unhandled-rejection unhandled rejection",
    );
}

#[test]
fn uncaught_exception_fails() {
    assert_fails_with(
        "uncaught-exception",
        "settle_guard: settle_guard_selftest uncaught-exception uncaught exception",
    );
}
