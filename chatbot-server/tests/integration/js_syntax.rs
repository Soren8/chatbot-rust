//! First-party browser scripts parse, and the login page and chat load gate
//! behave as the browser runs them. Vendor files under static/deps/ are not
//! parsed here.

use std::path::{Path, PathBuf};
use std::process::Command;

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

#[test]
fn every_first_party_static_script_parses() {
    let mut scripts: Vec<PathBuf> = std::fs::read_dir(repo_root().join("static"))
        .expect("static directory")
        .map(|entry| entry.expect("static entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "js"))
        .collect();
    scripts.sort();
    assert!(
        scripts.iter().any(|p| p.ends_with("chat.js")),
        "glob must find the page scripts: {scripts:?}"
    );
    let mut failures = Vec::new();
    for path in &scripts {
        let source = std::fs::read_to_string(path).expect("read script");
        let allocator = Allocator::default();
        let source_type = SourceType::default().with_module(false).with_jsx(false);
        let ret = Parser::new(&allocator, &source, source_type).parse();
        let errors: Vec<String> = ret.diagnostics.errors().map(ToString::to_string).collect();
        if !errors.is_empty() {
            failures.push(format!("{}:\n{}", path.display(), errors.join("\n")));
        }
    }
    assert!(failures.is_empty(), "scripts failed to parse:\n{}", failures.join("\n\n"));
}

fn run_fixture(fixture: &str, modules: &[&str]) {
    let mut command = Command::new("node");
    command.arg(repo_root().join("chatbot-server/tests/fixtures").join(fixture));
    for module in modules {
        command.arg(repo_root().join("static").join(module));
    }
    let run = command.output().expect("test image must provide Node");
    assert!(
        run.status.success(),
        "{fixture} failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

/// Remembered accounts sign in password-free through /login/remember (after
/// a biometric unlock in the app), typed passwords still post /login with the
/// derived storage key, stale CSRF retries once, failures stay inline, and the
/// page never handles the data key itself.
#[test]
fn login_page_signs_in_through_the_real_login_script() {
    run_fixture("page_login_test.js", &["native-bridge.js", "login.js"]);
}

#[test]
fn chat_load_gate_stops_after_repeated_automatic_failures() {
    run_fixture("page_enc_key_gate_test.js", &["enc-key-gate.js"]);
}
