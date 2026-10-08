//! Contract for the agent-thread browser renderers.

use std::path::Path;
use std::process::Command;

fn run_fixture(name: &str, module_paths: &[&str]) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut command = Command::new("node");
    command.arg(root.join("chatbot-server/tests/fixtures").join(name));
    for path in module_paths {
        command.arg(root.join(path));
    }
    let run = command.output().expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "JS {name} behavior: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn diff_view_behavior() {
    run_fixture("diff_view_test.js", &["static/diff-view.js"]);
}

#[test]
fn thread_renderer_behavior() {
    run_fixture(
        "thread_renderer_test.js",
        &["static/thread-renderer.js", "static/diff-view.js"],
    );
}

fn assert_parses(source: &str, path: &str) {
    let allocator = oxc_allocator::Allocator::default();
    let source_type = oxc_span::SourceType::default()
        .with_module(false)
        .with_jsx(false);
    let ret = oxc_parser::Parser::new(&allocator, source, source_type).parse();
    let errors: Vec<String> = ret.diagnostics.errors().map(ToString::to_string).collect();
    assert!(
        errors.is_empty(),
        "{path} failed to parse ({} error(s)):\n{}",
        errors.len(),
        errors.join("\n")
    );
}

#[test]
fn renderer_modules_parse() {
    assert_parses(include_str!("../../static/diff-view.js"), "static/diff-view.js");
    assert_parses(
        include_str!("../../static/thread-renderer.js"),
        "static/thread-renderer.js",
    );
}
