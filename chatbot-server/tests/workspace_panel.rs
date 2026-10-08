//! Contract for the workspace panel.

use std::path::Path;
use std::process::Command;

#[test]
fn workspace_panel_behavior() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/workspace_panel_test.js"))
        .arg(root.join("static/workspace-panel.js"))
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "JS workspace-panel behavior: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn workspace_panel_js_parses() {
    let source = include_str!("../../static/workspace-panel.js");
    let allocator = oxc_allocator::Allocator::default();
    let source_type = oxc_span::SourceType::default()
        .with_module(false)
        .with_jsx(false);
    let ret = oxc_parser::Parser::new(&allocator, source, source_type).parse();
    let errors: Vec<String> = ret.diagnostics.errors().map(ToString::to_string).collect();
    assert!(
        errors.is_empty(),
        "static/workspace-panel.js failed to parse ({} error(s)):\n{}",
        errors.len(),
        errors.join("\n")
    );
}
