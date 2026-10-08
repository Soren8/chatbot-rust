//! Contract for the approvals browser module.

use std::path::Path;
use std::process::Command;

#[test]
fn approvals_ui_behavior() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/approvals_test.js"))
        .arg(root.join("static/approvals.js"))
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "JS approvals behavior: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn approvals_module_parses() {
    let source = include_str!("../../static/approvals.js");
    let allocator = oxc_allocator::Allocator::default();
    let source_type = oxc_span::SourceType::default()
        .with_module(false)
        .with_jsx(false);
    let ret = oxc_parser::Parser::new(&allocator, source, source_type).parse();
    let errors: Vec<String> = ret.diagnostics.errors().map(ToString::to_string).collect();
    assert!(
        errors.is_empty(),
        "static/approvals.js failed to parse ({} error(s)):\n{}",
        errors.len(),
        errors.join("\n")
    );
}
