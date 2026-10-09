// Ported from openai/codex codex-rs/apply-patch, Apache-2.0.
use apply_patch::{apply_patch, parse_patch, parse_patch_lenient, seek_sequence, Hunk};
use std::path::Path;

#[test]
fn applying_empty_patch_fails_without_modified_files_message() {
    let error = apply_patch(Path::new("."), "*** Begin Patch\n*** End Patch").unwrap_err();
    assert_eq!(error.to_string(), "No files were modified.");
}

#[test]
fn parse_patch_accepts_whitespace_around_markers() {
    let hunks = parse_patch(" *** Begin Patch \n*** Add File: foo\n+hi\n *** End Patch ").unwrap();
    assert_eq!(
        hunks,
        vec![Hunk::AddFile {
            path: "foo".into(),
            contents: "hi\n".into(),
        }]
    );
}

#[test]
fn parse_patch_accepts_empty_patch() {
    assert!(parse_patch("*** Begin Patch\n*** End Patch").unwrap().is_empty());
}

#[test]
fn parse_patch_update_without_context_header() {
    let hunks = parse_patch(
        "*** Begin Patch\n*** Update File: test.py\n import foo\n+bar\n*** End Patch",
    )
    .unwrap();
    assert_eq!(
        hunks,
        vec![Hunk::UpdateFile {
            path: "test.py".into(),
            move_path: None,
            chunks: vec![apply_patch::UpdateChunk {
                change_context: None,
                old_lines: vec!["import foo".into()],
                new_lines: vec!["import foo".into(), "bar".into()],
                is_end_of_file: false,
            }],
        }]
    );
}

#[test]
fn parse_patch_preserves_end_of_file_marker() {
    let hunks = parse_patch(
        "*** Begin Patch\n*** Update File: file.txt\n@@\n+quux\n*** End of File\n\n*** End Patch",
    )
    .unwrap();
    assert!(matches!(
        &hunks[0],
        Hunk::UpdateFile { chunks, .. }
            if chunks[0].new_lines == ["quux"] && chunks[0].is_end_of_file
    ));
}

#[test]
fn parse_patch_supports_move_to_and_multiple_hunks() {
    let hunks = parse_patch(
        "*** Begin Patch\n*** Update File: old.py\n*** Move to: new.py\n@@ def f():\n-    pass\n+    return 123\n*** Add File: other.py\n+content\n*** End Patch",
    )
    .unwrap();
    assert_eq!(hunks.len(), 2);
    assert!(matches!(
        &hunks[0],
        Hunk::UpdateFile { move_path: Some(path), chunks, .. }
            if path == "new.py"
                && chunks[0].change_context.as_deref() == Some("def f():")
                && chunks[0].old_lines == ["    pass"]
                && chunks[0].new_lines == ["    return 123"]
    ));
    assert!(matches!(
        &hunks[1],
        Hunk::AddFile { path, contents } if path == "other.py" && contents == "content\n"
    ));
}

#[test]
fn parse_patch_lenient_strips_heredoc_wrappers() {
    for opener in ["apply_patch <<EOF", "apply_patch <<'EOF'", "apply_patch <<\"EOF\""] {
        let invocation = format!(
            "{opener}\n*** Begin Patch\n*** Add File: foo\n+hi\n*** End Patch\nEOF"
        );
        assert!(matches!(
            parse_patch_lenient(&invocation).unwrap().as_slice(),
            [Hunk::AddFile { path, contents }] if path == "foo" && contents == "hi\n"
        ));
    }
}

#[test]
fn parse_patch_lenient_accepts_codex_style_heredoc_invocation() {
    for opener in ["<<EOF", "<<'EOF'", "<<\"EOF\""] {
        let patch = format!(
            "{opener}\n*** Begin Patch\n*** Add File: foo\n+hi\n*** End Patch\nEOF"
        );
        assert!(matches!(
            parse_patch_lenient(&patch).unwrap().as_slice(),
            [Hunk::AddFile { path, contents }] if path == "foo" && contents == "hi\n"
        ));
    }
}

#[test]
fn parse_patch_lenient_rejects_missing_inner_end_marker() {
    let patch = "<<EOF\n*** Begin Patch\n*** Add File: foo\n+hi\nEOF";
    assert!(parse_patch_lenient(patch).is_err());
}

#[test]
fn parse_patch_lenient_rejects_mismatched_heredoc_quotes() {
    let patch = "<<\"EOF'\n*** Begin Patch\n*** Add File: foo\n+hi\nEOF";
    assert!(parse_patch_lenient(patch).is_err());
}

#[test]
fn seek_sequence_matches_exact_lines() {
    let lines = vec!["foo".into(), "bar".into(), "baz".into()];
    assert_eq!(seek_sequence(&lines, &["bar".into(), "baz".into()], 0, false), Some(1));
}

#[test]
fn seek_sequence_ignores_trailing_whitespace() {
    let lines = vec!["foo   ".into(), "bar\t\t".into()];
    assert_eq!(seek_sequence(&lines, &["foo".into(), "bar".into()], 0, false), Some(0));
}

#[test]
fn seek_sequence_ignores_leading_and_trailing_whitespace() {
    let lines = vec!["    foo   ".into(), "   bar\t".into()];
    assert_eq!(seek_sequence(&lines, &["foo".into(), "bar".into()], 0, false), Some(0));
}

#[test]
fn seek_sequence_normalizes_unicode_punctuation_and_spaces() {
    let lines = vec!["en–dash".into(), "‘single’ and “double”".into(), "nbsp\u{a0}space".into()];
    assert_eq!(seek_sequence(&lines, &["en-dash".into()], 0, false), Some(0));
    assert_eq!(
        seek_sequence(&lines, &["'single' and \"double\"".into()], 0, false),
        Some(1)
    );
    assert_eq!(seek_sequence(&lines, &["nbsp space".into()], 0, false), Some(2));
}

#[test]
fn seek_sequence_eof_anchors_search_at_end() {
    let lines = vec!["same".into(), "middle".into(), "same".into()];
    assert_eq!(seek_sequence(&lines, &["same".into()], 0, true), Some(2));
    assert_eq!(seek_sequence(&lines, &["missing".into()], 0, true), None);
}

#[test]
fn seek_sequence_returns_none_when_pattern_exceeds_input() {
    let lines = vec!["foo".into()];
    assert_eq!(
        seek_sequence(&lines, &["foo".into(), "bar".into(), "baz".into()], 0, false),
        None
    );
}
