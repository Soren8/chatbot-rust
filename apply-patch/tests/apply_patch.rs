use apply_patch::{
    apply_changes, compute_changes, parse_patch, parse_patch_lenient, seek_sequence,
    FileChangeKind, Hunk,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "apply-patch-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn put(&self, path: &str, text: &str) {
        let p = self.0.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.0.join(path)).unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn root(t: &Temp) -> &Path {
    &t.0
}

#[test]
fn update_followed_by_add_parses() {
    let patch =
        "*** Begin Patch\n*** Update File: a\n-old\n+new\n*** Add File: b\n+x\n*** End Patch";
    let hunks = parse_patch(patch).unwrap();
    assert_eq!(hunks.len(), 2);
}

#[test]
fn update_empty_line_is_context() {
    let hunks = parse_patch("*** Begin Patch\n*** Update File: a\n\n*** End Patch").unwrap();
    match &hunks[0] {
        Hunk::UpdateFile { chunks, .. } => assert_eq!(chunks[0].old_lines, vec![""]),
        _ => panic!(),
    }
}

#[test]
fn add_file_contents_always_end_with_newline() {
    let hunks = parse_patch("*** Begin Patch\n*** Add File: a\n+a\n+b\n*** End Patch").unwrap();
    match &hunks[0] {
        Hunk::AddFile { contents, .. } => assert_eq!(contents, "a\nb\n"),
        _ => panic!(),
    }
}

#[test]
fn move_without_chunks_parses_as_rename() {
    let hunks =
        parse_patch("*** Begin Patch\n*** Update File: old\n*** Move to: new\n*** End Patch")
            .unwrap();
    match &hunks[0] {
        Hunk::UpdateFile {
            chunks, move_path, ..
        } => {
            assert!(chunks.is_empty());
            assert_eq!(move_path.as_deref(), Some("new"));
        }
        _ => panic!(),
    }
}

#[test]
fn repeated_updates_use_overlay_contents() {
    let t = Temp::new();
    t.put("f", "a\nb\n");
    let hunks = parse_patch(
        "*** Begin Patch\n*** Update File: f\n-a\n+A\n*** Update File: f\n-b\n+B\n*** End Patch",
    )
    .unwrap();
    let changes = compute_changes(root(&t), &hunks).unwrap();
    assert!(
        matches!(&changes[1].kind, FileChangeKind::Update { old, new, .. } if old == "A\nb\n" && new == "A\nB\n")
    );
}

#[test]
fn context_lookup_is_normalized_and_advances_after_context() {
    let t = Temp::new();
    t.put("f", "ctx  \nold\n");
    let hunks =
        parse_patch("*** Begin Patch\n*** Update File: f\n@@ ctx\n-old\n+new\n*** End Patch")
            .unwrap();
    let changes = compute_changes(root(&t), &hunks).unwrap();
    assert!(
        matches!(&changes[0].kind, FileChangeKind::Update { new, .. } if new == "ctx  \nnew\n")
    );
}

#[test]
fn addition_chunk_inserts_at_file_end() {
    let t = Temp::new();
    t.put("f", "a\nb\n");
    let hunks = parse_patch("*** Begin Patch\n*** Update File: f\n+x\n*** End Patch").unwrap();
    let changes = compute_changes(root(&t), &hunks).unwrap();
    assert!(matches!(&changes[0].kind, FileChangeKind::Update { new, .. } if new == "a\nb\nx\n"));
}

#[test]
fn seek_sequence_handles_long_and_empty_patterns_and_eof_fallback() {
    let lines = vec!["a".to_owned(), "b".to_owned()];
    assert_eq!(
        seek_sequence(&lines, &["a".into(), "b".into(), "c".into()], 0, false),
        None
    );
    assert_eq!(seek_sequence(&lines, &[], 1, false), Some(1));
    assert_eq!(seek_sequence(&lines, &["a".into()], 0, true), Some(0));
}

#[test]
fn diff_has_bounded_context_and_correct_add_delete_headers() {
    let t = Temp::new();
    let add = compute_changes(
        root(&t),
        &[Hunk::AddFile {
            path: "new".into(),
            contents: "x\n".into(),
        }],
    )
    .unwrap();
    assert!(add[0]
        .unified_diff
        .starts_with("--- /dev/null\n+++ b/new\n"));
    t.put("old", "x\n");
    let del = compute_changes(root(&t), &[Hunk::DeleteFile { path: "old".into() }]).unwrap();
    assert!(del[0]
        .unified_diff
        .starts_with("--- a/old\n+++ /dev/null\n"));
}

#[test]
fn same_path_move_does_not_remove_file() {
    let t = Temp::new();
    t.put("f", "a\n");
    let changes = compute_changes(
        root(&t),
        &[Hunk::UpdateFile {
            path: "f".into(),
            move_path: Some("f".into()),
            chunks: vec![],
        }],
    )
    .unwrap();
    apply_changes(root(&t), &changes).unwrap();
    assert_eq!(t.read("f"), "a\n");
}

#[cfg(unix)]
#[test]
fn rejects_symlinked_directory_escape() {
    use std::os::unix::fs::symlink;
    let t = Temp::new();
    let outside = Temp::new();
    symlink(&outside.0, t.0.join("link")).unwrap();
    let result = compute_changes(
        root(&t),
        &[Hunk::AddFile {
            path: "link/escape".into(),
            contents: "x\n".into(),
        }],
    );
    assert!(result.is_err());
}

#[test]
fn staging_error_removes_already_staged_temp_files() {
    let t = Temp::new();
    let changes = vec![
        apply_patch::FileChange {
            path: t.0.join("first"),
            kind: FileChangeKind::Add {
                content: "a".into(),
            },
            unified_diff: String::new(),
        },
        apply_patch::FileChange {
            path: t.0.join("missing-parent/second/child"),
            kind: FileChangeKind::Add {
                content: "b".into(),
            },
            unified_diff: String::new(),
        },
    ];
    fs::write(t.0.join("missing-parent"), "not a directory").unwrap();
    assert!(apply_changes(root(&t), &changes).is_err());
    assert!(!t.0.join(".first.apply-patch-0-0").exists());
    assert!(!t.0.join("first").exists());
}

#[test]
fn add_then_update_uses_overlay() {
    let t = Temp::new();
    let hunks = parse_patch(
        "*** Begin Patch\n*** Add File: f\n+a\n*** Update File: f\n-a\n+b\n*** End Patch",
    )
    .unwrap();
    let changes = compute_changes(root(&t), &hunks).unwrap();
    assert!(
        matches!(&changes[1].kind, FileChangeKind::Update { old, new, .. } if old == "a\n" && new == "b\n")
    );
}

#[test]
fn update_move_then_update_destination_uses_overlay() {
    let t = Temp::new();
    t.put("old", "a\n");
    let hunks = parse_patch("*** Begin Patch\n*** Update File: old\n*** Move to: new\n*** Update File: new\n-a\n+b\n*** End Patch").unwrap();
    let changes = compute_changes(root(&t), &hunks).unwrap();
    assert!(
        matches!(&changes[1].kind, FileChangeKind::Update { old, new, .. } if old == "a\n" && new == "b\n")
    );
}

#[test]
fn grammar_and_error_cases() {
    assert!(parse_patch("*** Begin Patch\n*** End Patch\n").is_err());
    let p=parse_patch("*** Begin Patch\n*** Add File: a\n+x\n*** Delete File: b\n*** Update File: c\n*** Move to: d\n@@ fn foo\n-old\n+new\n*** End of File\n*** End Patch").unwrap();
    assert_eq!(p.len(), 3);
    match &p[2] {
        Hunk::UpdateFile {
            move_path, chunks, ..
        } => {
            assert_eq!(move_path.as_deref(), Some("d"));
            assert_eq!(chunks[0].change_context.as_deref(), Some("fn foo"));
            assert!(chunks[0].is_end_of_file);
        }
        _ => panic!(),
    }
    assert!(parse_patch("*** Begin Patch\n*** Add File: x\n+x\n")
        .unwrap_err()
        .message
        .contains("missing"));
    assert!(
        parse_patch("*** Begin Patch\n*** Whatever: x\n*** End Patch")
            .unwrap_err()
            .message
            .contains("invalid hunk header")
    );
}

#[test]
fn seek_sequence_uses_all_normalization_passes() {
    let lines = vec![
        "value  ".to_string(),
        "curly ‘quote’".to_string(),
        "dash–here".to_string(),
        "nbsp space".to_string(),
    ];
    assert_eq!(
        seek_sequence(&lines, &["value  ".into()], 0, false),
        Some(0)
    );
    assert_eq!(seek_sequence(&lines, &["value".into()], 0, false), Some(0));
    assert_eq!(
        seek_sequence(&lines, &[" curly ‘quote’ ".into()], 0, false),
        Some(1)
    );
    assert_eq!(
        seek_sequence(&lines, &["dash-here".into()], 0, false),
        Some(2)
    );
    assert_eq!(
        seek_sequence(&lines, &["nbsp space".into()], 0, false),
        Some(3)
    );
    assert_eq!(
        seek_sequence(&["x".into(), "y".into()], &["x".into()], 0, true),
        Some(0)
    );
}

#[test]
fn applies_sequential_chunks_and_preserves_crlf_and_trailing_state() {
    let t = Temp::new();
    t.put("f", "fn foo() {\r\n  one\r\n  two\r\n}\r\n");
    let h=parse_patch("*** Begin Patch\n*** Update File: f\n@@ fn foo() {\n-  one\n+  ONE\n@@\n-  two\n+  TWO\n*** End Patch").unwrap();
    let changes = compute_changes(root(&t), &h).unwrap();
    apply_changes(root(&t), &changes).unwrap();
    assert_eq!(t.read("f"), "fn foo() {\r\n  ONE\r\n  TWO\r\n}\r\n");
    t.put("n", "a\nb");
    let h = parse_patch("*** Begin Patch\n*** Update File: n\n-b\n+B\n*** End Patch").unwrap();
    apply_changes(root(&t), &compute_changes(root(&t), &h).unwrap()).unwrap();
    assert_eq!(t.read("n"), "a\nB");
}

#[test]
fn add_delete_move_and_diff() {
    let t = Temp::new();
    t.put("old", "alpha\nbeta\n");
    let p=parse_patch("*** Begin Patch\n*** Add File: added\n+hello\n*** Update File: old\n*** Move to: nested/new\n-beta\n+BETA\n*** End Patch").unwrap();
    let mut changes = compute_changes(root(&t), &p).unwrap();
    assert!(changes[1].unified_diff.contains("--- a/old\n+++ b/old\n"));
    apply_changes(root(&t), &changes).unwrap();
    assert_eq!(t.read("added"), "hello\n");
    assert_eq!(t.read("nested/new"), "alpha\nBETA\n");
    let p = parse_patch("*** Begin Patch\n*** Delete File: added\n*** End Patch").unwrap();
    changes = compute_changes(root(&t), &p).unwrap();
    apply_changes(root(&t), &changes).unwrap();
    assert!(!t.0.join("added").exists());
    assert!(matches!(changes[0].kind, FileChangeKind::Delete { .. }));
}

#[test]
fn failed_second_hunk_does_not_write_first() {
    let t = Temp::new();
    t.put("one", "before\n");
    t.put("two", "original\n");
    let p = vec![
        Hunk::UpdateFile {
            path: "one".into(),
            move_path: None,
            chunks: vec![apply_patch::UpdateChunk {
                change_context: None,
                old_lines: vec!["before".into()],
                new_lines: vec!["after".into()],
                is_end_of_file: false,
            }],
        },
        Hunk::UpdateFile {
            path: "two".into(),
            move_path: None,
            chunks: vec![apply_patch::UpdateChunk {
                change_context: None,
                old_lines: vec!["missing".into()],
                new_lines: vec!["oops".into()],
                is_end_of_file: false,
            }],
        },
    ];
    assert!(compute_changes(root(&t), &p).is_err());
    assert_eq!(t.read("one"), "before\n");
}

#[test]
fn rejects_paths_outside_root() {
    let t = Temp::new();
    let p = vec![Hunk::AddFile {
        path: "../escape".into(),
        contents: "x".into(),
    }];
    assert!(compute_changes(root(&t), &p).is_err());
}

#[test]
fn lenient_heredoc_and_missing_final_newline() {
    let patch =
        "apply_patch <<\"EOF\"\n*** Begin Patch Patch\n*** Add File: f\n+x\n*** End Patch\nEOF"
            .replace("*** Begin Patch Patch", "*** Begin Patch");
    let hunks = parse_patch_lenient(&patch).unwrap();
    assert_eq!(hunks.len(), 1);
    let p = "*** Begin Patch\n*** Add File: g\n+y\n*** End Patch";
    assert!(parse_patch_lenient(p).is_ok());
}
