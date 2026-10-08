use agent_runner::tools::files::{grep_files, list_dir, read_file};
use serde_json::json;
use std::fs;
use tempfile::tempdir;

#[tokio::test]
async fn read_file_honors_offset_and_limit() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("lines.txt"), "one\ntwo\nthree\nfour\n").unwrap();
    let result = read_file(
        json!({"path":"lines.txt", "offset":2, "limit":2}),
        dir.path(),
        dir.path(),
    )
    .await;
    assert!(result.success);
    assert!(result.model.contains("2\ttwo"));
    assert!(result.model.contains("3\tthree"));
    assert!(!result.model.contains("4\tfour"));
}

#[tokio::test]
async fn binary_files_are_detected() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("binary.bin"), b"abc\0def").unwrap();
    let result = read_file(json!({"path":"binary.bin"}), dir.path(), dir.path()).await;
    assert!(result.model.contains("binary file"));
    assert!(result.model.contains("7 bytes"));
}

#[tokio::test]
async fn list_dir_respects_depth_and_skips_git() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("a/b/c")).unwrap();
    fs::create_dir_all(dir.path().join(".git")).unwrap();
    fs::write(dir.path().join("a/b/c/file"), "x").unwrap();
    let result = list_dir(json!({"path":".", "depth":2}), dir.path(), dir.path()).await;
    assert!(result.success);
    assert!(result.model.contains("a"));
    assert!(!result.model.contains(".git"));
    assert!(!result.model.contains("file"));
}

#[tokio::test]
async fn grep_finds_matches() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("match.txt"), "alpha\nbeta needle\n").unwrap();
    let result = grep_files(json!({"pattern":"needle"}), dir.path(), dir.path()).await;
    assert!(result.success, "{}", result.model);
    assert!(
        result.model.contains("match.txt:2:beta needle"),
        "{}",
        result.model
    );
}

#[tokio::test]
async fn path_escape_is_rejected() {
    let dir = tempdir().unwrap();
    let result = read_file(json!({"path":"../outside"}), dir.path(), dir.path()).await;
    assert!(!result.success);
    assert!(result.model.contains("path outside workspace"));
}
