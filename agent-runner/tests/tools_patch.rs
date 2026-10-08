use agent_runner::tools::patch::apply_patch;
use serde_json::json;
use std::fs;
use tempfile::tempdir;

#[tokio::test]
async fn patches_add_update_and_delete_files_in_the_workspace() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("edit.txt"), "one\ntwo\n").unwrap();
    fs::write(dir.path().join("gone.txt"), "bye\n").unwrap();
    let patch = "*** Begin Patch\n*** Add File: new.txt\n+hello\n*** Update File: edit.txt\n@@\n one\n-two\n+three\n*** Delete File: gone.txt\n*** End Patch\n";

    let result = apply_patch(json!({"input": patch}), dir.path(), "workspace_write").await;

    assert!(result.success, "{}", result.model);
    assert_eq!(result.model, "A new.txt\nM edit.txt\nD gone.txt");
    assert_eq!(fs::read_to_string(dir.path().join("new.txt")).unwrap(), "hello\n");
    assert_eq!(fs::read_to_string(dir.path().join("edit.txt")).unwrap(), "one\nthree\n");
    assert!(!dir.path().join("gone.txt").exists());
    let changes = result.item["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 3);
    assert_eq!(changes[0]["path"], "new.txt");
    assert_eq!(changes[0]["kind"], "add");
    assert_eq!(changes[1]["kind"], "update");
    assert!(changes[1]["unified_diff"].as_str().unwrap().contains("+three"));
    assert_eq!(changes[2]["kind"], "delete");
}

#[tokio::test]
async fn patches_cannot_escape_the_workspace() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let patch = "*** Begin Patch\n*** Add File: ../outside.txt\n+x\n*** End Patch\n";

    let result = apply_patch(json!({"input": patch}), &root, "workspace_write").await;

    assert!(!result.success);
    assert!(!dir.path().join("outside.txt").exists());
}

#[tokio::test]
async fn read_only_profiles_and_bad_input_are_rejected() {
    let dir = tempdir().unwrap();
    let patch = "*** Begin Patch\n*** Add File: new.txt\n+x\n*** End Patch\n";

    let read_only = apply_patch(json!({"input": patch}), dir.path(), "read_only").await;
    assert!(!read_only.success);
    assert!(read_only.model.contains("read-only"), "{}", read_only.model);
    assert!(!dir.path().join("new.txt").exists());

    let missing = apply_patch(json!({}), dir.path(), "workspace_write").await;
    assert!(!missing.success);
    let empty = apply_patch(
        json!({"input": "*** Begin Patch\n*** End Patch\n"}),
        dir.path(),
        "workspace_write",
    )
    .await;
    assert!(!empty.success);
}
