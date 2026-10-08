use std::path::{Path, PathBuf};

use apply_patch::{FileChange, FileChangeKind};
use serde_json::{Value, json};

use super::ToolOutcome;

/// Applies a Codex-format patch confined to `root`. The summary lines match
/// the in-process `apply_patch` tool: `A`/`M`/`D` per path, `R old -> new` for moves.
pub async fn apply_patch(input: Value, root: &Path, sandbox_profile: &str) -> ToolOutcome {
    if sandbox_profile == "read_only" {
        return ToolOutcome::new("apply_patch is unavailable in a read-only sandbox", false);
    }
    let Some(text) = input.get("input").and_then(Value::as_str).map(str::to_owned) else {
        return ToolOutcome::new("invalid apply_patch arguments: missing input", false);
    };
    let work_root = root.to_path_buf();
    // Once started, the write runs to completion so the reported outcome matches disk.
    let work = tokio::task::spawn_blocking(move || {
        let hunks = apply_patch::parse_patch_lenient(&text).map_err(|error| error.to_string())?;
        if hunks.is_empty() {
            return Err("patch must contain at least one hunk".to_owned());
        }
        let changes =
            apply_patch::compute_changes(&work_root, &hunks).map_err(|error| error.to_string())?;
        apply_patch::apply_changes(&work_root, &changes).map_err(|error| error.to_string())?;
        Ok::<_, String>(changes)
    });
    let changes = match work.await {
        Ok(Ok(changes)) => changes,
        Ok(Err(error)) => return ToolOutcome::new(error, false),
        Err(error) => return ToolOutcome::new(format!("apply_patch task failed: {error}"), false),
    };
    let summary = changes
        .iter()
        .map(|change| summary_line(root, change))
        .collect::<Vec<_>>()
        .join("\n");
    ToolOutcome {
        item: json!({
            "changes": changes.iter().map(|change| change_item(root, change)).collect::<Vec<_>>(),
        }),
        model: summary,
        success: true,
    }
}

fn summary_line(root: &Path, change: &FileChange) -> String {
    let path = relative(root, &change.path);
    match &change.kind {
        FileChangeKind::Add { .. } => format!("A {path}"),
        FileChangeKind::Delete { .. } => format!("D {path}"),
        FileChangeKind::Update {
            move_path: Some(to),
            ..
        } if to != &change.path => format!("R {path} -> {}", relative(root, to)),
        FileChangeKind::Update { .. } => format!("M {path}"),
    }
}

fn change_item(root: &Path, change: &FileChange) -> Value {
    let (kind, move_path) = match &change.kind {
        FileChangeKind::Add { .. } => ("add", None),
        FileChangeKind::Delete { .. } => ("delete", None),
        FileChangeKind::Update { move_path, .. } => ("update", move_path.as_ref()),
    };
    json!({
        "path": relative(root, &change.path),
        "kind": kind,
        "move_path": move_path.map(|to: &PathBuf| relative(root, to)),
        "unified_diff": change.unified_diff,
    })
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}
