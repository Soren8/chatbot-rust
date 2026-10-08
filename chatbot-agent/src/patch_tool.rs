use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use apply_patch::{
    apply_changes, compute_changes, parse_patch_lenient, FileChange, FileChangeKind,
};
use chatbot_core::agent_thread::{
    EventBody, FileChangeEntry, FileChangeKind as ThreadFileChangeKind, ItemId, ItemStatus,
    ThreadItem,
};
use serde::Deserialize;
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::{
    model::{ToolOutputPayload, ToolSpec},
    registry::ToolHandler,
    sink::EventSink,
    tools::{ToolFuture, ToolInvocation, ToolPayload, ToolResult},
};

const APPLY_PATCH_GRAMMAR: &str = r#"start: begin_patch hunk+ end_patch
begin_patch: "*** Begin Patch" LF
end_patch: "*** End Patch" LF?
hunk: add_hunk | delete_hunk | update_hunk
add_hunk: "*** Add File: " filename LF add_line+
delete_hunk: "*** Delete File: " filename LF
update_hunk: "*** Update File: " filename LF change_move? change?
filename: /(.+)/
add_line: "+" /(.*)/ LF -> line
change_move: "*** Move to: " filename LF
change: (change_context | change_line)+ eof_line?
change_context: ("@@" | "@@ " /(.+)/) LF
change_line: ("+" | "-" | " ") /(.*)/ LF
eof_line: "*** End of File" LF
%import common.LF"#;

pub struct ApplyPatchTool {
    root: PathBuf,
    freeform: bool,
}

impl ApplyPatchTool {
    pub fn new(root: &Path, freeform: bool) -> std::io::Result<Self> {
        Ok(Self {
            root: fs::canonicalize(root)?,
            freeform,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyPatchArgs {
    input: String,
}

impl ToolHandler for ApplyPatchTool {
    fn spec(&self) -> ToolSpec {
        if self.freeform {
            ToolSpec::Custom {
                name: "apply_patch".into(),
                description: Some("Apply a patch to files in the workspace".into()),
                grammar: APPLY_PATCH_GRAMMAR.into(),
            }
        } else {
            ToolSpec::Function {
                name: "apply_patch".into(),
                description: Some("Apply a patch to files in the workspace".into()),
                parameters: json!({
                    "type": "object",
                    "required": ["input"],
                    "properties": { "input": { "type": "string" } },
                    "additionalProperties": false
                }),
                strict: false,
            }
        }
    }

    fn parallel_safe(&self) -> bool {
        false
    }

    fn handle(
        &self,
        call: ToolInvocation,
        sink: Arc<dyn EventSink>,
        cancel: CancellationToken,
    ) -> ToolFuture {
        let root = self.root.clone();
        Box::pin(async move {
            let input = match &call.payload {
                ToolPayload::Custom { input } => input.clone(),
                ToolPayload::Function { arguments } => {
                    match serde_json::from_str::<ApplyPatchArgs>(arguments) {
                        Ok(args) => args.input,
                        Err(error) => {
                            return failure(format!("invalid apply_patch arguments: {error}"))
                        }
                    }
                }
            };
            let id = ItemId(format!("{}:apply_patch:{}", call.turn_id, call.call_id.0));
            if let Err(error) = sink
                .emit(
                    call.turn_id,
                    vec![EventBody::ItemStarted {
                        item: ThreadItem::FileChange {
                            id: id.clone(),
                            changes: Vec::new(),
                            status: ItemStatus::InProgress,
                        },
                    }],
                )
                .await
            {
                return failure(error.to_string());
            }
            if cancel.is_cancelled() {
                return complete_failure(&sink, call.turn_id, id, "apply_patch cancelled".into())
                    .await;
            }
            let work_root = root.clone();
            let work = tokio::task::spawn_blocking(move || {
                let hunks = parse_patch_lenient(&input).map_err(|error| error.to_string())?;
                if hunks.is_empty() {
                    return Err("patch must contain at least one hunk".to_owned());
                }
                let changes =
                    compute_changes(&work_root, &hunks).map_err(|error| error.to_string())?;
                apply_changes(&work_root, &changes).map_err(|error| error.to_string())?;
                Ok::<_, String>(changes)
            });
            // Once started, the write runs to completion so the reported outcome matches disk.
            let changes = match work.await {
                Ok(Ok(changes)) => changes,
                Ok(Err(error)) => return complete_failure(&sink, call.turn_id, id, error).await,
                Err(error) => {
                    return complete_failure(
                        &sink,
                        call.turn_id,
                        id,
                        format!("apply_patch task failed: {error}"),
                    )
                    .await
                }
            };
            let entries = changes
                .iter()
                .map(|change| event_change(&root, change))
                .collect();
            let summary = summarize_changes(&root, &changes);
            let completed = ThreadItem::FileChange {
                id,
                changes: entries,
                status: ItemStatus::Completed,
            };
            if let Err(error) = sink
                .emit(
                    call.turn_id,
                    vec![EventBody::ItemCompleted { item: completed }],
                )
                .await
            {
                return failure(error.to_string());
            }
            ToolResult {
                output: ToolOutputPayload::Text(summary),
                success: true,
            }
        })
    }
}

async fn complete_failure(
    sink: &Arc<dyn EventSink>,
    turn_id: chatbot_core::agent_log::TurnId,
    id: ItemId,
    message: String,
) -> ToolResult {
    let item = ThreadItem::FileChange {
        id,
        changes: Vec::new(),
        status: ItemStatus::Failed,
    };
    let _ = sink
        .emit(turn_id, vec![EventBody::ItemCompleted { item }])
        .await;
    failure(message)
}

fn event_change(root: &Path, change: &FileChange) -> FileChangeEntry {
    let path = relative_path(root, &change.path);
    let kind = match &change.kind {
        FileChangeKind::Add { .. } => ThreadFileChangeKind::Add,
        FileChangeKind::Delete { .. } => ThreadFileChangeKind::Delete,
        FileChangeKind::Update { move_path, .. } => ThreadFileChangeKind::Update {
            move_path: move_path.as_deref().map(|to| relative_path(root, to)),
        },
    };
    FileChangeEntry {
        path,
        kind,
        unified_diff: change.unified_diff.clone(),
    }
}

fn summarize_changes(root: &Path, changes: &[FileChange]) -> String {
    changes
        .iter()
        .map(|change| {
            let path = relative_path(root, &change.path);
            match &change.kind {
                FileChangeKind::Add { .. } => format!("A {path}"),
                FileChangeKind::Delete { .. } => format!("D {path}"),
                FileChangeKind::Update {
                    move_path: Some(to),
                    ..
                } if to != &change.path => {
                    format!("R {path} -> {}", relative_path(root, to))
                }
                FileChangeKind::Update { .. } => format!("M {path}"),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn relative_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

fn failure(message: impl Into<String>) -> ToolResult {
    ToolResult {
        output: ToolOutputPayload::Text(message.into()),
        success: false,
    }
}
