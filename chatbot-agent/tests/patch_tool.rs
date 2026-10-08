use std::{fs, path::Path, sync::Arc};

use chatbot_agent::{
    model::{CallId, ToolOutputPayload, ToolSpec},
    patch_tool::ApplyPatchTool,
    registry::ToolHandler,
    tools::{ToolInvocation, ToolPayload},
};
use chatbot_core::{
    agent_log::TurnId,
    agent_thread::{EventBody, ItemStatus, ThreadItem},
};
use tokio_util::sync::CancellationToken;

#[allow(dead_code)]
mod common;

fn invocation(payload: ToolPayload) -> ToolInvocation {
    ToolInvocation {
        turn_id: TurnId::new(),
        call_id: CallId("patch-call".into()),
        name: "apply_patch".into(),
        payload,
    }
}

async fn apply(
    root: &Path,
    payload: ToolPayload,
) -> (chatbot_agent::tools::ToolResult, Arc<common::RecordingSink>) {
    let tool = ApplyPatchTool::new(root, matches!(payload, ToolPayload::Custom { .. })).unwrap();
    let sink = Arc::new(common::RecordingSink::default());
    let result = tool
        .handle(invocation(payload), sink.clone(), CancellationToken::new())
        .await;
    (result, sink)
}

fn function_payload(input: &str) -> ToolPayload {
    ToolPayload::Function {
        arguments: serde_json::json!({"input": input}).to_string(),
    }
}

#[tokio::test]
async fn apply_patch_add_update_delete_and_move() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("old.txt"), "old line\n").unwrap();
    fs::write(dir.path().join("delete.txt"), "gone\n").unwrap();
    let patch = "*** Begin Patch\n*** Add File: added.txt\n+new file\n*** Update File: old.txt\n*** Move to: moved.txt\n-old line\n+new line\n*** Delete File: delete.txt\n*** End Patch";

    let (result, sink) = apply(dir.path(), function_payload(patch)).await;
    assert!(result.success);
    assert_eq!(
        result.output,
        ToolOutputPayload::Text("A added.txt\nR old.txt -> moved.txt\nD delete.txt".into())
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("added.txt")).unwrap(),
        "new file\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("moved.txt")).unwrap(),
        "new line\n"
    );
    assert!(!dir.path().join("old.txt").exists());
    assert!(!dir.path().join("delete.txt").exists());
    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert!(matches!(
        events[0],
        EventBody::ItemStarted {
            item: ThreadItem::FileChange {
                status: ItemStatus::InProgress,
                ..
            }
        }
    ));
    assert!(
        matches!(&events[1], EventBody::ItemCompleted { item: ThreadItem::FileChange { changes, status: ItemStatus::Completed, .. } } if changes.len() == 3)
    );
}

#[tokio::test]
async fn apply_patch_accepts_custom_payload_and_reports_status() {
    let dir = tempfile::tempdir().unwrap();
    let patch = "*** Begin Patch\n*** Add File: custom.txt\n+custom\n*** End Patch";
    let (result, sink) = apply(
        dir.path(),
        ToolPayload::Custom {
            input: patch.into(),
        },
    )
    .await;
    assert!(result.success);
    assert_eq!(
        result.output,
        ToolOutputPayload::Text("A custom.txt".into())
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("custom.txt")).unwrap(),
        "custom\n"
    );
    assert!(matches!(
        sink.events.lock().unwrap().last(),
        Some(EventBody::ItemCompleted {
            item: ThreadItem::FileChange {
                status: ItemStatus::Completed,
                ..
            }
        })
    ));

    let spec = ApplyPatchTool::new(dir.path(), true).unwrap().spec();
    assert!(
        matches!(spec, ToolSpec::Custom { name, grammar, .. } if name == "apply_patch" && grammar.contains("*** Begin Patch"))
    );
    let spec = ApplyPatchTool::new(dir.path(), false).unwrap().spec();
    assert!(
        matches!(spec, ToolSpec::Function { name, parameters, .. } if name == "apply_patch" && parameters["required"][0] == "input")
    );
}

#[tokio::test]
async fn failed_hunk_and_path_traversal_leave_files_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("existing.txt"), "original\n").unwrap();
    let patches = [
        "*** Begin Patch\n*** Update File: existing.txt\n-wrong context\n+changed\n*** End Patch",
        "*** Begin Patch\n*** Add File: ../escape.txt\n+escaped\n*** End Patch",
    ];
    for patch in patches {
        let (result, sink) = apply(dir.path(), function_payload(patch)).await;
        assert!(!result.success);
        assert!(matches!(result.output, ToolOutputPayload::Text(_)));
        assert_eq!(
            fs::read_to_string(dir.path().join("existing.txt")).unwrap(),
            "original\n"
        );
        assert!(!dir.path().parent().unwrap().join("escape.txt").exists());
        assert!(matches!(
            sink.events.lock().unwrap().last(),
            Some(EventBody::ItemCompleted {
                item: ThreadItem::FileChange {
                    status: ItemStatus::Failed,
                    ..
                }
            })
        ));
    }
}
