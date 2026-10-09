//! Turn snapshots, turn diffs and undo for runner workspaces
//! (workspaces-git.md §5).

use std::sync::Arc;

use chatbot_agent::{
    history::HistoryEntry,
    sink::{EventSink, SinkFuture},
};
use chatbot_core::{
    agent_log::{ThreadId, TurnId},
    agent_thread::EventBody,
};

use super::runner_tools::RunnerWorkspace;

const KEEP_LATEST: u32 = 50;
const MAX_AGE_SECS: u64 = 14 * 24 * 60 * 60;

fn thread_prefix(thread: ThreadId) -> String {
    format!("refs/agent/snapshots/{thread}/")
}

pub fn snapshot_ref(thread: ThreadId, turn: TurnId) -> String {
    format!("{}{turn}", thread_prefix(thread))
}

/// Snapshots the workspace before a turn and prunes old snapshots. `None`
/// when the workspace is not a git worktree or the runner fails.
pub async fn take_turn_snapshot(
    workspace: &RunnerWorkspace,
    turn: TurnId,
) -> Option<(String, Vec<String>)> {
    let cwd = workspace.cwd.to_string_lossy().into_owned();
    let (commit, not_restorable) = workspace
        .client
        .snapshot(cwd.clone(), snapshot_ref(workspace.thread_id, turn))
        .await
        .ok()?;
    if let Err(error) = workspace
        .client
        .prune_snapshots(
            cwd,
            thread_prefix(workspace.thread_id),
            KEEP_LATEST,
            MAX_AGE_SECS,
        )
        .await
    {
        tracing::warn!(%error, "pruning turn snapshots failed");
    }
    Some((commit, not_restorable))
}

/// Emits the final `TurnDiff` (start snapshot against a fresh end snapshot)
/// ahead of `TurnCompleted`.
pub struct TurnDiffSink {
    pub inner: Arc<dyn EventSink>,
    pub workspace: RunnerWorkspace,
    pub start: String,
}

impl TurnDiffSink {
    async fn diff_before_completion(&self, turn: TurnId, events: &[EventBody]) {
        if !events
            .iter()
            .any(|event| matches!(event, EventBody::TurnCompleted { .. }))
        {
            return;
        }
        let cwd = self.workspace.cwd.to_string_lossy().into_owned();
        let end_ref = format!("refs/agent/turn-end/{}", self.workspace.thread_id);
        let diff = match self.workspace.client.snapshot(cwd.clone(), end_ref).await {
            Ok((end, _)) => self
                .workspace
                .client
                .snapshot_diff(cwd, self.start.clone(), end)
                .await
                .map(|(paths, patch)| (paths, patch)),
            Err(error) => Err(error),
        };
        match diff {
            Ok((paths, patch)) if !patch.is_empty() => {
                let _ = self
                    .inner
                    .emit(
                        turn,
                        vec![
                            EventBody::TurnDiff {
                                unified_diff: patch,
                                exact: true,
                            },
                        ],
                    )
                    .await;
                let _ = paths;
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "computing the turn diff failed"),
        }
    }
}

impl EventSink for TurnDiffSink {
    fn emit<'a>(&'a self, turn_id: TurnId, events: Vec<EventBody>) -> SinkFuture<'a> {
        Box::pin(async move {
            self.diff_before_completion(turn_id, &events).await;
            self.inner.emit(turn_id, events).await
        })
    }

    fn record<'a>(
        &'a self,
        turn_id: TurnId,
        history: Vec<HistoryEntry>,
        events: Vec<EventBody>,
    ) -> SinkFuture<'a> {
        Box::pin(async move {
            self.diff_before_completion(turn_id, &events).await;
            self.inner.record(turn_id, history, events).await
        })
    }

    fn replace<'a>(
        &'a self,
        turn_id: TurnId,
        history: Vec<HistoryEntry>,
        events: Vec<EventBody>,
    ) -> SinkFuture<'a> {
        Box::pin(async move {
            self.diff_before_completion(turn_id, &events).await;
            self.inner.replace(turn_id, history, events).await
        })
    }
}

pub enum UndoOutcome {
    Busy,
    Unavailable,
    ConfirmationRequired(Vec<String>),
    Restored {
        restored: Vec<String>,
        deleted: Vec<String>,
        skipped: Vec<String>,
    },
}

/// Restores the workspace to the start-of-turn snapshot once the caller has
/// confirmed exactly the paths that changed since.
pub async fn undo(
    workspace: &RunnerWorkspace,
    turn: TurnId,
    expected_paths: Option<Vec<String>>,
    not_restorable: &[String],
) -> UndoOutcome {
    let cwd = workspace.cwd.to_string_lossy().into_owned();
    let reference = snapshot_ref(workspace.thread_id, turn);
    let Ok(mut changed) = workspace
        .client
        .snapshot_changes(cwd.clone(), reference.clone())
        .await
    else {
        return UndoOutcome::Unavailable;
    };
    changed.extend(not_restorable.iter().cloned());
    changed.sort();
    changed.dedup();
    let mut expected = expected_paths.unwrap_or_default();
    expected.sort();
    if expected != changed {
        return UndoOutcome::ConfirmationRequired(changed);
    }
    match workspace.client.restore(cwd, reference, not_restorable.to_vec()).await {
        Ok((restored, deleted, mut skipped)) => {
            skipped.extend(not_restorable.iter().cloned());
            skipped.sort();
            skipped.dedup();
            UndoOutcome::Restored {
                restored,
                deleted,
                skipped,
            }
        }
        Err(_) => UndoOutcome::Unavailable,
    }
}
