use std::{path::PathBuf, sync::Arc};

use agent_runner_client::RunnerClient;
use chatbot_core::{
    agent_log::{AgentLog, RuntimeKind, TurnId},
    agent_thread::{
        EventBody, EventOrigin, ItemId, ThreadItem, TokenUsage, TurnError, TurnStatus, TurnSummary,
        UserInput, UserMessageKind,
    },
};
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use super::{hub::LoadedThread, provider::ResolvedProvider};

pub enum TurnBackend {
    Native(ResolvedProvider),
    Harness(HarnessTarget),
}

/// An external agent harness that runs a turn on the agent runner.
pub struct HarnessTarget {
    pub client: RunnerClient,
    pub harness: &'static str,
    pub cwd: PathBuf,
    pub model: Option<String>,
}

impl HarnessTarget {
    pub fn harness_name(runtime: RuntimeKind) -> Option<&'static str> {
        match runtime {
            RuntimeKind::Claude => Some("claude"),
            RuntimeKind::Codex => Some("codex"),
            RuntimeKind::Opencode => Some("opencode"),
            RuntimeKind::Native | RuntimeKind::Acp | RuntimeKind::Terminal => None,
        }
    }

    /// Runner payload for one turn. `session` is the harness's own session
    /// from the previous turn; the first Claude turn names its session after
    /// the thread so it can be resumed by id.
    fn payload(
        &self,
        thread: &LoadedThread,
        turn_id: TurnId,
        session: Option<&str>,
        text: String,
    ) -> Value {
        let cwd = self.cwd.to_string_lossy();
        let mut payload = match self.harness {
            "claude" => json!({
                "turn_id": turn_id.to_string(),
                "session_id": session.map_or_else(|| thread.id.to_string(), str::to_owned),
                "first_turn": session.is_none(),
                "permission_mode": "acceptEdits",
                "cwd": cwd,
                "text": text,
            }),
            "codex" => json!({
                "turn_id": turn_id.to_string(),
                "thread_id": session.unwrap_or(""),
                "cwd": cwd,
                "text": text,
                "approval_policy": "never",
                "sandbox": "workspace-write",
            }),
            _ => json!({
                "turn_id": turn_id.to_string(),
                "cwd": cwd,
                "text": text,
                "session_id": session,
            }),
        };
        if let Some(model) = &self.model {
            payload["model"] = match (self.harness, model.split_once('/')) {
                ("opencode", Some((provider, model))) => {
                    json!({"providerID": provider, "modelID": model})
                }
                ("opencode", None) => return payload,
                _ => json!(model),
            };
        }
        payload
    }
}

/// Runs one turn on the runner and records its normalized events on the
/// thread. Returns the harness session to resume on the next turn.
pub async fn run_harness_turn(
    log: Arc<AgentLog>,
    thread: Arc<LoadedThread>,
    target: HarnessTarget,
    turn_id: TurnId,
    ordinal: u32,
    input: Vec<UserInput>,
    mut session: Option<String>,
    cancel: CancellationToken,
) -> Option<String> {
    let started = now_ms();
    let model = target
        .model
        .clone()
        .unwrap_or_else(|| target.harness.to_owned());
    let summary = |status, completed_at_ms| TurnSummary {
        id: turn_id,
        ordinal,
        status,
        started_at_ms: started,
        completed_at_ms,
        usage: TokenUsage::default(),
        model: model.clone(),
    };
    let emit = |bodies: Vec<EventBody>| {
        let log = log.clone();
        let thread = thread.clone();
        async move {
            let _ = thread
                .emit_many(log, Some(turn_id), EventOrigin::Native, bodies, now_ms())
                .await;
        }
    };
    let text = input
        .iter()
        .filter_map(|input| match input {
            UserInput::Text { text } => Some(text.clone()),
            UserInput::FileMention { path } => Some(format!("@{path}")),
            UserInput::Image { .. } => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    emit(vec![
        EventBody::TurnStarted {
            turn: summary(TurnStatus::InProgress, None),
        },
        EventBody::ItemCompleted {
            item: ThreadItem::UserMessage {
                id: ItemId(format!("{turn_id}:user")),
                content: input,
                kind: UserMessageKind::Initial,
            },
        },
    ])
    .await;

    let harness_id = format!("{}:{turn_id}", thread.id);
    let payload = target.payload(&thread, turn_id, session.as_deref(), text);
    let mut completed = false;
    if let Ok(mut stream) = target
        .client
        .harness_start(harness_id.clone(), target.harness, payload)
        .await
    {
        let mut stop_sent = false;
        loop {
            let envelope = tokio::select! {
                _ = cancel.cancelled(), if !stop_sent => {
                    stop_sent = true;
                    let _ = target.client.harness_stop(harness_id.clone()).await;
                    continue;
                }
                envelope = stream.recv() => envelope,
            };
            let Some(Ok(envelope)) = envelope else { break };
            if envelope.get("exited").is_some() {
                break;
            }
            let mut body = envelope.get("body").cloned().unwrap_or(Value::Null);
            match body.get("type").and_then(Value::as_str) {
                Some("harness_session") => {
                    let next = body.get("session").and_then(Value::as_str);
                    if let Some(next) = next.filter(|next| session.as_deref() != Some(*next)) {
                        session = Some(next.to_owned());
                        emit(vec![EventBody::HarnessSession {
                            harness: target.harness.to_owned(),
                            session: next.to_owned(),
                        }])
                        .await;
                    }
                }
                Some("turn_completed") => {
                    let turn = &mut body["turn"];
                    turn["id"] = json!(turn_id);
                    turn["ordinal"] = json!(ordinal);
                    turn["started_at_ms"] = json!(started);
                    turn["completed_at_ms"] = json!(now_ms());
                    turn["model"] = json!(model);
                    if let Ok(EventBody::TurnCompleted { mut turn }) = serde_json::from_value(body)
                    {
                        if cancel.is_cancelled() && matches!(turn.status, TurnStatus::Failed(_)) {
                            turn.status = TurnStatus::Interrupted;
                        }
                        completed = true;
                        emit(vec![EventBody::TurnCompleted { turn }]).await;
                    }
                }
                _ => {
                    if let Ok(body) = serde_json::from_value::<EventBody>(body) {
                        if forwarded(&body) {
                            emit(vec![body]).await;
                        }
                    }
                }
            }
        }
    }
    if !completed {
        let status = if cancel.is_cancelled() {
            TurnStatus::Interrupted
        } else {
            TurnStatus::Failed(TurnError::RunnerUnavailable)
        };
        emit(vec![EventBody::TurnCompleted {
            turn: summary(status, Some(now_ms())),
        }])
        .await;
    }
    session
}

/// Harness events that describe turn content; thread lifecycle and storage
/// records stay under the server's control.
fn forwarded(body: &EventBody) -> bool {
    !matches!(
        body,
        EventBody::ThreadStarted { .. }
            | EventBody::ThreadSettingsChanged { .. }
            | EventBody::ThreadStatusChanged { .. }
            | EventBody::TurnStarted { .. }
            | EventBody::TurnCompleted { .. }
            | EventBody::EventsLost { .. }
            | EventBody::HistoryAppend { .. }
            | EventBody::HistoryReplace { .. }
            | EventBody::HarnessSession { .. }
            | EventBody::Heartbeat
    )
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
