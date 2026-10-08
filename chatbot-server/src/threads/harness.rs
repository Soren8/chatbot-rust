use std::{path::PathBuf, sync::Arc};

use agent_runner_client::RunnerClient;
use chatbot_agent::requests::{ApprovalBroker, UserInputBroker, UserInputRequest};
use chatbot_core::{
    agent_log::{AgentLog, RequestId, RuntimeKind, TurnId},
    agent_thread::{
        Answer, ApprovalKind, ApprovalRequest, EventBody, EventOrigin, ItemId, Question,
        QuestionOption, ReviewDecision, ThreadItem, TokenUsage, TurnError, TurnStatus, TurnSummary, UserInput, UserMessageKind,
    },
};
use serde_json::{json, Value};
use tokio::task::JoinSet;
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
        images: Vec<String>,
    ) -> Value {
        let cwd = self.cwd.to_string_lossy();
        let mut payload = match self.harness {
            "claude" => json!({
                "turn_id": turn_id.to_string(),
                "session_id": session.map_or_else(|| thread.id.to_string(), str::to_owned),
                "first_turn": session.is_none(),
                "permission_mode": "acceptEdits",
                "approvals": true,
                "cwd": cwd,
                "text": text,
            }),
            "codex" => json!({
                "turn_id": turn_id.to_string(),
                "thread_id": session.unwrap_or(""),
                "cwd": cwd,
                "text": text,
                "approval_policy": "on-request",
                "sandbox": "workspace-write",
            }),
            _ => json!({
                "turn_id": turn_id.to_string(),
                "cwd": cwd,
                "text": text,
                "session_id": session,
                "permission": {"bash": "ask"},
            }),
        };
        if !images.is_empty() {
            payload["images"] = json!(images);
        }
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
    let images = input
        .iter()
        .filter_map(|input| match input {
            UserInput::Image { url } => Some(url.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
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
    let payload = target.payload(&thread, turn_id, session.as_deref(), text, images);
    let mut completed = false;
    let mut approvals = JoinSet::new();
    let approvals_done = CancellationToken::new();
    if let Ok(mut stream) = target
        .client
        .harness_start(harness_id.clone(), target.harness, payload)
        .await
    {
        let mut stop_sent = false;
        // Codex keeps its app-server running after the turn; Claude exits.
        let linger = tokio::time::sleep(std::time::Duration::from_secs(2));
        tokio::pin!(linger);
        loop {
            let envelope = tokio::select! {
                _ = cancel.cancelled(), if !stop_sent => {
                    stop_sent = true;
                    let _ = target.client.harness_stop(harness_id.clone()).await;
                    continue;
                }
                _ = &mut linger, if completed => {
                    let _ = target.client.harness_stop(harness_id.clone()).await;
                    break;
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
                Some("approval_requested") => {
                    if let Some(request) = approval_request(&thread, turn_id, &target, &body) {
                        let runner_request =
                            body["request_id"].as_str().unwrap_or_default().to_owned();
                        emit(vec![EventBody::ApprovalRequested {
                            request: request.clone(),
                        }])
                        .await;
                        approvals.spawn(bridge_approval(
                            log.clone(),
                            thread.clone(),
                            target.client.clone(),
                            harness_id.clone(),
                            runner_request,
                            request,
                            approvals_done.clone(),
                        ));
                    }
                }
                Some("user_input_requested") => {
                    let runner_request = body["request_id"].as_str().unwrap_or_default();
                    let questions = questions(&body["params"]["questions"]);
                    if !runner_request.is_empty() && !questions.is_empty() {
                        approvals.spawn(bridge_user_input(
                            log.clone(),
                            thread.clone(),
                            target.client.clone(),
                            harness_id.clone(),
                            runner_request.to_owned(),
                            turn_id,
                            questions,
                            approvals_done.clone(),
                        ));
                    }
                }
                Some("turn_completed") => {
                    approvals_done.cancel();
                    while approvals.join_next().await.is_some() {}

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
                        linger
                            .as_mut()
                            .reset(tokio::time::Instant::now() + std::time::Duration::from_secs(2));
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
    approvals_done.cancel();
    while approvals.join_next().await.is_some() {}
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

/// Builds the thread's approval request for a harness `approval_requested`
/// event. Exec, patch, tool and permission approvals wait for a decision; the runner
/// answers every other harness request itself.
fn approval_request(
    thread: &LoadedThread,
    turn_id: TurnId,
    target: &HarnessTarget,
    body: &Value,
) -> Option<ApprovalRequest> {
    let params = &body["params"];
    let text = |key: &str| params.get(key).and_then(Value::as_str).map(str::to_owned);
    let cwd = text("cwd").unwrap_or_else(|| target.cwd.to_string_lossy().into_owned());
    let kind = match body.get("kind").and_then(Value::as_str)? {
        "exec" => ApprovalKind::Exec {
            argv: text("command").into_iter().collect(),
            cwd: cwd.clone(),
            reason: text("reason"),
            proposed_prefix: None,
        },
        "patch" => ApprovalKind::Patch {
            changes: serde_json::from_value(body["changes"].clone()).unwrap_or_default(),
            grant_root: text("grantRoot"),
        },
        "tool" => ApprovalKind::McpTool {
            server: text("server")?,
            tool: text("tool")?,
            args: params["input"].clone(),
        },
        "permissions" => ApprovalKind::McpTool {
            server: target.harness.to_owned(),
            tool: "permissions".into(),
            args: json!({"reason": params["reason"], "permissions": params["permissions"]}),
        },
        _ => return None,
    };
    body.get("request_id").and_then(Value::as_str)?;
    Some(ApprovalRequest {
        id: RequestId::new(),
        thread_id: thread.id,
        turn_id,
        agent_path: None,
        kind,
        policy_version: 0,
        sandbox_profile: target.harness.to_owned(),
        cwd,
        created_at_ms: now_ms(),
        expires_at_ms: None,
    })
}

/// Waits for the user's decision, records it and answers the harness. When
/// the turn ends first the request is aborted.
async fn bridge_approval(
    log: Arc<AgentLog>,
    thread: Arc<LoadedThread>,
    client: RunnerClient,
    harness_id: String,
    runner_request: String,
    request: ApprovalRequest,
    done: CancellationToken,
) {
    let request_id = request.id;
    let turn_id = request.turn_id;
    let decision = tokio::select! {
        _ = done.cancelled() => ReviewDecision::Abort,
        result = thread.requests.request_approval(request) => match result {
            Ok(decision) => decision,
            Err(chatbot_agent::requests::RequestError::TimedOut) => ReviewDecision::TimedOut,
            Err(_) => ReviewDecision::Abort,
        },
    };
    let answer = match &decision {
        ReviewDecision::Approved
        | ReviewDecision::ApprovedExecpolicyAmendment { .. }
        | ReviewDecision::NetworkPolicyAmendment { .. } => "accept",
        ReviewDecision::ApprovedForSession => "acceptForSession",
        ReviewDecision::Denied { .. } | ReviewDecision::TimedOut => "decline",
        ReviewDecision::Abort => "cancel",
    };
    let _ = thread
        .emit_many(
            log,
            Some(turn_id),
            EventOrigin::Native,
            vec![EventBody::ApprovalResolved {
                request_id,
                decision,
            }],
            now_ms(),
        )
        .await;
    let _ = client
        .harness_answer(harness_id, &runner_request, json!({"decision": answer}))
        .await;
}

/// Codex `ToolRequestUserInputQuestion`s as thread questions. Questions with
/// `isOther` or without options also take free text.
fn questions(questions: &Value) -> Vec<Question> {
    questions
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|question| {
            let options: Vec<QuestionOption> = question["options"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|option| {
                    Some(QuestionOption {
                        label: option["label"].as_str()?.to_owned(),
                        description: option["description"].as_str().map(str::to_owned),
                    })
                })
                .collect();
            let free_text = question["isOther"].as_bool().unwrap_or(false) || options.is_empty();
            Some(Question {
                id: question["id"].as_str()?.to_owned(),
                header: question["header"].as_str().map(str::to_owned),
                question: question["question"].as_str()?.to_owned(),
                options,
                multi_select: false,
                allow_free_text: Some(free_text),
            })
        })
        .collect()
}

/// Asks the user the harness's questions, records the answers and returns
/// them to the harness as `{answers: {question_id: {answers: [..]}}}`. When the
/// turn ends first the harness gets no answers.
#[allow(clippy::too_many_arguments)]
async fn bridge_user_input(
    log: Arc<AgentLog>,
    thread: Arc<LoadedThread>,
    client: RunnerClient,
    harness_id: String,
    runner_request: String,
    turn_id: TurnId,
    questions: Vec<Question>,
    done: CancellationToken,
) {
    let request_id = RequestId::new();
    let item_id = ItemId(format!("{turn_id}:user_input:{runner_request}"));
    let _ = thread
        .emit_many(
            log.clone(),
            Some(turn_id),
            EventOrigin::Native,
            vec![
                EventBody::UserInputRequested {
                    request_id,
                    questions: questions.clone(),
                },
                EventBody::ItemStarted {
                    item: ThreadItem::UserInputRequest {
                        id: item_id.clone(),
                        questions: questions.clone(),
                        answers: None,
                    },
                },
            ],
            now_ms(),
        )
        .await;
    let answers: Option<Vec<Answer>> = tokio::select! {
        _ = done.cancelled() => None,
        result = thread.requests.ask(turn_id, UserInputRequest { request_id, questions: questions.clone() }) => result.ok(),
    };
    let _ = thread
        .emit_many(
            log,
            Some(turn_id),
            EventOrigin::Native,
            vec![
                EventBody::UserInputAnswered { request_id },
                EventBody::ItemCompleted {
                    item: ThreadItem::UserInputRequest {
                        id: item_id,
                        questions,
                        answers: answers.clone(),
                    },
                },
            ],
            now_ms(),
        )
        .await;
    let reply: serde_json::Map<String, Value> = answers
        .unwrap_or_default()
        .into_iter()
        .map(|answer| {
            let mut values = answer.selected;
            values.extend(answer.text.filter(|text| !text.is_empty()));
            (answer.question_id, json!({"answers": values}))
        })
        .collect();
    let _ = client
        .harness_answer(harness_id, &runner_request, json!({"answers": reply}))
        .await;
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
