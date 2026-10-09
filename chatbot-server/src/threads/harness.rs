use std::{path::PathBuf, sync::Arc};

use agent_runner_client::RunnerClient;
use agent_runner::harness::opencode::OpenCodeMapper;
use futures_util::StreamExt;
use chatbot_agent::requests::{ApprovalBroker, UserInputBroker, UserInputRequest};
use chatbot_core::{
    agent_log::{AgentLog, RequestId, RuntimeKind, TurnId},
    agent_thread::{
        Answer, ApprovalKind, ApprovalRequest, EventBody, EventOrigin, ItemId, Question,
        QuestionOption, ReviewDecision, ThreadItem, TokenUsage, TurnError, TurnStatus, TurnSummary,
        UserInput, UserMessageKind,
    },
};
use serde_json::{json, Value};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use super::{hub::LoadedThread, provider::ResolvedProvider};

pub enum TurnBackend {
    Native(
        ResolvedProvider,
        Option<super::runner_tools::RunnerWorkspace>,
        Option<String>,
        Option<super::subagents::CollabContext>,
        Option<Arc<dyn chatbot_agent::builtin::SearchBackend>>,
    ),
    /// A review turn on a child history (super::review).
    Review(ResolvedProvider, super::runner_tools::RunnerWorkspace),
    Harness(HarnessTarget),
    RemoteOpenCode { connection_id: uuid::Uuid, remote: Arc<crate::opencode_remote::RemoteOpenCode> },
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
            RuntimeKind::Acp => Some("acp"),
            RuntimeKind::Gemini => Some("gemini"),
            RuntimeKind::Hermes => Some("hermes"),
            RuntimeKind::Native | RuntimeKind::Terminal => None,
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
            "acp" | "gemini" | "hermes" => json!({
                "turn_id": turn_id.to_string(),
                "cwd": cwd,
                "text": text,
                "session_id": session,
            }),
            _ => json!({
                "turn_id": turn_id.to_string(),
                "cwd": cwd,
                "text": text,
                "session_id": session,
                "permission": {"bash": "ask"},
            }),
        };
        if !matches!(self.harness, "acp" | "gemini" | "hermes") && !images.is_empty() {
            payload["images"] = json!(images);
        }
        if !matches!(self.harness, "acp" | "gemini" | "hermes") {
            if let Some(model) = &self.model {
                payload["model"] = match (self.harness, model.split_once('/')) {
                    ("opencode", Some((provider, model))) => {
                        json!({"providerID": provider, "modelID": model})
                    }
                    ("opencode", None) => return payload,
                    _ => json!(model),
                };
            }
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
                    let (questions, reply): (Vec<Question>, Reply) = if body["kind"] == "mcp" {
                        let params = body["params"].clone();
                        (
                            elicitation_questions(&params),
                            Box::new(move |answers| elicitation_reply(&params, answers)),
                        )
                    } else {
                        (
                            questions(&body["params"]["questions"]),
                            Box::new(question_reply),
                        )
                    };
                    if !runner_request.is_empty() && !questions.is_empty() {
                        approvals.spawn(bridge_user_input(
                            log.clone(),
                            thread.clone(),
                            target.client.clone(),
                            harness_id.clone(),
                            runner_request.to_owned(),
                            turn_id,
                            questions,
                            reply,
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

/// Runs a turn directly against a caller-owned remote OpenCode server.
pub async fn run_remote_opencode_turn(
    log: Arc<AgentLog>,
    thread: Arc<LoadedThread>,
    connection_id: uuid::Uuid,
    remote: Arc<crate::opencode_remote::RemoteOpenCode>,
    turn_id: TurnId,
    ordinal: u32,
    input: Vec<UserInput>,
    mut session: Option<String>,
    cancel: CancellationToken,
) -> Option<String> {
    let started = now_ms();
    let model = "opencode".to_owned();
    let summary = |status, completed_at_ms| TurnSummary {
        id: turn_id, ordinal, status, started_at_ms: started, completed_at_ms,
        usage: TokenUsage::default(), model: model.clone(),
    };
    let emit = |bodies: Vec<EventBody>| {
        let log = log.clone();
        let thread = thread.clone();
        async move { let _ = thread.emit_many(log, Some(turn_id), EventOrigin::Native, bodies, now_ms()).await; }
    };
    let text = input.iter().filter_map(|item| match item {
        UserInput::Text { text } => Some(text.clone()),
        UserInput::FileMention { path } => Some(format!("@{path}")),
        UserInput::Image { .. } => None,
    }).collect::<Vec<_>>().join("\n");
    emit(vec![EventBody::TurnStarted { turn: summary(TurnStatus::InProgress, None) },
        EventBody::ItemCompleted { item: ThreadItem::UserMessage { id: ItemId(format!("{turn_id}:user")), content: input, kind: UserMessageKind::Initial } }]).await;
    if session.is_none() {
        match remote.create_session().await {
            Ok(created) => {
                session = Some(created.clone());
                emit(vec![EventBody::HarnessSession { harness: format!("remote_opencode:{}", connection_id), session: created }]).await;
            }
            Err(_) => {
                emit(vec![EventBody::TurnCompleted { turn: summary(TurnStatus::Failed(TurnError::RunnerUnavailable), Some(now_ms())) }]).await;
                return session;
            }
        }
    }
    let session_id = session.clone().unwrap_or_default();
    let mut mapper = OpenCodeMapper::new(turn_id.to_string(), session_id.clone());
    // Subscribe before prompting; the remote server can emit the first turn
    // events as soon as prompt_async returns.
    let stream = match remote.events().await {
        Ok(stream) => stream,
        Err(_) => {
            emit(vec![EventBody::TurnCompleted { turn: summary(TurnStatus::Failed(TurnError::RunnerUnavailable), Some(now_ms())) }]).await;
            return session;
        }
    };
    tokio::pin!(stream);
    if remote.prompt_async(&session_id, &text).await.is_err() {
        emit(vec![EventBody::TurnCompleted { turn: summary(TurnStatus::Failed(TurnError::RunnerUnavailable), Some(now_ms())) }]).await;
        return session;
    }
    let mut completed = false;
    loop {
        let event = tokio::select! {
            _ = cancel.cancelled() => {
                let _ = remote.abort(&session_id).await;
                emit(vec![EventBody::TurnCompleted { turn: summary(TurnStatus::Interrupted, Some(now_ms())) }]).await;
                completed = true;
                break;
            }
            event = stream.next() => event,
        };
        let Some(Ok(event)) = event else { break };
        for normalized in mapper.map(&event) {
            let mut body = normalized.body;
            match body.get("type").and_then(Value::as_str) {
                Some("approval_requested") => {
                    let permission = body["permission_id"].as_str().unwrap_or_default().to_owned();
                    let kind = body["kind"].as_str().unwrap_or_default();
                    let params = &body["params"];
                    let command = params["command"].as_str().unwrap_or_default().to_owned();
                    let cwd = params["cwd"].as_str().unwrap_or_default().to_owned();
                    let approval_kind = match kind {
                        "patch" => ApprovalKind::Patch {
                            changes: serde_json::from_value(body["changes"].clone()).unwrap_or_default(),
                            grant_root: None,
                        },
                        "exec" => ApprovalKind::Exec {
                            argv: vec![command], cwd: cwd.clone(), reason: params["description"].as_str().map(str::to_owned), proposed_prefix: None,
                        },
                        _ => ApprovalKind::McpTool {
                            server: "opencode".into(),
                            tool: params["permission"].as_str().unwrap_or("permission").to_owned(),
                            args: params.clone(),
                        },
                    };
                    let request = ApprovalRequest {
                        id: RequestId::new(), thread_id: thread.id, turn_id, agent_path: None,
                        kind: approval_kind,
                        policy_version: 0, sandbox_profile: "remote_opencode".into(), cwd,
                        created_at_ms: now_ms(), expires_at_ms: None,
                    };
                    emit(vec![EventBody::ApprovalRequested { request: request.clone() }]).await;
                    let decision = tokio::select! {
                        _ = cancel.cancelled() => ReviewDecision::Abort,
                        result = thread.requests.request_approval(request.clone()) => result.unwrap_or(ReviewDecision::Abort),
                    };
                    let response = match &decision {
                        ReviewDecision::Approved | ReviewDecision::ApprovedExecpolicyAmendment { .. } => "once",
                        ReviewDecision::ApprovedForSession | ReviewDecision::NetworkPolicyAmendment { .. } => "always",
                        ReviewDecision::Denied { .. } | ReviewDecision::TimedOut => "reject",
                        ReviewDecision::Abort => {
                            let _ = remote.abort(&session_id).await;
                            emit(vec![EventBody::ApprovalResolved { request_id: request.id, decision }]).await;
                            emit(vec![EventBody::TurnCompleted { turn: summary(TurnStatus::Interrupted, Some(now_ms())) }]).await;
                            completed = true;
                            break;
                        }
                    };
                    let _ = remote.answer_permission(&session_id, &permission, response).await;
                    emit(vec![EventBody::ApprovalResolved { request_id: request.id, decision }]).await;
                }
                Some("turn_completed") => {
                    let turn = &mut body["turn"];
                    turn["ordinal"] = json!(ordinal);
                    turn["started_at_ms"] = json!(started);
                    turn["completed_at_ms"] = json!(now_ms());
                    turn["model"] = json!(model);
                    if let Ok(EventBody::TurnCompleted { turn }) = serde_json::from_value(body) {
                        emit(vec![EventBody::TurnCompleted { turn }]).await;
                        completed = true;
                    }
                }
                _ => if let Ok(body) = serde_json::from_value::<EventBody>(body) {
                    if forwarded(&body) { emit(vec![body]).await; }
                }
            }
        }
        if completed { break; }
    }
    if !completed {
        let status = if cancel.is_cancelled() { TurnStatus::Interrupted } else { TurnStatus::Failed(TurnError::RunnerUnavailable) };
        emit(vec![EventBody::TurnCompleted { turn: summary(status, Some(now_ms())) }]).await;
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
        "tool" if matches!(target.harness, "acp" | "gemini" | "hermes") => ApprovalKind::McpTool {
            server: "acp".to_owned(),
            tool: "permission".to_owned(),
            args: json!({"options": params["options"]}),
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

/// Builds the harness's answer from the user's answers, or from `None` when
/// the turn ended first.
type Reply = Box<dyn FnOnce(Option<Vec<Answer>>) -> Value + Send>;

/// `requestUserInput` answers as `{answers: {question_id: {answers: [..]}}}`.
fn question_reply(answers: Option<Vec<Answer>>) -> Value {
    let reply: serde_json::Map<String, Value> = answers
        .unwrap_or_default()
        .into_iter()
        .map(|answer| {
            let mut values = answer.selected;
            values.extend(answer.text.filter(|text| !text.is_empty()));
            (answer.question_id, json!({"answers": values}))
        })
        .collect();
    json!({"answers": reply})
}

const ELICITATION_ACTION: &str = "_action";

/// An MCP elicitation as questions: first whether to accept, then one per
/// `requestedSchema` property in name order. Booleans and enums become
/// options, arrays multi-select options, and other fields free text. URL
/// elicitations show the URL with the accept question.
fn elicitation_questions(params: &Value) -> Vec<Question> {
    let mut message = params["message"].as_str().unwrap_or_default().to_owned();
    if let Some(url) = params["url"].as_str() {
        message = format!("{message}\n{url}");
    }
    let option = |label: &str| QuestionOption {
        label: label.to_owned(),
        description: None,
    };
    let mut questions = vec![Question {
        id: ELICITATION_ACTION.to_owned(),
        header: params["serverName"].as_str().map(str::to_owned),
        question: message,
        options: vec![option("Accept"), option("Decline")],
        multi_select: false,
        allow_free_text: Some(false),
    }];
    let properties = params["requestedSchema"]["properties"].as_object();
    for (name, schema) in properties.into_iter().flatten() {
        let choices = schema_choices(schema);
        let options: Vec<QuestionOption> = if schema["type"] == "boolean" {
            vec![option("true"), option("false")]
        } else {
            choices.iter().map(|(_, label)| option(label)).collect()
        };
        let title = schema["title"].as_str();
        questions.push(Question {
            id: name.clone(),
            header: title.map(str::to_owned),
            question: schema["description"]
                .as_str()
                .or(title)
                .unwrap_or(name)
                .to_owned(),
            allow_free_text: Some(options.is_empty()),
            options,
            multi_select: schema["type"] == "array",
        });
    }
    questions
}

/// `(value, label)` pairs of an elicitation enum field, single or multi-select.
fn schema_choices(schema: &Value) -> Vec<(String, String)> {
    let schema = if schema["type"] == "array" {
        &schema["items"]
    } else {
        schema
    };
    let titled = schema["oneOf"].as_array().or(schema["anyOf"].as_array());
    if let Some(options) = titled {
        return options
            .iter()
            .filter_map(|option| {
                let value = option["const"].as_str()?;
                let label = option["title"].as_str().unwrap_or(value);
                Some((value.to_owned(), label.to_owned()))
            })
            .collect();
    }
    let names = schema["enumNames"].as_array();
    schema["enum"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .filter_map(|(index, value)| {
            let value = value.as_str()?;
            let label = names
                .and_then(|names| names.get(index)?.as_str())
                .unwrap_or(value);
            Some((value.to_owned(), label.to_owned()))
        })
        .collect()
}

/// The elicitation result: `accept` with typed form content, `decline`, or
/// `cancel` when the turn ended unanswered. Empty fields are left out.
fn elicitation_reply(params: &Value, answers: Option<Vec<Answer>>) -> Value {
    let Some(answers) = answers else {
        return json!({"action": "cancel"});
    };
    let accepted = answers.iter().any(|answer| {
        answer.question_id == ELICITATION_ACTION && answer.selected.iter().any(|v| v == "Accept")
    });
    if !accepted {
        return json!({"action": "decline"});
    }
    let mut content = serde_json::Map::new();
    let properties = &params["requestedSchema"]["properties"];
    for answer in answers {
        let Some(schema) = properties.get(&answer.question_id) else {
            continue;
        };
        let choices = schema_choices(schema);
        let value_of = |label: &String| {
            choices
                .iter()
                .find(|(_, choice)| choice == label)
                .map_or_else(|| label.clone(), |(value, _)| value.clone())
        };
        let text = answer.text.filter(|text| !text.is_empty());
        let first = answer.selected.first().map(value_of).or(text.clone());
        let value = match schema["type"].as_str() {
            Some("boolean") => first.map(|value| json!(value == "true")),
            Some("integer") => first
                .and_then(|value| value.trim().parse::<i64>().ok())
                .map(Value::from),
            Some("number") => first
                .and_then(|value| value.trim().parse::<f64>().ok())
                .map(Value::from),
            Some("array") => Some(json!(answer
                .selected
                .iter()
                .map(value_of)
                .collect::<Vec<_>>())),
            _ => first.map(Value::from),
        };
        if let Some(value) = value {
            content.insert(answer.question_id, value);
        }
    }
    if params["mode"] == "url" {
        json!({"action": "accept"})
    } else {
        json!({"action": "accept", "content": content})
    }
}

/// Asks the user the harness's questions, records the answers and returns
/// `reply`'s shape of them to the harness. When the turn ends first the reply
/// is built from no answers.
#[allow(clippy::too_many_arguments)]
async fn bridge_user_input(
    log: Arc<AgentLog>,
    thread: Arc<LoadedThread>,
    client: RunnerClient,
    harness_id: String,
    runner_request: String,
    turn_id: TurnId,
    questions: Vec<Question>,
    reply: Reply,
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
    let _ = client
        .harness_answer(harness_id, &runner_request, reply(answers))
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
