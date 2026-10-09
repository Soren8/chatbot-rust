use std::{collections::{HashMap, VecDeque}, sync::Arc};

use chatbot_agent::{
    history::{ContextManager, HistoryEntry},
    registry::{RegistrationSource, ToolHandler, ToolRegistry},
    sink::EventSink,
};
use chatbot_core::{
    agent_log::{AgentLog, ThreadId, TurnId},
    agent_thread::{EventBody, UserInput},
};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use super::{
    harness::{HarnessTarget, TurnBackend},
    hub::LoadedThread,
    provider::ResolvedProvider,
    runner_tools::RunnerWorkspace,
    sink::ThreadEventSink,
    snapshots::{self, UndoOutcome},
};

#[derive(Clone)]
pub struct ThreadActor {
    tx: mpsc::Sender<Command>,
}

enum Command {
    Start {
        turn_id: TurnId,
        input: Vec<UserInput>,
        backend: TurnBackend,
        steer_if_active: bool,
        queued: oneshot::Sender<(TurnId, bool)>,
    },
    Steer {
        turn_id: TurnId,
        input: Vec<UserInput>,
        result: oneshot::Sender<bool>,
    },
    Interrupt {
        turn_id: TurnId,
        result: oneshot::Sender<bool>,
    },
    Compact {
        provider: ResolvedProvider,
        workspace: Option<RunnerWorkspace>,
        result: oneshot::Sender<bool>,
    },
    Undo {
        turn_id: TurnId,
        workspace: RunnerWorkspace,
        expected_paths: Option<Vec<String>>,
        result: oneshot::Sender<UndoOutcome>,
    },
    Shutdown,
}

impl ThreadActor {
    pub fn start(
        log: Arc<AgentLog>,
        thread: Arc<LoadedThread>,
        initial: ThreadReplay,
    ) -> Self {
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(run(log, thread, initial, rx));
        Self { tx }
    }

    pub async fn start_or_queue(
        &self,
        input: Vec<UserInput>,
        backend: TurnBackend,
        steer_if_active: bool,
    ) -> Option<(TurnId, bool)> {
        let (tx, rx) = oneshot::channel();
        let turn_id = TurnId::new();
        self.tx
            .send(Command::Start {
                turn_id,
                input,
                backend,
                steer_if_active,
                queued: tx,
            })
            .await
            .ok()?;
        rx.await.ok()
    }

    pub async fn steer(&self, turn_id: TurnId, input: Vec<UserInput>) -> bool {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Steer {
                turn_id,
                input,
                result: tx,
            })
            .await
            .is_ok()
            && rx.await.unwrap_or(false)
    }

    pub async fn interrupt(&self, turn_id: TurnId) -> bool {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Interrupt {
                turn_id,
                result: tx,
            })
            .await
            .is_ok()
            && rx.await.unwrap_or(false)
    }

    pub async fn compact(&self, provider: ResolvedProvider, workspace: Option<RunnerWorkspace>) -> bool {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Compact {
                provider,
                workspace,
                result: tx,
            })
            .await
            .is_ok()
            && rx.await.unwrap_or(false)
    }
    pub async fn undo(
        &self,
        turn_id: TurnId,
        workspace: RunnerWorkspace,
        expected_paths: Option<Vec<String>>,
    ) -> UndoOutcome {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(Command::Undo {
                turn_id,
                workspace,
                expected_paths,
                result: tx,
            })
            .await
            .is_err()
        {
            return UndoOutcome::Unavailable;
        }
        rx.await.unwrap_or(UndoOutcome::Unavailable)
    }

    pub async fn shutdown(&self) {
        let _ = self.tx.send(Command::Shutdown).await;
    }
}

enum Completion {
    Turn(oneshot::Receiver<(ContextManager, chatbot_agent::turn::TurnOutcome)>),
    Compact(oneshot::Receiver<(ContextManager, bool)>),
    Harness(oneshot::Receiver<Option<String>>),
    RemoteOpenCode(oneshot::Receiver<Option<String>>),
}

enum Finished {
    History(ContextManager),
    Harness(Option<String>),
    RemoteOpenCode(Option<String>),
}

/// The running turn. Harness turns have no input queue because the external
/// harness cannot accept steering mid-turn.
struct ActiveRun {
    turn_id: TurnId,
    cancel: CancellationToken,
    queue: Option<chatbot_agent::turn::TurnInputQueue>,
}

/// Thread state rebuilt from the log when the actor starts.
pub struct ThreadReplay {
    pub history: Vec<HistoryEntry>,
    pub next_ordinal: u32,
    pub harness_session: Option<String>,
    pub snapshot_not_restorable: HashMap<TurnId, Vec<String>>,
}

fn start_remote_opencode_run(
    active: &mut Option<ActiveRun>,
    completion: &mut Option<Completion>,
    turn_id: TurnId,
    ordinal: u32,
    input: Vec<UserInput>,
    connection_id: uuid::Uuid,
    remote: Arc<crate::opencode_remote::RemoteOpenCode>,
    session: Option<String>,
    log: &Arc<AgentLog>,
    thread: &Arc<LoadedThread>,
) {
    let cancel = CancellationToken::new();
    let (done_tx, done_rx) = oneshot::channel();
    let run = super::harness::run_remote_opencode_turn(
        log.clone(), thread.clone(), connection_id, remote, turn_id, ordinal, input, session, cancel.clone(),
    );
    tokio::spawn(async move { let _ = done_tx.send(run.await); });
    *active = Some(ActiveRun { turn_id, cancel, queue: None });
    *completion = Some(Completion::RemoteOpenCode(done_rx));
}

fn start_harness_run(
    active: &mut Option<ActiveRun>,
    completion: &mut Option<Completion>,
    turn_id: TurnId,
    ordinal: u32,
    input: Vec<UserInput>,
    target: HarnessTarget,
    session: Option<String>,
    log: &Arc<AgentLog>,
    thread: &Arc<LoadedThread>,
) {
    let cancel = CancellationToken::new();
    let (done_tx, done_rx) = oneshot::channel();
    let run = super::harness::run_harness_turn(
        log.clone(),
        thread.clone(),
        target,
        turn_id,
        ordinal,
        input,
        session,
        cancel.clone(),
    );
    tokio::spawn(async move {
        let _ = done_tx.send(run.await);
    });
    *active = Some(ActiveRun {
        turn_id,
        cancel,
        queue: None,
    });
    *completion = Some(Completion::Harness(done_rx));
}

fn start_run(
    history: &mut ContextManager,
    active: &mut Option<ActiveRun>,
    completion: &mut Option<Completion>,
    turn_id: TurnId,
    ordinal: u32,
    input: Vec<UserInput>,
    provider: ResolvedProvider,
    workspace: Option<super::runner_tools::RunnerWorkspace>,
    collab: Option<super::subagents::CollabContext>,
    review: bool,
    memories: Option<String>,
    search_backend: Option<Arc<dyn chatbot_agent::builtin::SearchBackend>>,
    log: &Arc<AgentLog>,
    thread: &Arc<LoadedThread>,
) {
    let cancel = CancellationToken::new();
    let thread_sink: Arc<dyn EventSink> = Arc::new(ThreadEventSink {
        log: Arc::clone(log),
        thread: Arc::clone(thread),
        now_ms: Arc::new(now_ms),
    });
    let review_sink = review.then(|| Arc::new(super::review::ReviewSink::new(thread_sink.clone())));
    let sink: Arc<dyn EventSink> = match &review_sink {
        Some(review_sink) => review_sink.clone(),
        None => thread_sink,
    };
    let context_workspace = workspace.clone();
    let tools = ToolRegistry::new();
    // Reviews run without collaboration tools (agent-loop.md §1).
    let mut handlers: Vec<Arc<dyn ToolHandler>> = if review {
        Vec::new()
    } else {
        vec![
            Arc::new(chatbot_agent::builtin::UpdatePlanTool::new()),
            Arc::new(chatbot_agent::builtin::RequestUserInputTool::new(
                thread.requests.clone(),
                std::time::Duration::from_secs(30 * 60),
            )),
        ]
    };
    if let Some(collab) = collab.filter(|_| !review) {
        handlers.extend(super::subagents::handlers(collab));
    }
    if let Some(backend) = search_backend {
        if !review {
            handlers.push(Arc::new(chatbot_agent::builtin::WebSearchTool::new(backend)));
        }
    }
    if let Some(workspace) = workspace {
        handlers.extend(super::runner_tools::handlers(
            workspace,
            thread.requests.clone(),
        ));
    }
    tools.register(RegistrationSource::Builtin, handlers);
    let mut deps = chatbot_agent::turn::TurnDeps {
        client: provider.client.clone(),
        tools: Arc::new(tools),
        sink: sink.clone(),
        now_ms: Arc::new(now_ms),
        stop: None,
    };
    let mut cfg = chatbot_agent::turn::TurnConfig::new(
        turn_id,
        provider.wire.model.clone(),
        "You are a helpful assistant.",
        provider.wire.clone(),
        provider.caps.clone(),
    );
    cfg.ordinal = ordinal;
    cfg.parallel_tool_calls = provider.parallel_tool_calls;
    cfg.compaction_limit = provider.compaction_limit;
    cfg.max_output_tokens = provider.max_output_tokens;
    cfg.reasoning_effort = provider.reasoning_effort.clone();
    let input_queue = chatbot_agent::turn::TurnInputQueue::default();
    let actor_queue = input_queue.clone();
    let cancel_run = cancel.clone();
    let hook_sink = sink.clone();
    let hook_cancel = cancel.clone();
    if !review {
        if let Some(workspace) = context_workspace.clone().filter(|workspace| workspace.trusted) {
            let sink = hook_sink.clone();
            let cancel = hook_cancel.clone();
            deps.stop = Some(Arc::new(move |message| {
                let workspace = workspace.clone();
                let sink = sink.clone();
                let cancel = cancel.clone();
                Box::pin(async move {
                    super::runner_tools::stop_hook(&workspace, message, turn_id, &sink, &cancel).await
                })
            }));
        }
    }
    let (done_tx, done_rx) = oneshot::channel();
    let mut history = std::mem::take(history);
    let snapshot_log = Arc::clone(log);
    let snapshot_thread = Arc::clone(thread);
    tokio::spawn(async move {
        if let Some(memories) = memories.filter(|text| !text.is_empty()) {
            cfg.context.push(super::runner_tools::context_message(
                format!("<user_memories>\n{memories}\n</user_memories>"),
                chatbot_agent::model::Role::Developer,
            ));
        }
        if let Some(workspace) = &context_workspace {
            cfg.context.extend(super::runner_tools::context_items(workspace, &input).await);
            let already_started = history.entries().iter().any(|entry| {
                matches!(
                    &entry.item,
                    chatbot_agent::model::ResponseItem::Message { content, .. }
                        if content.iter().any(|item| matches!(item, chatbot_agent::model::ContentItem::InputText(text) if text == "[session start hook completed]"))
                )
            });
            if !review && !already_started {
                if let Ok(items) = super::runner_tools::turn_hooks(workspace, "SessionStart", &input, turn_id, &hook_sink, &hook_cancel).await {
                    cfg.context.extend(items);
                    cfg.context.push(super::runner_tools::context_message("[session start hook completed]".into(), chatbot_agent::model::Role::Developer));
                }
            }
            if !review {
                match super::runner_tools::turn_hooks(workspace, "UserPromptSubmit", &input, turn_id, &hook_sink, &hook_cancel).await {
                    Ok(items) => cfg.context.extend(items),
                    Err(reason) => {
                        let now = now_ms();
                        let summary = chatbot_core::agent_thread::TurnSummary {
                            id: turn_id,
                            ordinal,
                            status: chatbot_core::agent_thread::TurnStatus::Completed,
                            started_at_ms: now,
                            completed_at_ms: Some(now),
                            usage: Default::default(),
                            model: provider.wire.model.clone(),
                        };
                        let _ = hook_sink.emit(turn_id, vec![
                            EventBody::TurnStarted { turn: chatbot_core::agent_thread::TurnSummary {
                                status: chatbot_core::agent_thread::TurnStatus::InProgress,
                                completed_at_ms: None,
                                ..summary.clone()
                            }},
                            EventBody::ItemCompleted { item: chatbot_core::agent_thread::ThreadItem::UserMessage {
                                id: chatbot_core::agent_thread::ItemId(format!("{turn_id}:prompt-hook-block")),
                                content: input.clone(),
                                kind: chatbot_core::agent_thread::UserMessageKind::Initial,
                            }},
                            EventBody::ItemCompleted {
                                item: chatbot_core::agent_thread::ThreadItem::Notice {
                                    id: chatbot_core::agent_thread::ItemId(format!("{turn_id}:prompt-hook-reason")),
                                    level: chatbot_core::agent_thread::NoticeLevel::Warning,
                                    text: reason,
                                },
                            },
                            EventBody::TurnCompleted { turn: summary },
                        ]).await;
                        let _ = done_tx.send((history, chatbot_agent::turn::TurnOutcome {
                            status: chatbot_core::agent_thread::TurnStatus::Completed,
                            usage: Default::default(),
                            last_agent_message: None,
                        }));
                        return;
                    }
                }
            }
            let start = if review {
                None
            } else {
                snapshots::take_turn_snapshot(workspace, cfg.turn_id).await
            };
            if let Some((start, not_restorable)) = start {
                if !not_restorable.is_empty() {
                    if let Err(error) = snapshot_thread.emit_many(
                        snapshot_log.clone(),
                        Some(cfg.turn_id),
                        chatbot_core::agent_thread::EventOrigin::Native,
                        vec![EventBody::SnapshotTaken { not_restorable: not_restorable.clone() }],
                        now_ms(),
                    ).await {
                        tracing::warn!(%error, "recording snapshot metadata failed");
                    }
                }
                deps.sink = Arc::new(snapshots::TurnDiffSink {
                    inner: deps.sink.clone(),
                    workspace: workspace.clone(),
                    start,
                });
            }
        }
        let mut child = ContextManager::new();
        let result = chatbot_agent::turn::run_turn(
            &cfg,
            &deps,
            if review { &mut child } else { &mut history },
            input,
            &input_queue,
            cancel_run,
        )
        .await;
        if let Some(entry) = review_sink.and_then(|sink| sink.take_result()) {
            history.record([entry]);
        }
        let _ = done_tx.send((history, result));
    });
    *active = Some(ActiveRun {
        turn_id,
        cancel,
        queue: (!review).then_some(actor_queue),
    });
    *completion = Some(Completion::Turn(done_rx));
}

async fn run(
    log: Arc<AgentLog>,
    thread: Arc<LoadedThread>,
    replay: ThreadReplay,
    mut rx: mpsc::Receiver<Command>,
) {
    let mut history = ContextManager::from_items(replay.history);
    let mut next_ordinal = replay.next_ordinal;
    let mut harness_session = replay.harness_session;
    let mut pending = VecDeque::new();
    let mut active: Option<ActiveRun> = None;
    let mut completion: Option<Completion> = None;
    let mut shutting_down = false;
    loop {
        if active.is_none() && completion.is_none() {
            if let Some((turn_id, input, backend)) = pending.pop_front() {
                match backend {
                    TurnBackend::Native(provider, workspace, memories, collab, search_backend) => start_run(
                        &mut history,
                        &mut active,
                        &mut completion,
                        turn_id,
                        next_ordinal,
                        input,
                        provider,
                        workspace,
                        collab,
                        false,
                        memories,
                        search_backend,
                        &log,
                        &thread,
                    ),
                    TurnBackend::Review(provider, workspace) => start_run(
                        &mut history,
                        &mut active,
                        &mut completion,
                        turn_id,
                        next_ordinal,
                        input,
                        provider,
                        Some(workspace),
                        None,
                        true,
                        None,
                        None,
                        &log,
                        &thread,
                    ),
                    TurnBackend::RemoteOpenCode { connection_id, remote } => {
                        start_remote_opencode_run(
                            &mut active,
                            &mut completion,
                            turn_id,
                            next_ordinal,
                            input,
                            connection_id,
                            remote,
                            harness_session.clone(),
                            &log,
                            &thread,
                        );
                    }
                    TurnBackend::Harness(target) => start_harness_run(
                        &mut active,
                        &mut completion,
                        turn_id,
                        next_ordinal,
                        input,
                        target,
                        harness_session.clone(),
                        &log,
                        &thread,
                    ),
                }
                next_ordinal += 1;
            }
        }
        if shutting_down && active.is_none() && completion.is_none() {
            break;
        }
        tokio::select! {
            command = rx.recv(), if !shutting_down => match command {
                Some(Command::Start { turn_id, input, backend, steer_if_active, queued }) => {
                    let steer_queue = active
                        .as_ref()
                        .and_then(|run| run.queue.as_ref())
                        .filter(|_| steer_if_active && pending.is_empty());
                    let is_queued = active.is_some() || completion.is_some() || !pending.is_empty();
                    if let Some(queue) = steer_queue {
                        queue.push(input);
                    } else {
                        pending.push_back((turn_id, input, backend));
                    }
                    let _ = queued.send((turn_id, is_queued));
                }
                Some(Command::Steer { turn_id, input, result }) => {
                    let queue = active
                        .as_ref()
                        .filter(|run| run.turn_id == turn_id)
                        .and_then(|run| run.queue.as_ref());
                    let accepted = queue.is_some();
                    if let Some(queue) = queue {
                        queue.push(input);
                    }
                    let _ = result.send(accepted);
                }
                Some(Command::Interrupt { turn_id, result }) => {
                    let run = active.as_ref().filter(|run| run.turn_id == turn_id);
                    let matched = run.is_some();
                    if let Some(run) = run {
                        run.cancel.cancel();
                    }
                    let _ = result.send(matched);
                }
                Some(Command::Compact { provider, workspace, result }) => {
                    if active.is_some() || completion.is_some() || !pending.is_empty() {
                        let _ = result.send(false);
                    } else {
                        let turn_id = TurnId::new();
                        let sink: Arc<dyn EventSink> = Arc::new(ThreadEventSink {
                            log: log.clone(),
                            thread: thread.clone(),
                            now_ms: Arc::new(now_ms),
                        });
                        let deps = chatbot_agent::turn::TurnDeps {
                            client: provider.client,
                            tools: Arc::new(ToolRegistry::new()),
                            sink: sink.clone(),
                            now_ms: Arc::new(now_ms),
                            stop: None,
                        };
                        let mut cfg = chatbot_agent::turn::TurnConfig::new(
                            turn_id,
                            provider.wire.model.clone(),
                            "You are a helpful assistant.",
                            provider.wire,
                            provider.caps,
                        );
                        cfg.ordinal = next_ordinal;
                        next_ordinal += 1;
                        cfg.reasoning_effort = provider.reasoning_effort;
                        cfg.max_output_tokens = provider.max_output_tokens;
                        cfg.compaction_limit = provider.compaction_limit;
                        cfg.parallel_tool_calls = provider.parallel_tool_calls;
                        let cancel = CancellationToken::new();
                        let compact_cancel = cancel.clone();
                        let (done_tx, done_rx) = oneshot::channel();
                        let mut compact_history = std::mem::take(&mut history);
                        if let Some(workspace) = workspace.filter(|workspace| workspace.trusted) {
                            let hook_sink = sink.clone();
                            let hook_cancel = compact_cancel.clone();
                            let hook_workspace = workspace.clone();
                            tokio::spawn(async move {
                                let allowed = super::runner_tools::compact_hooks(&hook_workspace, "PreCompact", turn_id, &hook_sink, &hook_cancel).await;
                                if !allowed {
                                    let _ = done_tx.send((compact_history, false));
                                    return;
                                }
                                let result = chatbot_agent::compact::compact(
                                    &cfg,
                                    &deps,
                                    &mut compact_history,
                                    chatbot_core::agent_thread::ItemId(format!("{}:compaction", cfg.turn_id)),
                                    &hook_cancel,
                                ).await.is_ok();
                                if result {
                                    let _ = super::runner_tools::compact_hooks(&hook_workspace, "PostCompact", turn_id, &hook_sink, &hook_cancel).await;
                                }
                                let _ = done_tx.send((compact_history, result));
                            });
                        } else {
                            tokio::spawn(async move {
                                let result = chatbot_agent::compact::compact(
                                    &cfg,
                                    &deps,
                                    &mut compact_history,
                                    chatbot_core::agent_thread::ItemId(format!("{}:compaction", cfg.turn_id)),
                                    &compact_cancel,
                                ).await.is_ok();
                                let _ = done_tx.send((compact_history, result));
                            });
                        }
                        active = Some(ActiveRun {
                            turn_id,
                            cancel,
                            queue: Some(chatbot_agent::turn::TurnInputQueue::default()),
                        });
                        completion = Some(Completion::Compact(done_rx));
                        let _ = result.send(true);
                    }
                }
                Some(Command::Undo { turn_id, workspace, expected_paths, result }) => {
                    if active.is_some() || completion.is_some() || !pending.is_empty() {
                        let _ = result.send(UndoOutcome::Busy);
                    } else {
                        let not_restorable = read_history(&log, &thread.owner, thread.id, &thread.run_key)
                            .ok()
                            .and_then(|replay| replay.snapshot_not_restorable.get(&turn_id).cloned())
                            .unwrap_or_default();
                        let outcome = snapshots::undo(
                            &workspace,
                            turn_id,
                            expected_paths,
                            &not_restorable,
                        )
                        .await;
                        if let UndoOutcome::Restored { restored, deleted, .. } = &outcome {
                            record_undo(&log, &thread, &mut history, turn_id, restored, deleted).await;
                        }
                        let _ = result.send(outcome);
                    }
                }
                Some(Command::Shutdown) | None => {
                    shutting_down = true;
                    pending.clear();
                    if let Some(run) = &active { run.cancel.cancel(); }
                }
            },
            result = async {
                match completion.as_mut().expect("completion is set") {
                    Completion::Turn(receiver) => receiver.await.map(|(history, _)| Finished::History(history)),
                    Completion::Compact(receiver) => receiver.await.map(|(history, _)| Finished::History(history)),
                    Completion::Harness(receiver) => receiver.await.map(Finished::Harness),
                    Completion::RemoteOpenCode(receiver) => receiver.await.map(Finished::RemoteOpenCode),
                }
            }, if completion.is_some() => {
                match result {
                    Ok(Finished::History(next_history)) => history = next_history,
                    Ok(Finished::Harness(session)) => harness_session = session,
                    Ok(Finished::RemoteOpenCode(session)) => harness_session = session,
                    Err(_) => {}
                }
                completion = None;
                active = None;
            }
        }
    }
}

/// Shows the undo in the thread and tells the model on its next request.
async fn record_undo(
    log: &Arc<AgentLog>,
    thread: &Arc<LoadedThread>,
    history: &mut ContextManager,
    turn_id: TurnId,
    restored: &[String],
    deleted: &[String],
) {
    let mut text = format!("The workspace was reverted to its state before turn {turn_id}.");
    if !restored.is_empty() {
        text.push_str(&format!(" Restored: {}.", restored.join(", ")));
    }
    if !deleted.is_empty() {
        text.push_str(&format!(" Deleted: {}.", deleted.join(", ")));
    }
    let entry = HistoryEntry {
        item: chatbot_agent::model::ResponseItem::Message {
            id: None,
            role: chatbot_agent::model::Role::Developer,
            content: vec![chatbot_agent::model::ContentItem::InputText(text.clone())],
            phase: None,
        },
        provider: None,
    };
    let Ok(item) = serde_json::to_value(&entry.item) else {
        return;
    };
    let events = vec![
        EventBody::ItemCompleted {
            item: chatbot_core::agent_thread::ThreadItem::Notice {
                id: chatbot_core::agent_thread::ItemId(format!("{turn_id}:undo:{}", now_ms())),
                level: chatbot_core::agent_thread::NoticeLevel::Info,
                text,
            },
        },
        EventBody::HistoryAppend {
            items: vec![chatbot_core::agent_thread::HistoryRecord {
                item,
                provider: None,
            }],
        },
    ];
    if let Err(error) = thread
        .emit_many(
            log.clone(),
            None,
            chatbot_core::agent_thread::EventOrigin::Native,
            events,
            now_ms(),
        )
        .await
    {
        tracing::warn!(%error, "recording the undo failed");
        return;
    }
    history.record([entry]);
}

pub fn read_history(
    log: &AgentLog,
    owner: &str,
    id: ThreadId,
    run_key: &chatbot_core::agent_log::RunKey,
) -> Result<ThreadReplay, chatbot_core::agent_log::LogError> {
    let records = log.read(owner, id, run_key, 0, usize::MAX)?;
    let mut history = Vec::new();
    let mut next_ordinal = 0;
    let mut harness_session = None;
    let mut snapshot_not_restorable = std::collections::HashMap::new();
    for record in records {
        let event = chatbot_core::agent_thread::decode(id, &record)
            .map_err(|_| chatbot_core::agent_log::LogError::Corrupt)?;
        match event.body {
            EventBody::HistoryAppend { items } => {
                for item in items {
                    history.push(
                        super::sink::decode_history_record(item)
                            .map_err(|_| chatbot_core::agent_log::LogError::Corrupt)?,
                    );
                }
            }
            EventBody::HistoryReplace { items, .. } => {
                history = items
                    .into_iter()
                    .map(|item| {
                        super::sink::decode_history_record(item)
                            .map_err(|_| chatbot_core::agent_log::LogError::Corrupt)
                    })
                    .collect::<Result<_, _>>()?
            }
            EventBody::TurnStarted { turn } => next_ordinal = next_ordinal.max(turn.ordinal + 1),
            EventBody::HarnessSession { session, .. } => harness_session = Some(session),
            EventBody::SnapshotTaken { not_restorable } => {
                if let Some(turn_id) = event.turn_id {
                    snapshot_not_restorable.insert(turn_id, not_restorable);
                }
            }
            _ => {}
        }
    }
    Ok(ThreadReplay {
        history,
        next_ordinal,
        harness_session,
        snapshot_not_restorable,
    })
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
