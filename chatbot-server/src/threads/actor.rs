use std::{collections::VecDeque, sync::Arc};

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

use super::{hub::LoadedThread, provider::ResolvedProvider, sink::ThreadEventSink};

#[derive(Clone)]
pub struct ThreadActor {
    tx: mpsc::Sender<Command>,
}

enum Command {
    Start {
        turn_id: TurnId,
        input: Vec<UserInput>,
        provider: ResolvedProvider,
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
        result: oneshot::Sender<bool>,
    },
    Shutdown,
}

impl ThreadActor {
    pub fn start(
        log: Arc<AgentLog>,
        thread: Arc<LoadedThread>,
        initial_history: Vec<HistoryEntry>,
        next_ordinal: u32,
    ) -> Self {
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(run(log, thread, initial_history, next_ordinal, rx));
        Self { tx }
    }

    pub async fn start_or_queue(
        &self,
        input: Vec<UserInput>,
        provider: ResolvedProvider,
        steer_if_active: bool,
    ) -> Option<(TurnId, bool)> {
        let (tx, rx) = oneshot::channel();
        let turn_id = TurnId::new();
        self.tx
            .send(Command::Start {
                turn_id,
                input,
                provider,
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

    pub async fn compact(&self, provider: ResolvedProvider) -> bool {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Compact {
                provider,
                result: tx,
            })
            .await
            .is_ok()
            && rx.await.unwrap_or(false)
    }
    pub async fn shutdown(&self) {
        let _ = self.tx.send(Command::Shutdown).await;
    }
}

enum Completion {
    Turn(oneshot::Receiver<(ContextManager, chatbot_agent::turn::TurnOutcome)>),
    Compact(oneshot::Receiver<(ContextManager, bool)>),
}

fn start_run(
    history: &mut ContextManager,
    active: &mut Option<(
        TurnId,
        CancellationToken,
        chatbot_agent::turn::TurnInputQueue,
    )>,
    completion: &mut Option<Completion>,
    turn_id: TurnId,
    ordinal: u32,
    input: Vec<UserInput>,
    provider: ResolvedProvider,
    log: &Arc<AgentLog>,
    thread: &Arc<LoadedThread>,
) {
    let cancel = CancellationToken::new();
    let sink: Arc<dyn EventSink> = Arc::new(ThreadEventSink {
        log: log.clone(),
        thread: thread.clone(),
        now_ms: Arc::new(now_ms),
    });
    let tools = ToolRegistry::new();
    let handlers: Vec<Arc<dyn ToolHandler>> = vec![
        Arc::new(chatbot_agent::builtin::UpdatePlanTool::new()),
        Arc::new(chatbot_agent::builtin::RequestUserInputTool::new(
            thread.requests.clone(),
            std::time::Duration::from_secs(30 * 60),
        )),
    ];
    tools.register(RegistrationSource::Builtin, handlers);
    let deps = chatbot_agent::turn::TurnDeps {
        client: provider.client.clone(),
        tools: Arc::new(tools),
        sink,
        now_ms: Arc::new(now_ms),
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
    let (done_tx, done_rx) = oneshot::channel();
    let mut history = std::mem::take(history);
    tokio::spawn(async move {
        let result = chatbot_agent::turn::run_turn(
            &cfg,
            &deps,
            &mut history,
            input,
            &input_queue,
            cancel_run,
        )
        .await;
        let _ = done_tx.send((history, result));
    });
    *active = Some((turn_id, cancel, actor_queue));
    *completion = Some(Completion::Turn(done_rx));
}

async fn run(
    log: Arc<AgentLog>,
    thread: Arc<LoadedThread>,
    history: Vec<HistoryEntry>,
    mut next_ordinal: u32,
    mut rx: mpsc::Receiver<Command>,
) {
    let mut history = ContextManager::from_items(history);
    let mut pending = VecDeque::new();
    let mut active: Option<(
        TurnId,
        CancellationToken,
        chatbot_agent::turn::TurnInputQueue,
    )> = None;
    let mut completion: Option<Completion> = None;
    let mut shutting_down = false;
    loop {
        if active.is_none() && completion.is_none() {
            if let Some((turn_id, input, provider)) = pending.pop_front() {
                start_run(
                    &mut history,
                    &mut active,
                    &mut completion,
                    turn_id,
                    next_ordinal,
                    input,
                    provider,
                    &log,
                    &thread,
                );
                next_ordinal += 1;
            }
        }
        if shutting_down && active.is_none() && completion.is_none() {
            break;
        }
        tokio::select! {
            command = rx.recv(), if !shutting_down => match command {
                Some(Command::Start { turn_id, input, provider, steer_if_active, queued }) => {
                    let steer_active = steer_if_active && active.is_some() && pending.is_empty();
                    let is_queued = active.is_some() || completion.is_some() || !pending.is_empty();
                    if steer_active {
                        if let Some((_, _, queue)) = active.as_ref() {
                            queue.push(input);
                        }
                    } else {
                        pending.push_back((turn_id, input, provider));
                    }
                    let _ = queued.send((turn_id, is_queued));
                }
                Some(Command::Steer { turn_id, input, result }) => {
                    let accepted = active.as_ref().is_some_and(|(id, _, _)| *id == turn_id);
                    if let Some((_, _, queue)) = active.as_ref().filter(|(id, _, _)| *id == turn_id) {
                        queue.push(input);
                    }
                    let _ = result.send(accepted);
                }
                Some(Command::Interrupt { turn_id, result }) => {
                    let matched = active.as_ref().is_some_and(|(id, _, _)| *id == turn_id);
                    if let Some((_, cancel, _)) = active.as_ref().filter(|(id, _, _)| *id == turn_id) {
                        cancel.cancel();
                    }
                    let _ = result.send(matched);
                }
                Some(Command::Compact { provider, result }) => {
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
                            sink,
                            now_ms: Arc::new(now_ms),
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
                        active = Some((turn_id, cancel, chatbot_agent::turn::TurnInputQueue::default()));
                        completion = Some(Completion::Compact(done_rx));
                        let _ = result.send(true);
                    }
                }
                Some(Command::Shutdown) | None => {
                    shutting_down = true;
                    pending.clear();
                    if let Some((_, cancel, _)) = &active { cancel.cancel(); }
                }
            },
            result = async {
                match completion.as_mut().expect("completion is set") {
                    Completion::Turn(receiver) => receiver.await.map(|(history, _)| (history, false)),
                    Completion::Compact(receiver) => receiver.await.map(|(history, success)| (history, success)),
                }
            }, if completion.is_some() => {
                if let Ok((next_history, _)) = result { history = next_history; }
                completion = None;
                active = None;
            }
        }
    }
}

pub fn read_history(
    log: &AgentLog,
    owner: &str,
    id: ThreadId,
    run_key: &chatbot_core::agent_log::RunKey,
) -> Result<(Vec<HistoryEntry>, u32), chatbot_core::agent_log::LogError> {
    let records = log.read(owner, id, run_key, 0, usize::MAX)?;
    let mut history = Vec::new();
    let mut next_ordinal = 0;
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
            _ => {}
        }
    }
    Ok((history, next_ordinal))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
