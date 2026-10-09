//! The turn loop (agent-loop.md §2–§3).

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};

use chatbot_core::{
    agent_log::TurnId,
    agent_thread::{
        EventBody, ItemId, MessagePhase as UiMessagePhase, ThreadItem, TokenUsage, TurnError,
        TurnStatus, TurnSummary, UserInput, UserMessageKind,
    },
};
use futures_util::{stream::FuturesOrdered, StreamExt};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

use crate::{
    client::{ModelClient, ModelError, ResponseStream},
    compact::{compact, CompactionError},
    history::{ContextManager, HistoryEntry, PromptCaps},
    model::{
        CallId, ContentItem, ImageRef, MessagePhase, Prompt, ResponseEvent, ResponseItem, Role,
        ToolOutputPayload, WireOptions,
    },
    sink::EventSink,
    tools::{ToolInvocation, ToolPayload, ToolResult, ToolRouter},
};
use futures_util::future::BoxFuture;

#[derive(Debug, Clone)]
pub struct TurnConfig {
    pub turn_id: TurnId,
    pub ordinal: u32,
    pub model: String,
    pub instructions: String,
    pub wire: WireOptions,
    pub caps: PromptCaps,
    pub parallel_tool_calls: bool,
    pub reasoning_effort: Option<String>,
    pub prompt_cache_key: Option<String>,
    pub max_output_tokens: Option<u32>,
    pub compaction_limit: Option<u64>,
    pub max_stream_retries: u32,
    pub retry_base_delay: Duration,
    pub retry_max_delay: Duration,
    pub max_steps: u32,
    /// Developer and user-instruction items (agent-loop.md §6.1 layers 2–4),
    /// recorded before the user message when history lacks an identical item.
    pub context: Vec<ResponseItem>,
}

impl TurnConfig {
    pub fn new(
        turn_id: TurnId,
        model: impl Into<String>,
        instructions: impl Into<String>,
        wire: WireOptions,
        caps: PromptCaps,
    ) -> Self {
        Self {
            turn_id,
            ordinal: 0,
            model: model.into(),
            instructions: instructions.into(),
            wire,
            caps,
            parallel_tool_calls: true,
            reasoning_effort: None,
            prompt_cache_key: None,
            max_output_tokens: None,
            compaction_limit: None,
            max_stream_retries: 5,
            retry_base_delay: Duration::from_secs(5),
            retry_max_delay: Duration::from_secs(60),
            max_steps: 200,
            context: Vec::new(),
        }
    }
}

#[derive(Clone, Default)]
pub struct TurnInputQueue(Arc<Mutex<VecDeque<Vec<UserInput>>>>);

impl TurnInputQueue {
    pub fn push(&self, input: Vec<UserInput>) {
        self.0
            .lock()
            .expect("turn input queue poisoned")
            .push_back(input);
    }

    pub fn drain(&self) -> Vec<Vec<UserInput>> {
        self.0
            .lock()
            .expect("turn input queue poisoned")
            .drain(..)
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.0.lock().expect("turn input queue poisoned").is_empty()
    }
}

pub struct TurnDeps {
    pub client: Arc<dyn ModelClient>,
    pub tools: Arc<dyn ToolRouter>,
    pub sink: Arc<dyn EventSink>,
    pub now_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub stop: Option<Arc<dyn Fn(String) -> BoxFuture<'static, Option<String>> + Send + Sync>>,
}

#[derive(Debug, Clone)]
pub struct TurnOutcome {
    pub status: TurnStatus,
    pub usage: TokenUsage,
    pub last_agent_message: Option<String>,
}

struct SamplingOutcome {
    needs_follow_up: bool,
}

type ToolFuture = futures_util::future::BoxFuture<'static, (CallId, bool, ToolResult)>;

struct IdState {
    next: u32,
    provider: HashMap<String, ItemId>,
    text_open: VecDeque<ItemId>,
    reasoning_open: VecDeque<ItemId>,
}

impl IdState {
    fn allocate(&mut self, cfg: &TurnConfig) -> ItemId {
        self.next += 1;
        ItemId(format!("{}:{}", cfg.turn_id, self.next))
    }

    fn mapped(&mut self, cfg: &TurnConfig, provider: &str) -> ItemId {
        if let Some(id) = self.provider.get(provider) {
            return id.clone();
        }
        let id = self.allocate(cfg);
        self.provider.insert(provider.to_owned(), id.clone());
        id
    }
}

async fn record(
    cfg: &TurnConfig,
    deps: &TurnDeps,
    history: &mut ContextManager,
    entries: Vec<HistoryEntry>,
    events: Vec<EventBody>,
) -> Result<(), ()> {
    if deps
        .sink
        .record(cfg.turn_id, entries.clone(), events)
        .await
        .is_err()
    {
        return Err(());
    }
    history.record(entries);
    Ok(())
}

async fn emit(cfg: &TurnConfig, deps: &TurnDeps, events: Vec<EventBody>) -> Result<(), ()> {
    deps.sink.emit(cfg.turn_id, events).await.map_err(|_| ())
}

fn user_item(
    input: Vec<UserInput>,
    id: ItemId,
    kind: UserMessageKind,
) -> (HistoryEntry, EventBody) {
    let content = input
        .into_iter()
        .map(|input| match input {
            UserInput::Text { text } => ContentItem::InputText(text),
            UserInput::Image { url } => ContentItem::InputImage(ImageRef { url, detail: None }),
            UserInput::FileMention { path } => ContentItem::InputText(format!("@{path}")),
        })
        .collect::<Vec<_>>();
    let item = ResponseItem::Message {
        id: Some(id.to_string()),
        role: Role::User,
        content: content.clone(),
        phase: None,
    };
    let ui = ThreadItem::UserMessage {
        id,
        content: content
            .iter()
            .filter_map(|part| match part {
                ContentItem::InputText(text) => Some(UserInput::Text { text: text.clone() }),
                ContentItem::InputImage(image) => Some(UserInput::Image {
                    url: image.url.clone(),
                }),
                ContentItem::OutputText(_) => None,
            })
            .collect(),
        kind,
    };
    (
        HistoryEntry {
            item,
            provider: None,
        },
        EventBody::ItemCompleted { item: ui },
    )
}

fn turn_summary(
    cfg: &TurnConfig,
    status: TurnStatus,
    started: u64,
    completed: Option<u64>,
    usage: TokenUsage,
) -> TurnSummary {
    TurnSummary {
        id: cfg.turn_id,
        ordinal: cfg.ordinal,
        status,
        started_at_ms: started,
        completed_at_ms: completed,
        usage,
        model: cfg.model.clone(),
    }
}

async fn finish(
    cfg: &TurnConfig,
    deps: &TurnDeps,
    started: u64,
    outcome: TurnOutcome,
    error: Option<TurnError>,
) -> TurnOutcome {
    if let Some(error) = error {
        let _ = emit(cfg, deps, vec![EventBody::Error { error }]).await;
    }
    let summary = turn_summary(
        cfg,
        outcome.status.clone(),
        started,
        Some((deps.now_ms)()),
        outcome.usage.clone(),
    );
    let _ = emit(cfg, deps, vec![EventBody::TurnCompleted { turn: summary }]).await;
    outcome
}

pub async fn run_turn(
    cfg: &TurnConfig,
    deps: &TurnDeps,
    history: &mut ContextManager,
    input: Vec<UserInput>,
    queue: &TurnInputQueue,
    cancel: CancellationToken,
) -> TurnOutcome {
    let started = (deps.now_ms)();
    let mut usage = TokenUsage::default();
    let mut last_agent_message = None;
    let mut ids = IdState {
        next: 0,
        provider: HashMap::new(),
        text_open: VecDeque::new(),
        reasoning_open: VecDeque::new(),
    };
    let started_event = EventBody::TurnStarted {
        turn: turn_summary(
            cfg,
            TurnStatus::InProgress,
            started,
            None,
            TokenUsage::default(),
        ),
    };
    if emit(cfg, deps, vec![started_event]).await.is_err() {
        return finish(
            cfg,
            deps,
            started,
            fail(
                TurnError::Internal {
                    reference: "event_sink".into(),
                },
                usage,
                last_agent_message,
            ),
            Some(TurnError::Internal {
                reference: "event_sink".into(),
            }),
        )
        .await;
    }
    if cfg
        .compaction_limit
        .is_some_and(|limit| history.estimated_tokens() >= limit)
    {
        match compact(cfg, deps, history, ids.allocate(cfg), &cancel).await {
            Ok(outcome) => usage.add(&outcome.usage),
            Err(CompactionError::Interrupted) => {
                return finish(
                    cfg,
                    deps,
                    started,
                    TurnOutcome {
                        status: TurnStatus::Interrupted,
                        usage,
                        last_agent_message,
                    },
                    None,
                )
                .await;
            }
            Err(CompactionError::Failed(error)) => {
                return finish(
                    cfg,
                    deps,
                    started,
                    fail(error.clone(), usage, last_agent_message),
                    Some(error),
                )
                .await;
            }
        }
    }
    let (entry, event) = user_item(input, ids.allocate(cfg), UserMessageKind::Initial);
    let mut entries: Vec<HistoryEntry> = cfg
        .context
        .iter()
        .filter(|item| !history.entries().iter().any(|entry| &entry.item == *item))
        .map(|item| HistoryEntry {
            item: item.clone(),
            provider: None,
        })
        .collect();
    entries.push(entry);
    if record(cfg, deps, history, entries, vec![event])
        .await
        .is_err()
    {
        return finish(
            cfg,
            deps,
            started,
            fail(
                TurnError::Internal {
                    reference: "event_sink".into(),
                },
                usage,
                last_agent_message,
            ),
            Some(TurnError::Internal {
                reference: "event_sink".into(),
            }),
        )
        .await;
    }

    let mut terminal_error = None;
    let mut final_status = TurnStatus::Completed;
    let mut step = 0;
    let mut compacted_this_step = false;
    let mut stop_continuations = 0;
    loop {
        if cancel.is_cancelled() {
            final_status = TurnStatus::Interrupted;
            break;
        }
        step += 1;
        if step > cfg.max_steps {
            terminal_error = Some(TurnError::Internal {
                reference: "step_limit".into(),
            });
            final_status = TurnStatus::Failed(terminal_error.clone().unwrap());
            break;
        }
        let pending = queue.drain();
        let mut input_failed = false;
        for input in pending {
            let (entry, event) = user_item(input, ids.allocate(cfg), UserMessageKind::Steer);
            if record(cfg, deps, history, vec![entry], vec![event])
                .await
                .is_err()
            {
                input_failed = true;
                break;
            }
        }
        if input_failed {
            terminal_error = Some(TurnError::Internal {
                reference: "event_sink".into(),
            });
            final_status = TurnStatus::Failed(terminal_error.clone().unwrap());
            break;
        }
        let prompt = Prompt {
            instructions: cfg.instructions.clone(),
            input: history.for_prompt(&cfg.caps),
            tools: deps.tools.specs(),
            parallel_tool_calls: cfg.parallel_tool_calls,
            reasoning_effort: cfg.reasoning_effort.clone(),
            prompt_cache_key: cfg.prompt_cache_key.clone(),
            max_output_tokens: cfg.max_output_tokens,
        };
        match run_sampling(
            cfg,
            deps,
            history,
            &prompt,
            &mut ids,
            &mut usage,
            &mut last_agent_message,
            cancel.clone(),
        )
        .await
        {
            Ok(result) => {
                if result.needs_follow_up {
                    compacted_this_step = false;
                    if cfg
                        .compaction_limit
                        .is_some_and(|limit| history.estimated_tokens() >= limit)
                    {
                        match compact(cfg, deps, history, ids.allocate(cfg), &cancel).await {
                            Ok(outcome) => {
                                usage.add(&outcome.usage);
                                compacted_this_step = true;
                            }
                            Err(CompactionError::Interrupted) => {
                                final_status = TurnStatus::Interrupted;
                                break;
                            }
                            Err(CompactionError::Failed(error)) => {
                                terminal_error = Some(error.clone());
                                final_status = TurnStatus::Failed(error);
                                break;
                            }
                        }
                    }
                    continue;
                }
                if !queue.is_empty() {
                    continue;
                }
                if stop_continuations < 3 {
                    if let (Some(callback), Some(message)) = (&deps.stop, last_agent_message.clone()) {
                        if let Some(reason) = callback(message).await {
                            let entry = HistoryEntry {
                                item: ResponseItem::Message {
                                    id: None,
                                    role: Role::User,
                                    content: vec![ContentItem::InputText(reason)],
                                    phase: None,
                                },
                                provider: None,
                            };
                            if record(cfg, deps, history, vec![entry], Vec::new()).await.is_err() {
                                terminal_error = Some(TurnError::Internal { reference: "event_sink".into() });
                                final_status = TurnStatus::Failed(terminal_error.clone().unwrap());
                                break;
                            }
                            stop_continuations += 1;
                            continue;
                        }
                    }
                }
                break;
            }
            Err(SamplingFailure::Failure(TurnError::ContextWindowExceeded))
                if !compacted_this_step =>
            {
                match compact(cfg, deps, history, ids.allocate(cfg), &cancel).await {
                    Ok(outcome) => usage.add(&outcome.usage),
                    Err(CompactionError::Interrupted) => {
                        final_status = TurnStatus::Interrupted;
                        break;
                    }
                    Err(CompactionError::Failed(error)) => {
                        final_status = TurnStatus::Failed(error.clone());
                        terminal_error = Some(error);
                        break;
                    }
                }
                compacted_this_step = true;
            }
            Err(SamplingFailure::Interrupted) => {
                final_status = TurnStatus::Interrupted;
                break;
            }
            Err(SamplingFailure::Failure(error)) => {
                final_status = TurnStatus::Failed(error.clone());
                terminal_error = Some(error);
                break;
            }
        }
    }
    finish(
        cfg,
        deps,
        started,
        if let Some(error) = terminal_error.clone() {
            fail(error, usage, last_agent_message)
        } else {
            TurnOutcome {
                status: final_status,
                usage,
                last_agent_message,
            }
        },
        terminal_error,
    )
    .await
}

pub(crate) enum SamplingFailure {
    Interrupted,
    Failure(TurnError),
}

async fn run_sampling(
    cfg: &TurnConfig,
    deps: &TurnDeps,
    history: &mut ContextManager,
    prompt: &Prompt,
    ids: &mut IdState,
    total_usage: &mut TokenUsage,
    last_agent_message: &mut Option<String>,
    cancel: CancellationToken,
) -> Result<SamplingOutcome, SamplingFailure> {
    let mut retries = 0;
    loop {
        if cancel.is_cancelled() {
            return Err(SamplingFailure::Interrupted);
        }
        let stream = tokio::select! {
            _ = cancel.cancelled() => return Err(SamplingFailure::Interrupted),
            result = deps.client.stream(prompt, &cfg.wire) => match result {
                Ok(stream) => stream,
                Err(ModelError::Retryable { message, retry_after }) => {
                    if retries >= cfg.max_stream_retries {
                        return Err(SamplingFailure::Failure(TurnError::ProviderUnavailable {
                            attempts: retries + 1,
                        }));
                    }
                    retries += 1;
                    if retry(cfg, deps, &message, retry_after, retries, &cancel)
                        .await
                        .is_err()
                    {
                        return Err(SamplingFailure::Interrupted);
                    }
                    continue;
                }
                Err(error) => return Err(map_error(error)),
            }
        };
        match try_sample(
            cfg,
            deps,
            history,
            stream,
            ids,
            total_usage,
            last_agent_message,
            cancel.clone(),
        )
        .await
        {
            Ok(outcome) => return Ok(outcome),
            Err(SampleError::Interrupted) => return Err(SamplingFailure::Interrupted),
            Err(SampleError::Retryable(message, delay)) => {
                if retries >= cfg.max_stream_retries {
                    return Err(SamplingFailure::Failure(TurnError::ProviderUnavailable {
                        attempts: retries + 1,
                    }));
                }
                retries += 1;
                if retry(cfg, deps, &message, delay, retries, &cancel)
                    .await
                    .is_err()
                {
                    return Err(SamplingFailure::Interrupted);
                }
            }
            Err(SampleError::Failure(error)) => return Err(SamplingFailure::Failure(error)),
        }
    }
}

pub(crate) async fn retry(
    cfg: &TurnConfig,
    deps: &TurnDeps,
    message: &str,
    retry_after: Option<Duration>,
    attempt: u32,
    cancel: &CancellationToken,
) -> Result<(), ()> {
    let base = cfg
        .retry_base_delay
        .as_millis()
        .saturating_mul(1u128 << (attempt.saturating_sub(1).min(30)));
    let delay = retry_after
        .unwrap_or_else(|| Duration::from_millis(base.min(cfg.retry_max_delay.as_millis()) as u64));
    let jitter = ((deps.now_ms)() % 21) as i64 - 10;
    let millis = delay.as_millis() as i128;
    let delay = Duration::from_millis((millis + millis * jitter as i128 / 100).max(0) as u64);
    emit(
        cfg,
        deps,
        vec![EventBody::StreamError {
            message: message.to_owned(),
            retrying_in_ms: Some(delay.as_millis() as u64),
            attempt,
        }],
    )
    .await?;
    tokio::select! { _ = cancel.cancelled() => Err(()), _ = sleep(delay) => Ok(()) }
}

pub(crate) fn map_error(error: ModelError) -> SamplingFailure {
    match error {
        ModelError::ContextWindowExceeded => {
            SamplingFailure::Failure(TurnError::ContextWindowExceeded)
        }
        ModelError::UsageLimit { resets_at_s, .. } => {
            SamplingFailure::Failure(TurnError::UsageLimit {
                resets_at_ms: resets_at_s.map(|s| s.saturating_mul(1000)),
            })
        }
        ModelError::Interrupted => SamplingFailure::Interrupted,
        ModelError::Retryable { .. } => {
            SamplingFailure::Failure(TurnError::ProviderUnavailable { attempts: 1 })
        }
        other => SamplingFailure::Failure(TurnError::Internal {
            reference: short_error(&other),
        }),
    }
}

fn short_error(error: &ModelError) -> String {
    let text = error.to_string();
    text.chars().take(160).collect()
}

enum SampleError {
    Interrupted,
    Retryable(String, Option<Duration>),
    Failure(TurnError),
}

struct Sampler<'a> {
    cfg: &'a TurnConfig,
    deps: &'a TurnDeps,
    history: &'a mut ContextManager,
    ids: &'a mut IdState,
    total_usage: &'a mut TokenUsage,
    last_agent_message: &'a mut Option<String>,
    in_flight: FuturesOrdered<ToolFuture>,
    call_kinds: Vec<(CallId, bool)>,
    needs_follow_up: bool,
    text: HashMap<ItemId, String>,
    cancel: CancellationToken,
}

fn fail(error: TurnError, usage: TokenUsage, last_agent_message: Option<String>) -> TurnOutcome {
    TurnOutcome {
        status: TurnStatus::Failed(error),
        usage,
        last_agent_message,
    }
}

fn sink_failed() -> SampleError {
    SampleError::Failure(TurnError::Internal {
        reference: "event_sink".into(),
    })
}

async fn try_sample(
    cfg: &TurnConfig,
    deps: &TurnDeps,
    history: &mut ContextManager,
    mut stream: ResponseStream,
    ids: &mut IdState,
    total_usage: &mut TokenUsage,
    last_agent_message: &mut Option<String>,
    cancel: CancellationToken,
) -> Result<SamplingOutcome, SampleError> {
    let mut sampler = Sampler {
        cfg,
        deps,
        history,
        ids,
        total_usage,
        last_agent_message,
        in_flight: FuturesOrdered::new(),
        call_kinds: Vec::new(),
        needs_follow_up: false,
        text: HashMap::new(),
        cancel: cancel.clone(),
    };
    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                let outputs = cancel_tools(&mut sampler.in_flight, &sampler.call_kinds).await;
                sampler.record_outputs(outputs).await?;
                return Err(SampleError::Interrupted);
            }
            maybe_tool = sampler.in_flight.next(), if !sampler.in_flight.is_empty() => {
                if let Some((call_id, custom, result)) = maybe_tool {
                    sampler.record_outputs(vec![(call_id, custom, result.output)]).await?;
                }
            }
            event = stream.next() => {
                match event {
                    None => {
                        let outputs = drain_tools(&mut sampler.in_flight).await;
                        sampler.record_outputs(outputs).await?;
                        return Err(SampleError::Retryable("stream closed before completion".into(), None));
                    }
                    Some(Err(ModelError::Retryable { message, retry_after })) => {
                        let outputs = drain_tools(&mut sampler.in_flight).await;
                        sampler.record_outputs(outputs).await?;
                        return Err(SampleError::Retryable(message, retry_after));
                    }
                    Some(Err(error)) => {
                        let outputs = cancel_tools(&mut sampler.in_flight, &sampler.call_kinds).await;
                        sampler.record_outputs(outputs).await?;
                        return Err(map_sample_error(error));
                    }
                    Some(Ok(event)) => if let Some(outcome) = sampler.handle_event(event).await? {
                        return Ok(outcome);
                    }
                }
            }
        }
    }
}

impl Sampler<'_> {
    async fn record_outputs(
        &mut self,
        outputs: Vec<(CallId, bool, ToolOutputPayload)>,
    ) -> Result<(), SampleError> {
        for (call_id, _, _) in &outputs {
            self.call_kinds.retain(|(pending, _)| pending != call_id);
        }
        record_outputs(self.cfg, self.deps, self.history, outputs).await
    }

    async fn handle_event(
        &mut self,
        event: ResponseEvent,
    ) -> Result<Option<SamplingOutcome>, SampleError> {
        match event {
            ResponseEvent::Created => {}
            ResponseEvent::OutputItemAdded(item) => match item {
                ResponseItem::Message {
                    id: Some(provider),
                    role: Role::Assistant,
                    ..
                } => {
                    let id = self.ids.mapped(self.cfg, &provider);
                    self.ids.text_open.push_back(id);
                }
                ResponseItem::Reasoning { id: provider, .. } => {
                    let id = self.ids.mapped(self.cfg, &provider);
                    self.ids.reasoning_open.push_back(id);
                }
                _ => {}
            },
            ResponseEvent::OutputTextDelta { item_id, delta } => {
                let id = self.ids.mapped(self.cfg, &item_id);
                if !self.ids.text_open.contains(&id) {
                    self.ids.text_open.push_back(id.clone());
                }
                self.text.entry(id.clone()).or_default().push_str(&delta);
                emit(
                    self.cfg,
                    self.deps,
                    vec![EventBody::AgentMessageDelta { item_id: id, delta }],
                )
                .await
                .map_err(|_| sink_failed())?;
            }
            ResponseEvent::ReasoningSummaryDelta {
                item_id,
                summary_index,
                delta,
            } => {
                let id = self.ids.mapped(self.cfg, &item_id);
                if !self.ids.reasoning_open.contains(&id) {
                    self.ids.reasoning_open.push_back(id.clone());
                }
                emit(
                    self.cfg,
                    self.deps,
                    vec![EventBody::ReasoningDelta {
                        item_id: id,
                        summary_index,
                        delta,
                    }],
                )
                .await
                .map_err(|_| sink_failed())?;
            }
            ResponseEvent::ReasoningContentDelta {
                item_id,
                content_index,
                delta,
            } => {
                let id = self.ids.mapped(self.cfg, &item_id);
                if !self.ids.reasoning_open.contains(&id) {
                    self.ids.reasoning_open.push_back(id.clone());
                }
                emit(
                    self.cfg,
                    self.deps,
                    vec![EventBody::ReasoningDelta {
                        item_id: id,
                        summary_index: content_index,
                        delta,
                    }],
                )
                .await
                .map_err(|_| sink_failed())?;
            }
            ResponseEvent::ToolCallInputDelta { call_id, delta, .. } => {
                emit(
                    self.cfg,
                    self.deps,
                    vec![EventBody::ToolInputDelta {
                        item_id: ItemId(call_id.0),
                        delta,
                    }],
                )
                .await
                .map_err(|_| sink_failed())?;
            }
            ResponseEvent::RateLimits(snapshot) => {
                let snapshot = chatbot_core::agent_thread::RateLimitSnapshot {
                    primary_used_percent: snapshot.primary_used_percent,
                    secondary_used_percent: None,
                    resets_at_ms: snapshot.resets_at_s.map(|s| s.saturating_mul(1000)),
                };
                emit(
                    self.cfg,
                    self.deps,
                    vec![EventBody::RateLimits { snapshot }],
                )
                .await
                .map_err(|_| sink_failed())?;
            }
            ResponseEvent::OutputItemDone(item) => self.on_item_done(item).await?,
            ResponseEvent::Completed {
                usage, end_turn, ..
            } => return self.on_completed(usage, end_turn).await.map(Some),
        }
        Ok(None)
    }

    async fn on_item_done(&mut self, item: ResponseItem) -> Result<(), SampleError> {
        match item {
            ResponseItem::Message {
                id: provider_id,
                role: Role::Assistant,
                content,
                phase,
            } => {
                let item_id = self
                    .ids
                    .text_open
                    .pop_front()
                    .or_else(|| {
                        provider_id
                            .as_deref()
                            .map(|id| self.ids.mapped(self.cfg, id))
                    })
                    .unwrap_or_else(|| self.ids.allocate(self.cfg));
                let body = content
                    .iter()
                    .filter_map(|part| match part {
                        ContentItem::OutputText(s) | ContentItem::InputText(s) => Some(s.as_str()),
                        _ => None,
                    })
                    .collect::<String>();
                let body = if body.is_empty() {
                    self.text.remove(&item_id).unwrap_or_default()
                } else {
                    body
                };
                *self.last_agent_message = Some(body.clone());
                let ui_phase = phase.map(|p| match p {
                    MessagePhase::Commentary => UiMessagePhase::Commentary,
                    MessagePhase::FinalAnswer => UiMessagePhase::Final,
                });
                let ui = ThreadItem::AgentMessage {
                    id: item_id,
                    text: body,
                    phase: ui_phase,
                };
                record(
                    self.cfg,
                    self.deps,
                    self.history,
                    vec![HistoryEntry {
                        item: ResponseItem::Message {
                            id: provider_id,
                            role: Role::Assistant,
                            content,
                            phase,
                        },
                        provider: Some(self.cfg.caps.provider.clone()),
                    }],
                    vec![EventBody::ItemCompleted { item: ui }],
                )
                .await
                .map_err(|_| sink_failed())?;
            }
            ResponseItem::Reasoning {
                id,
                summary,
                content,
                encrypted,
                provider_signature,
            } => {
                let item_id = self
                    .ids
                    .reasoning_open
                    .pop_front()
                    .unwrap_or_else(|| self.ids.mapped(self.cfg, &id));
                let ui = ThreadItem::Reasoning {
                    id: item_id,
                    summary: summary.clone(),
                    content: content.clone(),
                };
                record(
                    self.cfg,
                    self.deps,
                    self.history,
                    vec![HistoryEntry {
                        item: ResponseItem::Reasoning {
                            id,
                            summary,
                            content,
                            encrypted,
                            provider_signature,
                        },
                        provider: Some(self.cfg.caps.provider.clone()),
                    }],
                    vec![EventBody::ItemCompleted { item: ui }],
                )
                .await
                .map_err(|_| sink_failed())?;
            }
            ResponseItem::FunctionCall {
                id,
                call_id,
                name,
                namespace,
                arguments,
            } => {
                record(
                    self.cfg,
                    self.deps,
                    self.history,
                    vec![HistoryEntry {
                        item: ResponseItem::FunctionCall {
                            id,
                            call_id: call_id.clone(),
                            name: name.clone(),
                            namespace,
                            arguments: arguments.clone(),
                        },
                        provider: Some(self.cfg.caps.provider.clone()),
                    }],
                    Vec::new(),
                )
                .await
                .map_err(|_| sink_failed())?;
                self.dispatch_call(call_id, name, ToolPayload::Function { arguments }, false)
                    .await?;
            }
            ResponseItem::CustomToolCall {
                id,
                call_id,
                name,
                input,
            } => {
                record(
                    self.cfg,
                    self.deps,
                    self.history,
                    vec![HistoryEntry {
                        item: ResponseItem::CustomToolCall {
                            id,
                            call_id: call_id.clone(),
                            name: name.clone(),
                            input: input.clone(),
                        },
                        provider: Some(self.cfg.caps.provider.clone()),
                    }],
                    Vec::new(),
                )
                .await
                .map_err(|_| sink_failed())?;
                self.dispatch_call(call_id, name, ToolPayload::Custom { input }, true)
                    .await?;
            }
            other => record(
                self.cfg,
                self.deps,
                self.history,
                vec![HistoryEntry {
                    item: other,
                    provider: Some(self.cfg.caps.provider.clone()),
                }],
                Vec::new(),
            )
            .await
            .map_err(|_| sink_failed())?,
        }
        Ok(())
    }

    async fn dispatch_call(
        &mut self,
        call_id: CallId,
        name: String,
        payload: ToolPayload,
        custom: bool,
    ) -> Result<(), SampleError> {
        let parallel_safe = self.deps.tools.is_parallel_safe(&name);
        if !parallel_safe {
            let finished = drain_tools(&mut self.in_flight).await;
            self.record_outputs(finished).await?;
        }
        let invocation = ToolInvocation {
            turn_id: self.cfg.turn_id,
            call_id: call_id.clone(),
            name,
            payload,
        };
        self.call_kinds.push((call_id.clone(), custom));
        let tools = self.deps.tools.clone();
        let sink = self.deps.sink.clone();
        let tool_cancel = self.cancel.child_token();
        self.in_flight.push_back(Box::pin(async move {
            (
                call_id,
                custom,
                tools.dispatch(invocation, sink, tool_cancel).await,
            )
        }));
        self.needs_follow_up = true;
        if !parallel_safe || !self.cfg.parallel_tool_calls {
            let finished = drain_tools(&mut self.in_flight).await;
            self.record_outputs(finished).await?;
        }
        Ok(())
    }

    async fn on_completed(
        &mut self,
        usage: TokenUsage,
        end_turn: Option<bool>,
    ) -> Result<SamplingOutcome, SampleError> {
        let outputs = drain_tools(&mut self.in_flight).await;
        self.record_outputs(outputs).await?;
        self.total_usage.add(&usage);
        self.history.set_last_usage(usage.clone());
        emit(
            self.cfg,
            self.deps,
            vec![EventBody::TokenCount {
                last: usage,
                total: self.total_usage.clone(),
                context_window: None,
            }],
        )
        .await
        .map_err(|_| sink_failed())?;
        Ok(SamplingOutcome {
            needs_follow_up: self.needs_follow_up || end_turn == Some(false),
        })
    }
}

fn map_sample_error(error: ModelError) -> SampleError {
    match map_error(error) {
        SamplingFailure::Interrupted => SampleError::Interrupted,
        SamplingFailure::Failure(TurnError::ProviderUnavailable { .. }) => {
            SampleError::Retryable("retryable model stream failure".into(), None)
        }
        SamplingFailure::Failure(error) => SampleError::Failure(error),
    }
}

async fn drain_tools(
    futures: &mut FuturesOrdered<ToolFuture>,
) -> Vec<(CallId, bool, ToolOutputPayload)> {
    let mut output = Vec::new();
    while let Some((id, custom, result)) = futures.next().await {
        output.push((id, custom, result.output));
    }
    output
}

async fn cancel_tools(
    futures: &mut FuturesOrdered<ToolFuture>,
    kinds: &[(CallId, bool)],
) -> Vec<(CallId, bool, ToolOutputPayload)> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut result = Vec::new();
    while !futures.is_empty() {
        match tokio::time::timeout_at(deadline, futures.next()).await {
            Ok(Some((id, custom, tool_result))) => {
                result.push((id, custom, tool_result.output));
            }
            Ok(None) | Err(_) => break,
        }
    }
    for (id, custom) in kinds {
        if !result.iter().any(|(answered, _, _)| answered == id) {
            result.push((
                id.clone(),
                *custom,
                ToolOutputPayload::Text("aborted".into()),
            ));
        }
    }
    result
}

async fn record_outputs(
    cfg: &TurnConfig,
    deps: &TurnDeps,
    history: &mut ContextManager,
    outputs: Vec<(CallId, bool, ToolOutputPayload)>,
) -> Result<(), SampleError> {
    for (call_id, custom, output) in outputs {
        let item = if custom {
            ResponseItem::CustomToolCallOutput { call_id, output }
        } else {
            ResponseItem::FunctionCallOutput { call_id, output }
        };
        record(
            cfg,
            deps,
            history,
            vec![HistoryEntry {
                item,
                provider: Some(cfg.caps.provider.clone()),
            }],
            Vec::new(),
        )
        .await
        .map_err(|_| {
            SampleError::Failure(TurnError::Internal {
                reference: "event_sink".into(),
            })
        })?;
    }
    Ok(())
}
