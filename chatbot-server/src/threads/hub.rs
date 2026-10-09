use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use chatbot_core::{
    agent_log::{AgentLog, LogError, RunKey, ThreadId, TurnId},
    agent_thread::{self, EventBody, EventOrigin, ThreadEvent},
    enc_key::EncryptionKey,
};
use tokio::sync::{broadcast, Mutex as AsyncMutex};

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub struct ThreadHub {
    log: Arc<AgentLog>,
    server_master_key: Option<EncryptionKey>,
    loaded: Mutex<HashMap<ThreadId, Arc<LoadedThread>>>,
    push: Mutex<Option<(chatbot_core::agent_push::AgentPushService, Arc<dyn super::super::agent_push::PushSender>)>>,
}

pub struct LoadedThread {
    pub owner: String,
    pub id: ThreadId,
    pub run_key: RunKey,
    append: AsyncMutex<()>,
    actor: AsyncMutex<Option<super::actor::ThreadActor>>,
    pub requests: Arc<super::requests::ServerRequestBroker>,
    pub events: broadcast::Sender<Arc<ThreadEvent>>,
    pub grants: Arc<super::grants::ExecGrants>,
    resume_pending: AsyncMutex<bool>,
    push: Option<(Arc<[String]>, Arc<dyn super::super::agent_push::PushSender>)>,
}

impl ThreadHub {
    pub fn configure_push(
        &self,
        store: chatbot_core::agent_push::AgentPushService,
        sender: Arc<dyn super::super::agent_push::PushSender>,
    ) {
        *self.push.lock().unwrap_or_else(|error| error.into_inner()) = Some((store, sender));
    }

    pub fn new(log: Arc<AgentLog>) -> Self {
        Self::with_server_master_key(log, None)
    }

    pub fn with_server_master_key(
        log: Arc<AgentLog>,
        server_master_key: Option<EncryptionKey>,
    ) -> Self {
        Self {
            log,
            server_master_key,
            loaded: Mutex::new(HashMap::new()),
            push: Mutex::new(None),
        }
    }

    pub async fn load(
        &self,
        owner: &str,
        id: ThreadId,
        key: &EncryptionKey,
    ) -> Result<Arc<LoadedThread>, LogError> {
        if let Some(loaded) = self
            .loaded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned()
        {
            if loaded.owner == owner {
                return Ok(loaded);
            }
            return Err(LogError::NotFound);
        }
        let log = self.log.clone();
        let owner_owned = owner.to_owned();
        let key = key.clone();
        let push = self.push.lock().unwrap_or_else(|error| error.into_inner()).clone().and_then(|(store, sender)| {
            let tokens = store.devices(owner, &key).ok()?.into_iter().map(|device| device.token).collect::<Vec<_>>();
            (!tokens.is_empty()).then(|| (Arc::from(tokens), sender))
        });
        let index = self.log.get_thread(owner, id)?.ok_or(LogError::NotFound)?;
        let master_key = self.server_master_key.clone();
        let run_key = tokio::task::spawn_blocking(move || {
            if index.custody == chatbot_core::agent_log::CustodyMode::ServerManaged {
                let master_key = master_key.ok_or(LogError::Unsupported)?;
                log.unlock_server_managed(&owner_owned, id, &master_key)
            } else {
                log.unlock(&owner_owned, id, &key)
            }
        })
            .await
            .map_err(|e| LogError::Storage(e.to_string()))??;
        let loaded = Arc::new(LoadedThread {
            owner: owner.to_owned(),
            id,
            run_key,
            append: AsyncMutex::new(()),
            actor: AsyncMutex::new(None),
            requests: Arc::new(super::requests::ServerRequestBroker::new(owner.to_owned(), id, self.log.clone())),
            events: broadcast::channel(1024).0,
            grants: Arc::new(super::grants::ExecGrants::default()),
            resume_pending: AsyncMutex::new(false),
            push,
        });
        {
            let mut cache = self.loaded.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = cache.get(&id) {
                if existing.owner == owner {
                    return Ok(existing.clone());
                }
                return Err(LogError::NotFound);
            }
            cache.insert(id, loaded.clone());
        }
        if let Err(error) = self.recover(&loaded).await {
            tracing::warn!(%error, thread = %id, "recovering an interrupted turn failed");
        }
        Ok(loaded)
    }

    /// Recovers interrupted threads and automatically continues eligible
    /// ServerManaged Native threads.
    pub async fn startup_scan(
        self: &Arc<Self>,
        services: &crate::services::AppServices,
    ) -> Result<(), LogError> {
        let owners = {
            let log = self.log.clone();
            tokio::task::spawn_blocking(move || log.list_owners())
                .await
                .map_err(|e| LogError::Storage(e.to_string()))??
        };
        for owner in owners {
            let threads = {
                let log = self.log.clone();
                let owner = owner.clone();
                tokio::task::spawn_blocking(move || log.list_threads(&owner))
                    .await
                    .map_err(|e| LogError::Storage(e.to_string()))??
            };
            for index in threads {
                if index.status != chatbot_core::agent_log::ThreadStatus::Running {
                    continue;
                }
                if index.custody != chatbot_core::agent_log::CustodyMode::ServerManaged {
                    let log = self.log.clone();
                    let owner = owner.clone();
                    let id = index.id;
                    tokio::task::spawn_blocking(move || {
                        for mut turn in log.turns(&owner, id)? {
                            if turn.status == "in_progress" {
                                turn.status = "interrupted".into();
                                log.put_turn(&owner, id, &turn)?;
                            }
                        }
                        let current = log.get_thread(&owner, id)?.ok_or(LogError::NotFound)?;
                        log.update_thread(&owner, id, current.version, now_ms(), |thread| {
                            thread.status = chatbot_core::agent_log::ThreadStatus::AwaitingKey;
                        })
                    })
                    .await
                    .map_err(|error| LogError::Storage(error.to_string()))??;
                    continue;
                }
                let Some(master_key) = self.server_master_key.clone() else {
                    continue;
                };
                let loaded = self.load(&owner, index.id, &master_key).await?;
                if index.runtime != chatbot_core::agent_log::RuntimeKind::Native {
                    let log = self.log.clone();
                    let owner = owner.clone();
                    let id = index.id;
                    tokio::task::spawn_blocking(move || {
                        for mut turn in log.turns(&owner, id)? {
                            if turn.status == "in_progress" {
                                turn.status = "interrupted".into();
                                log.put_turn(&owner, id, &turn)?;
                            }
                        }
                        let current = log.get_thread(&owner, id)?.ok_or(LogError::NotFound)?;
                        log.update_thread(&owner, id, current.version, now_ms(), |thread| {
                            thread.status = chatbot_core::agent_log::ThreadStatus::AwaitingKey;
                        })
                    })
                    .await
                    .map_err(|error| LogError::Storage(error.to_string()))??;
                    continue;
                }
                let (settings, privacy) = super::startup::settings_for(self, &loaded).await?;
                let backend = match super::startup::native_backend(
                    services,
                    self,
                    &owner,
                    None,
                    index.id,
                    &loaded,
                    &settings,
                    privacy,
                )
                .await
                {
                    Ok(backend) => backend,
                    Err(error) => {
                        tracing::warn!(?error, thread = %index.id, "startup continuation backend unavailable");
                        continue;
                    }
                };
                super::startup::continue_turn(self, &loaded, backend).await?;
            }
        }
        Ok(())
    }

    /// Completes a turn that a previous process left open as `Interrupted`
    /// (architecture.md §7). Its pending requests died with that process, so
    /// they are dropped and open approvals resolve as aborted.
    async fn recover(&self, loaded: &Arc<LoadedThread>) -> Result<(), LogError> {
        let log = self.log.clone();
        let owner = loaded.owner.clone();
        let id = loaded.id;
        let run_key = loaded.run_key.clone();
        let grants = loaded.grants.clone();
        let custody = self
            .log
            .get_thread(&loaded.owner, loaded.id)?
            .map(|thread| thread.custody);
        let (open, approvals) = tokio::task::spawn_blocking(move || {
            let mut open = None;
            let mut approvals = Vec::new();
            for record in log.read(&owner, id, &run_key, 0, usize::MAX)? {
                let event = agent_thread::decode(id, &record).map_err(|_| LogError::Corrupt)?;
                grants.observe(&event.body);
                match event.body {
                    EventBody::TurnStarted { turn } => {
                        open = Some(turn);
                        approvals.clear();
                    }
                    EventBody::TurnCompleted { .. } => open = None,
                    EventBody::ApprovalRequested { request } => approvals.push(request.id),
                    EventBody::ApprovalResolved { request_id, .. } => {
                        approvals.retain(|pending| *pending != request_id)
                    }
                    _ => {}
                }
            }
            for pending in log.pending(&owner)? {
                if pending.thread_id == id {
                    log.remove_pending(&owner, pending.request_id)?;
                }
            }
            Ok::<_, LogError>((open, approvals))
        })
        .await
        .map_err(|e| LogError::Storage(e.to_string()))??;
        let Some(mut turn) = open else {
            return Ok(());
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        turn.status = agent_thread::TurnStatus::Interrupted;
        turn.completed_at_ms = Some(now);
        let turn_id = turn.id;
        let resume = matches!(
            custody,
            Some(
                chatbot_core::agent_log::CustodyMode::RunKey
                    | chatbot_core::agent_log::CustodyMode::ServerManaged
            )
        );
        let mut events: Vec<EventBody> = approvals
            .into_iter()
            .map(|request_id| EventBody::ApprovalResolved {
                request_id,
                decision: agent_thread::ReviewDecision::Abort,
            })
            .collect();
        events.push(EventBody::ItemCompleted {
            item: agent_thread::ThreadItem::Notice {
                id: agent_thread::ItemId(format!("{turn_id}:restart")),
                level: agent_thread::NoticeLevel::Warning,
                text: "The server restarted while this turn was running.".into(),
            },
        });
        events.push(EventBody::TurnCompleted { turn });
        loaded
            .emit_many(self.log.clone(), Some(turn_id), EventOrigin::Control, events, now)
            .await
            .map(|_| ())?;
        if resume {
            *loaded.resume_pending.lock().await = true;
        }
        Ok(())
    }

    /// Whether any loaded thread of `owner` attached to `workspace_id` has a
    /// turn in progress. Turns only run in loaded threads.
    pub async fn workspace_busy(
        &self,
        owner: &str,
        workspace_id: uuid::Uuid,
    ) -> Result<bool, LogError> {
        let threads: Vec<_> = self
            .loaded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|loaded| loaded.owner == owner)
            .cloned()
            .collect();
        let log = self.log.clone();
        tokio::task::spawn_blocking(move || {
            for loaded in threads {
                let mut attached = false;
                let mut running = false;
                for record in log.read(&loaded.owner, loaded.id, &loaded.run_key, 0, usize::MAX)? {
                    let event =
                        agent_thread::decode(loaded.id, &record).map_err(|_| LogError::Corrupt)?;
                    match event.body {
                        EventBody::WorkspaceAttached { workspace_id: next } => {
                            attached = next == workspace_id
                        }
                        EventBody::TurnStarted { .. } => running = true,
                        EventBody::TurnCompleted { .. } => running = false,
                        _ => {}
                    }
                }
                if attached && running {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .await
        .map_err(|e| LogError::Storage(e.to_string()))?
    }

    pub fn unload(&self, id: ThreadId) {
        let loaded = self
            .loaded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        if let Some(loaded) = loaded {
            tokio::spawn(async move {
                if let Some(actor) = loaded.actor.lock().await.take() {
                    actor.shutdown().await;
                }
            });
        }
    }

    pub fn log(&self) -> Arc<AgentLog> {
        self.log.clone()
    }

    pub fn server_master_key(&self) -> Option<EncryptionKey> {
        self.server_master_key.clone()
    }
}

impl LoadedThread {
    pub async fn take_resume_pending(&self) -> bool {
        let mut pending = self.resume_pending.lock().await;
        std::mem::take(&mut *pending)
    }

    pub async fn restore_resume_pending(&self) {
        *self.resume_pending.lock().await = true;
    }

    pub async fn actor(
        self: &Arc<Self>,
        log: Arc<AgentLog>,
    ) -> Result<super::actor::ThreadActor, LogError> {
        let mut actor = self.actor.lock().await;
        if let Some(actor) = actor.as_ref() {
            return Ok(actor.clone());
        }
        let replay = super::actor::read_history(&log, &self.owner, self.id, &self.run_key)?;
        let started = super::actor::ThreadActor::start(log, self.clone(), replay);
        *actor = Some(started.clone());
        Ok(started)
    }

    pub async fn emit(
        &self,
        log: Arc<AgentLog>,
        turn_id: Option<TurnId>,
        origin: EventOrigin,
        body: EventBody,
        now_ms: u64,
    ) -> Result<ThreadEvent, LogError> {
        self.emit_many(log, turn_id, origin, vec![body], now_ms)
            .await?
            .into_iter()
            .next()
            .ok_or(LogError::InvalidInput)
    }

    pub async fn emit_many(
        &self,
        log: Arc<AgentLog>,
        turn_id: Option<TurnId>,
        origin: EventOrigin,
        bodies: Vec<EventBody>,
        now_ms: u64,
    ) -> Result<Vec<ThreadEvent>, LogError> {
        if bodies.is_empty() {
            return Ok(Vec::new());
        }
        let _guard = self.append.lock().await;
        let records = bodies
            .iter()
            .map(|body| {
                agent_thread::encode(turn_id, now_ms, origin.clone(), body.clone()).map_err(|err| {
                    match err {
                        agent_thread::CodecError::NotPersisted => LogError::InvalidInput,
                        _ => LogError::Corrupt,
                    }
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let durability = bodies
            .iter()
            .map(agent_thread::durability)
            .max_by_key(|durability| match durability {
                chatbot_core::agent_log::Durability::Deferred => 0,
                chatbot_core::agent_log::Durability::Immediate => 1,
            })
            .unwrap_or(chatbot_core::agent_log::Durability::Deferred);
        let owner = self.owner.clone();
        let id = self.id;
        let key = self.run_key.clone();
        let count = records.len() as u64;
        let last_seq = tokio::task::spawn_blocking(move || {
            log.append(&owner, id, &key, &records, durability, now_ms)
        })
        .await
        .map_err(|e| LogError::Storage(e.to_string()))??;
        let first_seq = last_seq + 1 - count;
        let push = self.push.clone();
        let events = bodies
            .into_iter()
            .enumerate()
            .map(|(index, body)| ThreadEvent {
                seq: first_seq + index as u64,
                thread_id: self.id,
                turn_id,
                ts_ms: now_ms,
                origin: origin.clone(),
                body,
            })
            .collect::<Vec<_>>();
        for event in &events {
            let _ = self.events.send(Arc::new(event.clone()));
            if let Some((tokens, sender)) = &push {
                super::super::agent_push::notify_event(tokens.clone(), sender.clone(), &event.body, self.id);
            }
        }
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chatbot_core::{
        agent_log::{NewThread, RuntimeKind},
        config::PrivacyLevel,
    };

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn batched_emits_are_sequenced_and_broadcast_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(AgentLog::open(dir.path()).unwrap());
        let key = EncryptionKey::from_header_value("hub-batch-key").unwrap();
        let (index, _) = log
            .create_thread(
                NewThread {
                    owner: "alice".into(),
                    conversation_id: None,
                    runtime: RuntimeKind::Native,
                    privacy: PrivacyLevel::Private,
                    custody: chatbot_core::agent_log::CustodyMode::Attended,
                    parent_thread_id: None,
                    agent_path: None,
                },
                &key,
                1,
            )
            .unwrap();
        let loaded = ThreadHub::new(log.clone())
            .load("alice", index.id, &key)
            .await
            .unwrap();
        let mut receiver = loaded.events.subscribe();
        let events = loaded
            .emit_many(
                log,
                None,
                EventOrigin::Control,
                vec![
                    EventBody::Warning {
                        message: "one".into(),
                    },
                    EventBody::Warning {
                        message: "two".into(),
                    },
                ],
                2,
            )
            .await
            .unwrap();
        assert_eq!(
            events.iter().map(|event| event.seq).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(receiver.recv().await.unwrap().body, events[0].body);
        assert_eq!(receiver.recv().await.unwrap().body, events[1].body);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_emits_are_sequenced_and_broadcast_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(AgentLog::open(dir.path()).unwrap());
        let key = EncryptionKey::from_header_value("hub-concurrency-key").unwrap();
        let (index, _) = log
            .create_thread(
                NewThread {
                    owner: "alice".into(),
                    conversation_id: None,
                    runtime: RuntimeKind::Native,
                    privacy: PrivacyLevel::Private,
                    custody: chatbot_core::agent_log::CustodyMode::Attended,
                    parent_thread_id: None,
                    agent_path: None,
                },
                &key,
                1,
            )
            .unwrap();
        let hub = ThreadHub::new(log.clone());
        let loaded = hub.load("alice", index.id, &key).await.unwrap();
        let mut receivers = vec![loaded.events.subscribe(), loaded.events.subscribe()];
        let mut tasks = Vec::new();
        for i in 0..32 {
            let loaded = loaded.clone();
            let log = log.clone();
            tasks.push(tokio::spawn(async move {
                loaded
                    .emit(
                        log,
                        None,
                        EventOrigin::Control,
                        EventBody::Warning {
                            message: i.to_string(),
                        },
                        i + 2,
                    )
                    .await
                    .unwrap()
                    .seq
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let mut received = Vec::new();
        for receiver in &mut receivers {
            let mut seqs = Vec::new();
            for _ in 0..32 {
                seqs.push(receiver.recv().await.unwrap().seq);
            }
            received.push(seqs);
        }
        assert_eq!(received[0], (1..=32).collect::<Vec<_>>());
        assert_eq!(received[0], received[1]);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn turns_left_open_by_a_restart_complete_as_interrupted() {
        use chatbot_core::{
            agent_log::{PendingRequest, RequestId},
            agent_thread::{TurnStatus, TurnSummary},
        };
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(AgentLog::open(dir.path()).unwrap());
        let key = EncryptionKey::from_header_value("hub-restart-key").unwrap();
        let (index, _) = log
            .create_thread(
                NewThread {
                    owner: "alice".into(),
                    conversation_id: None,
                    runtime: RuntimeKind::Native,
                    privacy: PrivacyLevel::Private,
                    custody: chatbot_core::agent_log::CustodyMode::Attended,
                    parent_thread_id: None,
                    agent_path: None,
                },
                &key,
                1,
            )
            .unwrap();
        let turn_id = TurnId::new();
        let request_id = RequestId::new();
        let before = ThreadHub::new(log.clone())
            .load("alice", index.id, &key)
            .await
            .unwrap();
        before
            .emit_many(
                log.clone(),
                Some(turn_id),
                EventOrigin::Native,
                vec![
                    EventBody::TurnStarted {
                        turn: TurnSummary {
                            id: turn_id,
                            ordinal: 0,
                            status: TurnStatus::InProgress,
                            started_at_ms: 2,
                            completed_at_ms: None,
                            usage: Default::default(),
                            model: "local".into(),
                        },
                    },
                    EventBody::UserInputRequested {
                        request_id,
                        questions: Vec::new(),
                    },
                ],
                2,
            )
            .await
            .unwrap();
        log.put_pending(
            "alice",
            &PendingRequest {
                request_id,
                thread_id: index.id,
                kind: "user_input".into(),
                created_at_ms: 2,
            },
        )
        .unwrap();

        let after = ThreadHub::new(log.clone())
            .load("alice", index.id, &key)
            .await
            .unwrap();

        let events: Vec<_> = log
            .read("alice", index.id, &after.run_key, 0, usize::MAX)
            .unwrap()
            .iter()
            .map(|record| agent_thread::decode(index.id, record).unwrap())
            .collect();
        let last = events.last().unwrap();
        assert_eq!(last.turn_id, Some(turn_id));
        let EventBody::TurnCompleted { turn } = &last.body else {
            panic!("{events:#?}");
        };
        assert_eq!(turn.status, TurnStatus::Interrupted);
        assert!(turn.completed_at_ms.is_some());
        assert!(log.pending("alice").unwrap().is_empty());

        let again = ThreadHub::new(log.clone())
            .load("alice", index.id, &key)
            .await
            .unwrap();
        let count = log
            .read("alice", index.id, &again.run_key, 0, usize::MAX)
            .unwrap()
            .len();
        assert_eq!(count, events.len(), "recovery runs once");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_key_restart_marks_continuation_for_next_start() {
        use chatbot_core::agent_thread::{TurnStatus, TurnSummary};
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(AgentLog::open(dir.path()).unwrap());
        let key = EncryptionKey::from_header_value("hub-runkey-restart").unwrap();
        let (index, _) = log
            .create_thread(
                NewThread {
                    owner: "alice".into(),
                    conversation_id: None,
                    runtime: RuntimeKind::Native,
                    privacy: PrivacyLevel::Private,
                    custody: chatbot_core::agent_log::CustodyMode::RunKey,
                    parent_thread_id: None,
                    agent_path: None,
                },
                &key,
                1,
            )
            .unwrap();
        let turn_id = TurnId::new();
        let before = ThreadHub::new(log.clone())
            .load("alice", index.id, &key)
            .await
            .unwrap();
        before.emit_many(log.clone(), Some(turn_id), EventOrigin::Native, vec![
            EventBody::TurnStarted { turn: TurnSummary {
                id: turn_id, ordinal: 0, status: TurnStatus::InProgress,
                started_at_ms: 2, completed_at_ms: None, usage: Default::default(), model: "local".into(),
            }},
        ], 2).await.unwrap();
        let after = ThreadHub::new(log.clone()).load("alice", index.id, &key).await.unwrap();
        assert!(after.take_resume_pending().await, "Run-key recovery queues one continuation");
        assert!(!after.take_resume_pending().await, "continuation is claimed once");
        let events: Vec<_> = log.read("alice", index.id, &after.run_key, 0, usize::MAX).unwrap()
            .iter().map(|record| agent_thread::decode(index.id, record).unwrap()).collect();
        let starts: Vec<_> = events.iter().filter_map(|event| match &event.body {
            EventBody::TurnStarted { turn } => Some(turn.id), _ => None,
        }).collect();
        assert_eq!(starts, vec![turn_id], "actor start happens on the next request path");
        assert!(events.iter().any(|event| matches!(&event.body,
            EventBody::TurnCompleted { turn } if turn.id == turn_id && turn.status == TurnStatus::Interrupted)));
    }
}
