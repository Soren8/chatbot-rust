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

pub struct ThreadHub {
    log: Arc<AgentLog>,
    loaded: Mutex<HashMap<ThreadId, Arc<LoadedThread>>>,
}

pub struct LoadedThread {
    pub owner: String,
    pub id: ThreadId,
    pub run_key: RunKey,
    append: AsyncMutex<()>,
    pub events: broadcast::Sender<Arc<ThreadEvent>>,
}

impl ThreadHub {
    pub fn new(log: Arc<AgentLog>) -> Self {
        Self {
            log,
            loaded: Mutex::new(HashMap::new()),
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
        let run_key = tokio::task::spawn_blocking(move || log.unlock(&owner_owned, id, &key))
            .await
            .map_err(|e| LogError::Storage(e.to_string()))??;
        let loaded = Arc::new(LoadedThread {
            owner: owner.to_owned(),
            id,
            run_key,
            append: AsyncMutex::new(()),
            events: broadcast::channel(1024).0,
        });
        let mut cache = self.loaded.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = cache.get(&id) {
            if existing.owner == owner {
                return Ok(existing.clone());
            }
            return Err(LogError::NotFound);
        }
        cache.insert(id, loaded.clone());
        Ok(loaded)
    }

    pub fn unload(&self, id: ThreadId) {
        self.loaded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
    }

    pub fn log(&self) -> Arc<AgentLog> {
        self.log.clone()
    }
}

impl LoadedThread {
    pub async fn emit(
        &self,
        log: Arc<AgentLog>,
        turn_id: Option<TurnId>,
        origin: EventOrigin,
        body: EventBody,
        now_ms: u64,
    ) -> Result<ThreadEvent, LogError> {
        let _guard = self.append.lock().await;
        let record =
            agent_thread::encode(turn_id, now_ms, origin.clone(), body.clone()).map_err(|err| {
                match err {
                    agent_thread::CodecError::NotPersisted => LogError::InvalidInput,
                    _ => LogError::Corrupt,
                }
            })?;
        let durability = agent_thread::durability(&body);
        let owner = self.owner.clone();
        let id = self.id;
        let key = self.run_key.clone();
        let seq = tokio::task::spawn_blocking(move || {
            log.append(&owner, id, &key, &[record], durability, now_ms)
        })
        .await
        .map_err(|e| LogError::Storage(e.to_string()))??;
        let event = ThreadEvent {
            seq,
            thread_id: self.id,
            turn_id,
            ts_ms: now_ms,
            origin,
            body,
        };
        let _ = self.events.send(Arc::new(event.clone()));
        Ok(event)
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
}
