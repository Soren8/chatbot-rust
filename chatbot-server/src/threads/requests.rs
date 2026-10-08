use std::{collections::HashMap, sync::{Arc, Mutex}, time::Duration};

use chatbot_agent::requests::{
    Answers, ApprovalBroker, ApprovalFuture, RequestError, RequestFuture, UserInputBroker,
    UserInputRequest,
};
use chatbot_core::{
    agent_log::{AgentLog, LogError, PendingRequest, RequestId, ThreadId, TurnId},
    agent_thread::{ApprovalRequest, ReviewDecision},
};
use tokio::sync::oneshot;

enum Reply {
    Answers(oneshot::Sender<Answers>),
    Approval(oneshot::Sender<ReviewDecision>),
}

struct WaitingRequest {
    turn_id: TurnId,
    reply: Reply,
}

pub struct ServerRequestBroker {
    owner: String,
    thread_id: ThreadId,
    log: Arc<AgentLog>,
    waiters: Arc<Mutex<HashMap<RequestId, WaitingRequest>>>,
}

struct RequestCleanup {
    owner: String,
    id: RequestId,
    log: Arc<AgentLog>,
    waiters: Arc<Mutex<HashMap<RequestId, WaitingRequest>>>,
}

impl Drop for RequestCleanup {
    fn drop(&mut self) {
        self.waiters.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.id);
        let _ = self.log.remove_pending(&self.owner, self.id);
    }
}

impl ServerRequestBroker {
    pub fn new(owner: String, thread_id: ThreadId, log: Arc<AgentLog>) -> Self {
        Self { owner, thread_id, log, waiters: Arc::new(Mutex::new(HashMap::new())) }
    }

    pub fn answer(&self, id: RequestId, answers: Answers) -> Result<bool, LogError> {
        let mut waiters = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        let Some(waiter) = waiters.get(&id) else { return Ok(false) };
        if !matches!(&waiter.reply, Reply::Answers(_)) || !self.log.remove_pending(&self.owner, id)? {
            return Ok(false);
        }
        let waiter = waiters.remove(&id).expect("waiter was checked");
        match waiter.reply {
            Reply::Answers(reply) => Ok(reply.send(answers).is_ok()),
            Reply::Approval(_) => unreachable!(),
        }
    }

    pub fn decide(&self, id: RequestId, decision: ReviewDecision) -> Result<bool, LogError> {
        let mut waiters = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        let Some(waiter) = waiters.get(&id) else { return Ok(false) };
        if !matches!(&waiter.reply, Reply::Approval(_)) || !self.log.remove_pending(&self.owner, id)? {
            return Ok(false);
        }
        let waiter = waiters.remove(&id).expect("waiter was checked");
        match waiter.reply {
            Reply::Approval(reply) => Ok(reply.send(decision).is_ok()),
            Reply::Answers(_) => unreachable!(),
        }
    }

    pub fn cancel_turn(&self, turn: TurnId) {
        let mut waiters = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        let ids: Vec<_> = waiters.iter().filter_map(|(id, request)| (request.turn_id == turn).then_some(*id)).collect();
        for id in ids {
            if let Some(waiter) = waiters.remove(&id) {
                let _ = self.log.remove_pending(&self.owner, id);
                drop(waiter);
            }
        }
    }

    pub fn pending(&self) -> Result<Vec<PendingRequest>, LogError> {
        Ok(self.log.pending(&self.owner)?.into_iter().filter(|r| r.thread_id == self.thread_id).collect())
    }
}

impl UserInputBroker for ServerRequestBroker {
    fn ask(&self, turn_id: TurnId, request: UserInputRequest) -> RequestFuture {
        let id = request.request_id;
        let (tx, rx) = oneshot::channel();
        let pending = PendingRequest { request_id: id, thread_id: self.thread_id, kind: "user_input".into(), created_at_ms: now_ms() };
        let mut waiters = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        if waiters.contains_key(&id) {
            return Box::pin(async { Err(RequestError::Closed) });
        }
        let result = self.log.put_pending(&self.owner, &pending);
        if result.is_ok() {
            waiters.insert(id, WaitingRequest { turn_id, reply: Reply::Answers(tx) });
        }
        drop(waiters);
        let cleanup = RequestCleanup {
            owner: self.owner.clone(),
            id,
            log: self.log.clone(),
            waiters: self.waiters.clone(),
        };
        Box::pin(async move {
            let _cleanup = cleanup;
            result.map_err(|_| RequestError::Closed)?;
            match tokio::time::timeout(Duration::from_secs(30 * 60), rx).await {
                Ok(Ok(answers)) => Ok(answers),
                Ok(Err(_)) => Err(RequestError::Cancelled),
                Err(_) => Err(RequestError::TimedOut),
            }
        })
    }
}

impl ApprovalBroker for ServerRequestBroker {
    fn request_approval(&self, request: ApprovalRequest) -> ApprovalFuture {
        let id = request.id;
        let turn_id = request.turn_id;
        let (tx, rx) = oneshot::channel();
        let pending = PendingRequest { request_id: id, thread_id: self.thread_id, kind: "approval".into(), created_at_ms: now_ms() };
        let mut waiters = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        if waiters.contains_key(&id) {
            return Box::pin(async { Err(RequestError::Closed) });
        }
        let result = self.log.put_pending(&self.owner, &pending);
        if result.is_ok() {
            waiters.insert(id, WaitingRequest { turn_id, reply: Reply::Approval(tx) });
        }
        drop(waiters);
        let cleanup = RequestCleanup {
            owner: self.owner.clone(),
            id,
            log: self.log.clone(),
            waiters: self.waiters.clone(),
        };
        Box::pin(async move {
            let _cleanup = cleanup;
            result.map_err(|_| RequestError::Closed)?;
            match tokio::time::timeout(Duration::from_secs(30 * 60), rx).await {
                Ok(Ok(decision)) => Ok(decision),
                Ok(Err(_)) => Err(RequestError::Cancelled),
                Err(_) => Err(RequestError::TimedOut),
            }
        })
    }
}

impl Drop for ServerRequestBroker {
    fn drop(&mut self) {
        let waiters = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        for id in waiters.keys().copied().collect::<Vec<_>>() {
            let _ = self.log.remove_pending(&self.owner, id);
        }
        drop(waiters);
        self.waiters.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}
