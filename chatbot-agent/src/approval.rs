use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::Duration,
};

use chatbot_core::{
    agent_log::{RequestId, ThreadId},
    agent_thread::{ApprovalKind, ApprovalRequest, EventBody, ReviewDecision},
};
use tokio_util::sync::CancellationToken;

use crate::{
    model::{ToolOutputPayload, ToolSpec},
    registry::ToolHandler,
    requests::{ApprovalBroker, RequestError},
    sink::EventSink,
    tools::{ToolFuture, ToolInvocation, ToolResult},
};

/// Remembers approvals that cover later requests (tools.md §6.3).
pub trait ApprovalMemory: Send + Sync {
    fn covers(&self, request: &ApprovalRequest) -> bool;
    fn remember(&self, request: &ApprovalRequest, decision: &ReviewDecision);
}

pub struct ApprovalGate {
    inner: Arc<dyn ToolHandler>,
    broker: Arc<dyn ApprovalBroker>,
    timeout: Duration,
    describe: Arc<dyn Fn(&ToolInvocation) -> ApprovalKind + Send + Sync>,
    thread_id: ThreadId,
    sandbox_profile: String,
    cwd: String,
    approved_for_session: Arc<Mutex<HashSet<String>>>,
    memory: Option<Arc<dyn ApprovalMemory>>,
}

impl ApprovalGate {
    pub fn new(
        inner: Arc<dyn ToolHandler>,
        broker: Arc<dyn ApprovalBroker>,
        timeout: Duration,
        describe: impl Fn(&ToolInvocation) -> ApprovalKind + Send + Sync + 'static,
        thread_id: ThreadId,
        sandbox_profile: impl Into<String>,
        cwd: impl Into<String>,
    ) -> Self {
        Self {
            inner,
            broker,
            timeout,
            describe: Arc::new(describe),
            thread_id,
            sandbox_profile: sandbox_profile.into(),
            cwd: cwd.into(),
            approved_for_session: Arc::new(Mutex::new(HashSet::new())),
            memory: None,
        }
    }

    /// Consults and updates `memory` instead of approving the whole tool for
    /// the gate's lifetime on `ApprovedForSession`.
    pub fn with_memory(mut self, memory: Arc<dyn ApprovalMemory>) -> Self {
        self.memory = Some(memory);
        self
    }
}

impl ToolHandler for ApprovalGate {
    fn spec(&self) -> ToolSpec {
        self.inner.spec()
    }

    fn parallel_safe(&self) -> bool {
        self.inner.parallel_safe()
    }

    fn handle(
        &self,
        call: ToolInvocation,
        sink: Arc<dyn EventSink>,
        cancel: CancellationToken,
    ) -> ToolFuture {
        let inner = self.inner.clone();
        let broker = self.broker.clone();
        let timeout = self.timeout;
        let describe = self.describe.clone();
        let thread_id = self.thread_id;
        let sandbox_profile = self.sandbox_profile.clone();
        let cwd = self.cwd.clone();
        let approved_for_session = self.approved_for_session.clone();
        let memory = self.memory.clone();
        Box::pin(async move {
            if memory.is_none()
                && approved_for_session
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .contains(&call.name)
            {
                return inner.handle(call, sink, cancel).await;
            }

            let request = ApprovalRequest {
                id: RequestId::new(),
                thread_id,
                turn_id: call.turn_id,
                agent_path: None,
                kind: describe(&call),
                policy_version: 0,
                sandbox_profile,
                cwd,
                created_at_ms: now_ms(),
                expires_at_ms: None,
            };
            if memory.as_ref().is_some_and(|memory| memory.covers(&request)) {
                return inner.handle(call, sink, cancel).await;
            }
            let request_id = request.id;
            if let Err(error) = sink
                .emit(
                    call.turn_id,
                    vec![EventBody::ApprovalRequested {
                        request: request.clone(),
                    }],
                )
                .await
            {
                return failure(error.to_string());
            }

            let outcome = tokio::select! {
                _ = cancel.cancelled() => Err(RequestError::Cancelled),
                result = tokio::time::timeout(timeout, broker.request_approval(request.clone())) => {
                    match result {
                        Ok(result) => result,
                        Err(_) => Err(RequestError::TimedOut),
                    }
                }
            };
            let decision = match outcome {
                Ok(decision) => decision,
                Err(RequestError::TimedOut) => ReviewDecision::TimedOut,
                Err(RequestError::Cancelled | RequestError::Closed) => ReviewDecision::Abort,
            };
            let _ = sink
                .emit(
                    call.turn_id,
                    vec![EventBody::ApprovalResolved {
                        request_id,
                        decision: decision.clone(),
                    }],
                )
                .await;
            if let Some(memory) = &memory {
                memory.remember(&request, &decision);
            }

            match decision {
                ReviewDecision::Approved
                | ReviewDecision::ApprovedExecpolicyAmendment { .. }
                | ReviewDecision::NetworkPolicyAmendment { .. } => {
                    inner.handle(call, sink, cancel).await
                }
                ReviewDecision::ApprovedForSession if memory.is_some() => {
                    inner.handle(call, sink, cancel).await
                }
                ReviewDecision::ApprovedForSession => {
                    approved_for_session
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .insert(call.name.clone());
                    inner.handle(call, sink, cancel).await
                }
                ReviewDecision::Denied { reason } => failure(format!(
                    "approval denied: {}",
                    reason.unwrap_or_else(|| "denied by user".into())
                )),
                ReviewDecision::TimedOut => failure("approval denied: timed out"),
                ReviewDecision::Abort => failure("approval denied: aborted"),
            }
        })
    }
}

fn failure(message: impl Into<String>) -> ToolResult {
    ToolResult {
        output: ToolOutputPayload::Text(message.into()),
        success: false,
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
