use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use chatbot_agent::{
    approval::ApprovalGate,
    model::{CallId, ToolOutputPayload, ToolSpec},
    registry::ToolHandler,
    requests::{ApprovalBroker, ApprovalFuture},
    sink::EventSink,
    tools::{ToolFuture, ToolInvocation, ToolPayload, ToolResult},
};
use chatbot_core::{
    agent_log::{ThreadId, TurnId},
    agent_thread::{ApprovalKind, ApprovalRequest, ReviewDecision},
};
use tokio_util::sync::CancellationToken;

#[allow(dead_code)]
mod common;

struct Broker {
    decision: ReviewDecision,
    requests: AtomicUsize,
}
impl ApprovalBroker for Broker {
    fn request_approval(&self, _: ApprovalRequest) -> ApprovalFuture {
        self.requests.fetch_add(1, Ordering::SeqCst);
        let decision = self.decision.clone();
        Box::pin(async move { Ok(decision) })
    }
}

struct Handler(AtomicUsize);
impl ToolHandler for Handler {
    fn spec(&self) -> ToolSpec {
        ToolSpec::Function {
            name: "tool".into(),
            description: None,
            parameters: serde_json::json!({}),
            strict: true,
        }
    }
    fn parallel_safe(&self) -> bool {
        true
    }
    fn handle(&self, _: ToolInvocation, _: Arc<dyn EventSink>, _: CancellationToken) -> ToolFuture {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            ToolResult {
                output: ToolOutputPayload::Text("ok".into()),
                success: true,
            }
        })
    }
}

fn call() -> ToolInvocation {
    ToolInvocation {
        turn_id: TurnId::new(),
        call_id: CallId("call".into()),
        name: "tool".into(),
        payload: ToolPayload::Function {
            arguments: "{}".into(),
        },
    }
}

fn gate(inner: Arc<Handler>, broker: Arc<Broker>, timeout: Duration) -> ApprovalGate {
    ApprovalGate::new(
        inner,
        broker,
        timeout,
        |_| ApprovalKind::McpTool {
            server: "srv".into(),
            tool: "tool".into(),
            args: serde_json::json!({}),
        },
        ThreadId::new(),
        "sandbox",
        "/tmp",
    )
}

#[tokio::test]
async fn approval_invokes_inner_and_denial_does_not() {
    let handler = Arc::new(Handler(AtomicUsize::new(0)));
    let approved = gate(
        handler.clone(),
        Arc::new(Broker {
            decision: ReviewDecision::Approved,
            requests: AtomicUsize::new(0),
        }),
        Duration::from_secs(1),
    );
    let sink: Arc<dyn EventSink> = Arc::new(crate::common::RecordingSink::default());
    assert!(
        approved
            .handle(call(), sink.clone(), CancellationToken::new())
            .await
            .success
    );
    let denied = gate(
        handler.clone(),
        Arc::new(Broker {
            decision: ReviewDecision::Denied { reason: None },
            requests: AtomicUsize::new(0),
        }),
        Duration::from_secs(1),
    );
    assert!(
        !denied
            .handle(call(), sink, CancellationToken::new())
            .await
            .success
    );
    assert_eq!(handler.0.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn session_approval_only_prompts_once() {
    let handler = Arc::new(Handler(AtomicUsize::new(0)));
    let broker = Arc::new(Broker {
        decision: ReviewDecision::ApprovedForSession,
        requests: AtomicUsize::new(0),
    });
    let gate = gate(handler.clone(), broker.clone(), Duration::from_secs(1));
    let sink: Arc<dyn EventSink> = Arc::new(crate::common::RecordingSink::default());
    assert!(
        gate.handle(call(), sink.clone(), CancellationToken::new())
            .await
            .success
    );
    assert!(
        gate.handle(call(), sink, CancellationToken::new())
            .await
            .success
    );
    assert_eq!(broker.requests.load(Ordering::SeqCst), 1);
    assert_eq!(handler.0.load(Ordering::SeqCst), 2);
}

struct PendingBroker;
impl ApprovalBroker for PendingBroker {
    fn request_approval(&self, _: ApprovalRequest) -> ApprovalFuture {
        Box::pin(std::future::pending())
    }
}

#[tokio::test]
async fn timeout_denies_execution() {
    let handler = Arc::new(Handler(AtomicUsize::new(0)));
    let gate = ApprovalGate::new(
        handler.clone(),
        Arc::new(PendingBroker),
        Duration::ZERO,
        |_| ApprovalKind::McpTool {
            server: "srv".into(),
            tool: "tool".into(),
            args: serde_json::json!({}),
        },
        ThreadId::new(),
        "sandbox",
        "/tmp",
    );
    let sink = Arc::new(crate::common::RecordingSink::default());
    assert!(
        !gate
            .handle(call(), sink.clone(), CancellationToken::new())
            .await
            .success
    );
    assert_eq!(handler.0.load(Ordering::SeqCst), 0);
    assert!(sink.events.lock().unwrap().iter().any(|event| matches!(
        event,
        chatbot_core::agent_thread::EventBody::ApprovalResolved {
            decision: ReviewDecision::TimedOut,
            ..
        }
    )));
}
