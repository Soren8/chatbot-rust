use std::sync::Arc;

use chatbot_agent::requests::ApprovalBroker;
use chatbot_core::{
    agent_log::{AgentLog, NewThread, RequestId, RuntimeKind, TurnId},
    agent_thread::{ApprovalKind, ApprovalRequest, ReviewDecision},
    config::PrivacyLevel,
    enc_key::EncryptionKey,
};
use chatbot_server::threads::requests::ServerRequestBroker;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approval_broker_persists_decisions_and_cancels_turns() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(AgentLog::open(dir.path()).unwrap());
    let key = EncryptionKey::from_header_value("approval-broker-key").unwrap();
    let (thread, _) = log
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
    let broker = Arc::new(ServerRequestBroker::new(
        "alice".into(),
        thread.id,
        log.clone(),
    ));
    let request_id = RequestId::new();
    let request = ApprovalRequest {
        id: request_id,
        thread_id: thread.id,
        turn_id: TurnId::new(),
        agent_path: None,
        kind: ApprovalKind::McpTool {
            server: "srv".into(),
            tool: "tool".into(),
            args: serde_json::json!({}),
        },
        policy_version: 1,
        sandbox_profile: "default".into(),
        cwd: "/".into(),
        created_at_ms: 1,
        expires_at_ms: None,
    };
    let future = broker.request_approval(request);
    assert_eq!(broker.pending().unwrap()[0].kind, "approval");
    assert!(broker.decide(request_id, ReviewDecision::Approved).unwrap());
    assert!(!broker.decide(request_id, ReviewDecision::Approved).unwrap());
    assert_eq!(future.await.unwrap(), ReviewDecision::Approved);
    assert!(broker.pending().unwrap().is_empty());

    let turn_id = TurnId::new();
    let request_id = RequestId::new();
    let request = ApprovalRequest {
        id: request_id,
        thread_id: thread.id,
        turn_id,
        agent_path: None,
        kind: ApprovalKind::McpTool {
            server: "srv".into(),
            tool: "tool".into(),
            args: serde_json::json!({}),
        },
        policy_version: 1,
        sandbox_profile: "default".into(),
        cwd: "/".into(),
        created_at_ms: 1,
        expires_at_ms: None,
    };
    let future = broker.request_approval(request);
    broker.cancel_turn(turn_id);
    assert!(future.await.is_err());
    assert!(broker.pending().unwrap().is_empty());
}
