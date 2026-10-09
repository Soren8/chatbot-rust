//! Wire-format, round-trip, and encrypted-log tests for agent threads.

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::json;

use crate::agent_log::{
    AgentLog, CustodyMode, NewThread, OpenedRecord, RuntimeKind, ThreadId, TurnId,
};
use crate::config::PrivacyLevel;
use crate::enc_key::EncryptionKey;

use super::*;

fn round_trip<T>(value: &T)
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let encoded = serde_json::to_value(value).unwrap();
    let decoded: T = serde_json::from_value(encoded).unwrap();
    assert_eq!(&decoded, value);
}
fn iid() -> ItemId {
    ItemId("t1-1".into())
}
fn usage() -> TokenUsage {
    TokenUsage::default()
}
fn item_variants() -> Vec<ThreadItem> {
    let status = ItemStatus::Completed;
    vec![
        ThreadItem::UserMessage {
            id: iid(),
            content: vec![
                UserInput::Text { text: "x".into() },
                UserInput::Image { url: "u".into() },
                UserInput::FileMention { path: "p".into() },
            ],
            kind: UserMessageKind::Initial,
        },
        ThreadItem::AgentMessage {
            id: iid(),
            text: "x".into(),
            phase: Some(MessagePhase::Final),
        },
        ThreadItem::Reasoning {
            id: iid(),
            summary: vec!["s".into()],
            content: Some(vec!["c".into()]),
        },
        ThreadItem::Plan {
            id: iid(),
            explanation: Some("e".into()),
            steps: vec![PlanStep {
                step: "s".into(),
                status: PlanStepStatus::Pending,
            }],
        },
        ThreadItem::CommandExecution {
            id: iid(),
            command: "c".into(),
            cwd: "/".into(),
            source: CommandSource::Agent,
            session_id: Some(1),
            tty: false,
            status,
            output: OutputRef::Inline { text: "o".into() },
            exit_code: Some(0),
            duration_ms: Some(1),
            sandbox: SandboxSummary {
                profile: "p".into(),
                network: false,
            },
        },
        ThreadItem::FileChange {
            id: iid(),
            changes: vec![FileChangeEntry {
                path: "p".into(),
                kind: FileChangeKind::Update { move_path: None },
                unified_diff: "d".into(),
            }],
            status,
        },
        ThreadItem::McpToolCall {
            id: iid(),
            server: "s".into(),
            tool: "t".into(),
            arguments: json!({}),
            status,
            result: Some(json!({"ok": true})),
            error: None,
            duration_ms: None,
        },
        ThreadItem::ToolCall {
            id: iid(),
            tool: "t".into(),
            namespace: None,
            arguments: json!({}),
            status,
            output: Some(ToolOutputPayload::Json { value: json!({}) }),
            duration_ms: None,
        },
        ThreadItem::WebSearch {
            id: iid(),
            query: "q".into(),
            results: vec![SearchResultSummary {
                title: "t".into(),
                url: "u".into(),
                snippet: None,
            }],
            status,
        },
        ThreadItem::ImageView {
            id: iid(),
            path: "p".into(),
        },
        ThreadItem::Approval {
            id: iid(),
            request: approval(),
            decision: Some(ReviewDecision::Approved),
            decided_by: None,
            decided_at_ms: None,
        },
        ThreadItem::UserInputRequest {
            id: iid(),
            questions: vec![question()],
            answers: Some(vec![Answer {
                question_id: "q".into(),
                selected: vec![],
                text: None,
            }]),
        },
        ThreadItem::SubagentCall {
            id: iid(),
            tool: CollabTool::SpawnAgent,
            target_paths: vec!["a".into()],
            prompt: None,
            states: vec![AgentStateSummary {
                path: "a".into(),
                status: "running".into(),
            }],
            status,
        },
        ThreadItem::ContextCompaction {
            id: iid(),
            phase: CompactionPhase::Started,
            tokens_before: 3,
            tokens_after: 2,
        },
        ThreadItem::Review {
            id: iid(),
            entered: true,
            review: Some(ReviewOutput {
                findings: vec![json!({})],
                summary: None,
            }),
        },
        ThreadItem::Hook {
            id: iid(),
            event: HookEvent("e".into()),
            status,
            output: None,
        },
        ThreadItem::TerminalSession {
            id: iid(),
            session_id: TerminalId("t".into()),
            title: "t".into(),
            status,
        },
        ThreadItem::Notice {
            id: iid(),
            level: NoticeLevel::Info,
            text: "n".into(),
        },
        ThreadItem::Unknown {
            id: iid(),
            kind: "k".into(),
            payload: json!({}),
        },
    ]
}
fn approval() -> ApprovalRequest {
    ApprovalRequest {
        id: crate::agent_log::RequestId::new(),
        thread_id: ThreadId::new(),
        turn_id: TurnId::new(),
        agent_path: None,
        kind: ApprovalKind::Exec {
            argv: vec!["true".into()],
            cwd: "/".into(),
            reason: None,
            proposed_prefix: None,
        },
        policy_version: 1,
        sandbox_profile: "p".into(),
        cwd: "/".into(),
        created_at_ms: 1,
        expires_at_ms: None,
    }
}
fn question() -> Question {
    Question {
        id: "q".into(),
        header: Some("h".into()),
        question: "Q?".into(),
        options: vec![QuestionOption {
            label: "yes".into(),
            description: None,
        }],
        multi_select: false,
        allow_free_text: None,
    }
}
fn turn() -> TurnSummary {
    TurnSummary {
        id: TurnId::new(),
        ordinal: 1,
        status: TurnStatus::Completed,
        started_at_ms: 1,
        completed_at_ms: Some(2),
        usage: usage(),
        model: "m".into(),
    }
}
fn thread_summary() -> ThreadSummary {
    ThreadSummary {
        id: ThreadId::new(),
        runtime: RuntimeKind::Native,
        privacy: "private".into(),
        custody: CustodyMode::Attended,
        parent_thread_id: None,
        agent_path: None,
        settings: ThreadSettings {
            model: "m".into(),
            reasoning_effort: None,
            collaboration_mode: None,
            permission_profile: None,
            model_profile: None,
        },
        status: crate::agent_log::ThreadStatus::Idle,
        created_at_ms: 1,
        updated_at_ms: 2,
    }
}
fn event_variants() -> Vec<EventBody> {
    let item = item_variants().remove(0);
    vec![
        EventBody::ThreadStarted {
            thread: thread_summary(),
        },
        EventBody::ThreadSettingsChanged {
            settings: ThreadSettings {
                model: "m".into(),
                reasoning_effort: None,
                collaboration_mode: None,
                permission_profile: None,
                model_profile: None,
            },
        },
        EventBody::ThreadStatusChanged {
            status: crate::agent_log::ThreadStatus::Idle,
        },
        EventBody::TurnStarted { turn: turn() },
        EventBody::TurnCompleted { turn: turn() },
        EventBody::TurnDiff {
            unified_diff: "d".into(),
            exact: true,
        },
        EventBody::TokenCount {
            last: usage(),
            total: usage(),
            context_window: None,
        },
        EventBody::RateLimits {
            snapshot: RateLimitSnapshot {
                primary_used_percent: None,
                secondary_used_percent: Some(2.0),
                resets_at_ms: None,
            },
        },
        EventBody::ItemStarted { item: item.clone() },
        EventBody::ItemUpdated { item: item.clone() },
        EventBody::ItemCompleted { item },
        EventBody::AgentMessageDelta {
            item_id: iid(),
            delta: "d".into(),
        },
        EventBody::ReasoningDelta {
            item_id: iid(),
            summary_index: 0,
            delta: "d".into(),
        },
        EventBody::CommandOutputDelta {
            item_id: iid(),
            stream: OutputStream::Stdout,
            chunk: vec![0, 1, 255],
        },
        EventBody::ToolInputDelta {
            item_id: iid(),
            delta: "d".into(),
        },
        EventBody::ApprovalRequested {
            request: approval(),
        },
        EventBody::ApprovalResolved {
            request_id: crate::agent_log::RequestId::new(),
            decision: ReviewDecision::Abort,
        },
        EventBody::UserInputRequested {
            request_id: crate::agent_log::RequestId::new(),
            questions: vec![question()],
        },
        EventBody::UserInputAnswered {
            request_id: crate::agent_log::RequestId::new(),
        },
        EventBody::ClientToolCall {
            request_id: crate::agent_log::RequestId::new(),
            tool: "t".into(),
            arguments: json!({}),
        },
        EventBody::StreamError {
            message: "e".into(),
            retrying_in_ms: None,
            attempt: 1,
        },
        EventBody::Warning {
            message: "w".into(),
        },
        EventBody::Error {
            error: TurnError::BudgetExceeded,
        },
        EventBody::EventsLost {
            from_seq: 1,
            to_seq: 2,
        },
        EventBody::HistoryAppend {
            items: vec![HistoryRecord {
                item: json!({"role": "user", "content": "hello"}),
                provider: Some("openai".into()),
            }],
        },
        EventBody::HistoryReplace {
            items: vec![HistoryRecord {
                item: json!({"role": "assistant", "content": "hi"}),
                provider: None,
            }],
            reason: ReplaceReason::Compaction,
        },
        EventBody::HarnessSession {
            harness: "claude".into(),
            session: "s".into(),
        },
        EventBody::RepositoryAttached {
            repository: ThreadRepository {
                trusted: false,
                connection_id: uuid::Uuid::nil(),
                owner: "octo".into(),
                name: "repo".into(),
                base_branch: "main".into(),
                branch: "agent/1".into(),
                private: true,
            },
        },
        EventBody::PullRequestCreated {
            number: 7,
            url: "https://github.com/octo/repo/pull/7".into(),
            head: "agent/1".into(),
            base: "main".into(),
        },
        EventBody::Heartbeat,
    ]
}

#[test]
fn repository_events_are_durable_and_visible() {
    let body = EventBody::PullRequestCreated {
        number: 7,
        url: "https://github.com/octo/repo/pull/7".into(),
        head: "agent/1".into(),
        base: "main".into(),
    };
    assert_eq!(
        serde_json::to_value(&body).unwrap(),
        json!({"type":"pull_request_created","number":7,"url":"https://github.com/octo/repo/pull/7","head":"agent/1","base":"main"})
    );
    assert!(body.is_client_visible());
    assert!(body.is_lifecycle());
}

#[test]
fn harness_session_is_persisted_but_hidden_from_clients() {
    let body = EventBody::HarnessSession {
        harness: "codex".into(),
        session: "thread-9".into(),
    };
    assert_eq!(
        serde_json::to_value(&body).unwrap(),
        json!({"type":"harness_session","harness":"codex","session":"thread-9"})
    );
    assert!(body.is_persisted());
    assert!(!body.is_client_visible());
    assert!(!body.is_lifecycle());
}

#[test]
fn json_wire_shapes_are_pinned() {
    let item = ThreadItem::AgentMessage {
        id: iid(),
        text: "answer".into(),
        phase: Some(MessagePhase::Final),
    };
    assert_eq!(
        serde_json::to_value(EventBody::ItemCompleted { item }).unwrap(),
        json!({"type":"item_completed","item":{"type":"agent_message","id":"t1-1","text":"answer","phase":"final"}})
    );
    assert_eq!(
        serde_json::to_value(EventBody::AgentMessageDelta {
            item_id: iid(),
            delta: "d".into()
        })
        .unwrap(),
        json!({"type":"agent_message_delta","item_id":"t1-1","delta":"d"})
    );
    assert_eq!(
        serde_json::to_value(EventBody::CommandOutputDelta {
            item_id: iid(),
            stream: OutputStream::Stderr,
            chunk: vec![b'h', b'i']
        })
        .unwrap(),
        json!({"type":"command_output_delta","item_id":"t1-1","stream":"stderr","chunk":"aGk="})
    );
    let req = approval();
    let expected_request = json!({
        "id": req.id,
        "thread_id": req.thread_id,
        "turn_id": req.turn_id,
        "kind": {"type": "exec", "argv": ["true"], "cwd": "/"},
        "policy_version": 1,
        "sandbox_profile": "p",
        "cwd": "/",
        "created_at_ms": 1
    });
    let approval_json =
        serde_json::to_value(EventBody::ApprovalRequested { request: req }).unwrap();
    assert_eq!(
        approval_json,
        json!({"type": "approval_requested", "request": expected_request})
    );
    let failed = TurnSummary {
        id: TurnId::new(),
        ordinal: 1,
        status: TurnStatus::Failed(TurnError::UsageLimit { resets_at_ms: None }),
        started_at_ms: 1,
        completed_at_ms: Some(2),
        usage: usage(),
        model: "m".into(),
    };
    let value = serde_json::to_value(EventBody::TurnCompleted { turn: failed }).unwrap();
    assert_eq!(value["turn"]["status"]["status"], json!("failed"));
    assert_eq!(
        value["turn"]["status"]["error"]["type"],
        json!("usage_limit")
    );
    assert_eq!(
        serde_json::to_value(EventOrigin::Adapter("codex".into())).unwrap(),
        json!("adapter:codex")
    );
}

#[test]
fn every_item_and_event_round_trips() {
    for item in item_variants() {
        round_trip(&item);
    }
    for event in event_variants() {
        round_trip(&event);
    }
}

#[test]
fn codec_round_trips_through_agent_log() {
    let dir = tempfile::tempdir().unwrap();
    let log = AgentLog::open(dir.path()).unwrap();
    let key = EncryptionKey::from_header_value("test-key").unwrap();
    let (index, run_key) = log
        .create_thread(
            NewThread {
                owner: "alice".into(),
                conversation_id: None,
                runtime: RuntimeKind::Native,
                privacy: PrivacyLevel::Private,
                custody: CustodyMode::Attended,
                parent_thread_id: None,
                agent_path: None,
            },
            &key,
            1,
        )
        .unwrap();
    let bodies = vec![
        EventBody::TurnStarted { turn: turn() },
        EventBody::AgentMessageDelta {
            item_id: iid(),
            delta: "x".into(),
        },
        EventBody::TurnCompleted { turn: turn() },
    ];
    let origin = EventOrigin::Native;
    let records: Vec<_> = bodies
        .iter()
        .map(|b| codec::encode(None, 10, origin.clone(), b.clone()).unwrap())
        .collect();
    log.append(
        "alice",
        index.id,
        &run_key,
        &records,
        codec::durability(&bodies[0]),
        11,
    )
    .unwrap();
    let read = log.read("alice", index.id, &run_key, 0, 10).unwrap();
    for (i, (record, body)) in read.iter().zip(bodies).enumerate() {
        assert_eq!(
            codec::decode(index.id, record).unwrap(),
            ThreadEvent {
                seq: i as u64 + 1,
                thread_id: index.id,
                turn_id: None,
                ts_ms: 10,
                origin: origin.clone(),
                body
            }
        );
    }
    assert_eq!(
        codec::encode(None, 0, EventOrigin::Native, EventBody::Heartbeat),
        Err(CodecError::NotPersisted)
    );
    assert_eq!(
        codec::decode(
            index.id,
            &OpenedRecord {
                seq: 1,
                kind: 9,
                plaintext: vec![]
            }
        ),
        Err(CodecError::UnknownKind(9))
    );
}

#[test]
fn item_ids_and_event_origin_wire_forms() {
    assert_eq!(ItemId::for_turn(12, 4).to_string(), "t12-4");
    for (wire, origin) in [
        ("native", EventOrigin::Native),
        ("control", EventOrigin::Control),
        ("adapter:codex", EventOrigin::Adapter("codex".into())),
    ] {
        assert_eq!(
            serde_json::from_str::<EventOrigin>(&format!("\"{wire}\"")).unwrap(),
            origin
        );
    }
    assert!(serde_json::from_str::<EventOrigin>("\"adapter:\"").is_err());
    assert!(serde_json::from_str::<EventOrigin>("\"bogus\"").is_err());
}
