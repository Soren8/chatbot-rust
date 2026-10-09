use agent_runner_protocol::*;
use serde_json::json;
use std::collections::BTreeMap;

fn frame(body: RunnerBody) -> RunnerFrame {
    RunnerFrame {
        id: FrameId(1),
        reply_to: None,
        body,
    }
}

fn env() -> EnvironmentSpec {
    EnvironmentSpec {
        cwd: "/work".into(),
        sandbox_profile: "workspace_write".into(),
        network_policy: json!({}),
        env: BTreeMap::new(),
        granted_overrides: json!([]),
    }
}

#[test]
fn serde_round_trip_every_variant_and_tool_call_shape() {
    let variants = vec![
        RunnerBody::Hello {
            protocol_version: 1,
            runner_credential: "secret".into(),
        },
        RunnerBody::ToolCall {
            thread_id: ThreadId("t".into()),
            turn_id: TurnId("u".into()),
            call_id: CallId("c".into()),
            tool: "exec_command".into(),
            input: json!({"cmd":"true"}),
            env: env(),
            deadline: json!(123),
        },
        RunnerBody::ToolCancel {
            call_id: CallId("c".into()),
        },
        RunnerBody::PtyOpen {
            session_id: PtySessionId("p".into()),
            cwd: "/work".into(),
            rows: 40,
            cols: 120,
        },
        RunnerBody::PtyWrite {
            session_id: PtySessionId("p".into()),
            bytes: "YWJj".into(),
        },
        RunnerBody::PtyResize {
            session_id: PtySessionId("p".into()),
            rows: 24,
            cols: 80,
        },
        RunnerBody::PtyKill {
            session_id: PtySessionId("p".into()),
        },
        RunnerBody::ReadContextFiles {
            cwd: "/work".into(),
            max_bytes: 32768,
        },
        RunnerBody::Snapshot {
            worktree: "w".into(),
            ref_name: "refs/agent/snapshots/t/u".into(),
        },
        RunnerBody::Restore {
            worktree: "w".into(),
            snapshot: "s".into(),
            keep: vec!["big.bin".into()],
        },
        RunnerBody::SnapshotDiff {
            worktree: "w".into(),
            from: "a".into(),
            to: "b".into(),
        },
        RunnerBody::SnapshotChanges {
            worktree: "w".into(),
            snapshot: "a".into(),
        },
        RunnerBody::PruneSnapshots {
            worktree: "w".into(),
            prefix: "refs/agent/snapshots/t/".into(),
            keep_latest: 50,
            max_age_secs: 1_209_600,
        },
        RunnerBody::SnapshotTaken {
            commit: "c".into(),
            not_restorable: vec![],
        },
        RunnerBody::SnapshotDiffReport {
            paths: vec!["a".into()],
            patch: "diff".into(),
        },
        RunnerBody::SnapshotChangesReport {
            paths: vec!["a".into()],
        },
        RunnerBody::SnapshotsPruned {
            deleted: vec!["refs/agent/snapshots/t/u".into()],
        },
        RunnerBody::Restored {
            restored: vec!["a".into()],
            deleted: vec![],
            skipped: vec![],
        },
        RunnerBody::GitOpDone,
        RunnerBody::HarnessStart {
            harness_session_id: HarnessSessionId("h".into()),
            harness: "codex".into(),
            payload: json!({}),
        },
        RunnerBody::HarnessInput {
            harness_session_id: HarnessSessionId("h".into()),
            input: json!({}),
        },
        RunnerBody::HarnessAnswer {
            harness_session_id: HarnessSessionId("h".into()),
            request_id: "r".into(),
            answer: json!(true),
        },
        RunnerBody::HarnessStop {
            harness_session_id: HarnessSessionId("h".into()),
        },
        RunnerBody::GitOp {
            op: GitOpKind::Clone {
                url: "https://github.com/a/b".into(),
                dest: "/work/b".into(),
                branch: None,
                filter: "blob:none".into(),
            },
            token_ref: "tok".into(),
            ssh_credential: None,
        },
        RunnerBody::GitOp {
            op: GitOpKind::Fetch {
                repo: "/work/b".into(),
            },
            token_ref: "tok".into(),
            ssh_credential: None,
        },
        RunnerBody::GitOp {
            op: GitOpKind::Push {
                worktree: "w".into(),
                remote_branch: "agent/x".into(),
                force: false,
            },
            token_ref: "tok".into(),
            ssh_credential: None,
        },
        RunnerBody::HelloReply {
            protocol_version: 1,
            capabilities: json!({}),
            tools: json!([]),
            os: "linux".into(),
            sandboxes: json!([]),
            harnesses: json!([]),
            orphaned_calls: vec![],
        },
        RunnerBody::ToolProgress {
            call_id: CallId("c".into()),
            kind: "output".into(),
            payload: json!("hi"),
        },
        RunnerBody::ToolResult {
            call_id: CallId("c".into()),
            output: ToolOutput {
                model: json!("ok"),
                item: json!({}),
                success: true,
                history_token_cap: None,
            },
        },
        RunnerBody::ApprovalNeeded {
            call_id: CallId("c".into()),
            request: json!({}),
        },
        RunnerBody::HarnessEvent {
            harness_session_id: HarnessSessionId("h".into()),
            envelope: json!({}),
        },
        RunnerBody::ModelRequest {
            harness_session_id: HarnessSessionId("h".into()),
            request: json!({}),
        },
        RunnerBody::Heartbeat {
            load: json!({}),
            active_calls: vec![],
        },
        RunnerBody::PtyOutput {
            session_id: PtySessionId("p".into()),
            bytes: "YWJj".into(),
        },
        RunnerBody::PtyExited {
            session_id: PtySessionId("p".into()),
            exit_code: Some(0),
        },
        RunnerBody::Error {
            code: "oops".into(),
            message: "bad".into(),
        },
    ];
    for body in variants {
        let encoded = serde_json::to_vec(&body).unwrap();
        assert_eq!(
            serde_json::from_slice::<RunnerBody>(&encoded).unwrap(),
            body
        );
    }
    let body = RunnerBody::ToolCall {
        thread_id: ThreadId("t1".into()),
        turn_id: TurnId("u1".into()),
        call_id: CallId("c1".into()),
        tool: "exec_command".into(),
        input: json!({"cmd":"pwd"}),
        env: env(),
        deadline: json!(1000),
    };
    assert_eq!(
        serde_json::to_value(body).unwrap(),
        json!({"type":"tool_call","thread_id":"t1","turn_id":"u1","call_id":"c1","tool":"exec_command","input":{"cmd":"pwd"},"env":{"cwd":"/work","sandbox_profile":"workspace_write","network_policy":{},"env":{},"granted_overrides":[]},"deadline":1000})
    );
}

#[test]
fn framing_handles_arbitrary_chunks_and_truncation() {
    let original = frame(RunnerBody::Error {
        code: "x".into(),
        message: "y".into(),
    });
    let bytes = encode_frame(&original).unwrap();
    let mut decoder = FrameDecoder::default();
    for (i, byte) in bytes.iter().enumerate() {
        decoder.push(&[*byte]);
        let result = decoder.next().unwrap();
        if i + 1 < bytes.len() {
            assert!(result.is_none());
        } else {
            assert_eq!(result, Some(original.clone()));
        }
    }
    let mut decoder = FrameDecoder::default();
    decoder.push(&bytes[..5]);
    assert!(decoder.next().unwrap().is_none());
    decoder.push(&bytes[5..]);
    assert_eq!(decoder.next().unwrap(), Some(original));
}

#[test]
fn rejects_oversize_frame() {
    let mut decoder = FrameDecoder::default();
    decoder.push(&((MAX_FRAME_BYTES as u32 + 1).to_be_bytes()));
    assert!(matches!(decoder.next(), Err(FrameError::TooLarge)));
}

#[test]
fn validates_ids_directions_and_output_caps() {
    let mut ids = IssuedIds::default();
    assert_eq!(
        ids.validate_inbound(&RunnerBody::ToolResult {
            call_id: CallId("missing".into()),
            output: ToolOutput {
                model: json!(null),
                item: json!(null),
                success: false,
                history_token_cap: None
            }
        }),
        Err(ProtocolViolation::UnknownCall)
    );
    assert_eq!(
        ids.validate_inbound(&RunnerBody::PtyOutput {
            session_id: PtySessionId("missing".into()),
            bytes: String::new()
        }),
        Err(ProtocolViolation::UnknownPty)
    );
    assert_eq!(
        ids.validate_inbound(&RunnerBody::HarnessEvent {
            harness_session_id: HarnessSessionId("missing".into()),
            envelope: json!({})
        }),
        Err(ProtocolViolation::UnknownHarness)
    );
    ids.issue_call(CallId("c".into()));
    ids.issue_pty(PtySessionId("p".into()));
    ids.issue_harness(HarnessSessionId("h".into()));
    assert_eq!(
        ids.validate_inbound(&RunnerBody::ToolProgress {
            call_id: CallId("c".into()),
            kind: "output".into(),
            payload: json!("x".repeat(MAX_OUTPUT_CHUNK_BYTES + 1))
        }),
        Err(ProtocolViolation::OversizeChunk)
    );
    for _ in 0..17 {
        ids.validate_inbound(&RunnerBody::ToolProgress {
            call_id: CallId("c".into()),
            kind: "output".into(),
            payload: json!("x".repeat(60_000)),
        })
        .unwrap();
    }
    assert_eq!(
        ids.validate_inbound(&RunnerBody::ToolProgress {
            call_id: CallId("c".into()),
            kind: "output".into(),
            payload: json!("x".repeat(40_000))
        }),
        Err(ProtocolViolation::BufferLimit)
    );
    ids.release_output(&CallId("c".into()), 600_000);
    ids.validate_inbound(&RunnerBody::ToolProgress {
        call_id: CallId("c".into()),
        kind: "output".into(),
        payload: json!("x".repeat(40_000)),
    })
    .unwrap();
    ids.close_pty(&PtySessionId("p".into()));
    assert_eq!(
        ids.validate_inbound(&RunnerBody::PtyExited {
            session_id: PtySessionId("p".into()),
            exit_code: Some(0),
        }),
        Err(ProtocolViolation::UnknownPty)
    );
    ids.complete_call(&CallId("c".into()));
    assert_eq!(
        ids.validate_inbound(&RunnerBody::ToolResult {
            call_id: CallId("c".into()),
            output: ToolOutput {
                model: json!(null),
                item: json!(null),
                success: true,
                history_token_cap: None
            }
        }),
        Err(ProtocolViolation::UnknownCall)
    );
    assert_eq!(
        ids.validate_inbound(&RunnerBody::ToolCall {
            thread_id: ThreadId("t".into()),
            turn_id: TurnId("u".into()),
            call_id: CallId("c".into()),
            tool: "x".into(),
            input: json!({}),
            env: env(),
            deadline: json!(0)
        }),
        Err(ProtocolViolation::Direction)
    );
}
