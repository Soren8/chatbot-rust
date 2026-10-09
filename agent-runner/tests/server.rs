use std::time::Duration;

use agent_runner::server::{serve, RunnerConfig};
use agent_runner::sandbox::SandboxMode;
use agent_runner::{PtyLimits, PtyManager};
use agent_runner_protocol::{
    encode_frame, CallId, EnvironmentSpec, FrameDecoder, FrameId, PtySessionId, RunnerBody,
    RunnerFrame, ThreadId, TurnId, PROTOCOL_VERSION,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use tokio::io::{duplex, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

fn frame(id: u64, body: RunnerBody) -> RunnerFrame {
    RunnerFrame {
        id: FrameId(id),
        reply_to: None,
        body,
    }
}

async fn send_frame<W: AsyncWrite + Unpin>(stream: &mut W, frame: &RunnerFrame) {
    stream
        .write_all(&encode_frame(frame).unwrap())
        .await
        .unwrap();
}

async fn recv_frame<R: AsyncRead + Unpin>(
    stream: &mut R,
    decoder: &mut FrameDecoder,
) -> RunnerFrame {
    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(frame) = decoder.next().unwrap() {
                return frame;
            }
            let mut buffer = [0; 4096];
            let count = stream.read(&mut buffer).await.unwrap();
            assert_ne!(count, 0, "runner closed connection");
            decoder.push(&buffer[..count]);
        }
    })
    .await
    .expect("runner response timeout")
}

async fn connect(
    credential: &str,
) -> (
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<Result<(), agent_runner::server::ServeError>>,
) {
    let (mut client, server) = duplex(64 * 1024);
    let ptys = PtyManager::new(PtyLimits::default());
    let config = RunnerConfig {
        credential: credential.to_owned(),
        shell: "/bin/sh".to_owned(),
        heartbeat: Duration::from_millis(100),
        sandbox: SandboxMode::Disabled,
        ..RunnerConfig::default()
    };
    let task = tokio::spawn(serve(server, config, ptys));
    send_frame(
        &mut client,
        &frame(
            1,
            RunnerBody::Hello {
                protocol_version: PROTOCOL_VERSION,
                runner_credential: credential.to_owned(),
            },
        ),
    )
    .await;
    (client, task)
}

#[tokio::test(flavor = "current_thread")]
async fn hello_reports_journal_orphans_only_once() {
    let dir = tempfile::tempdir().unwrap();
    let journal_path = dir.path().join("calls.log");
    std::fs::write(&journal_path, "lost-1\n").unwrap();
    let (journal, orphaned) = agent_runner::journal::CallJournal::open(&journal_path).unwrap();
    let orphaned = std::sync::Arc::new(std::sync::Mutex::new(orphaned));
    let mut config = RunnerConfig::new("secret");
    config.sandbox = SandboxMode::Disabled;
    config.journal = Some(journal);
    config.orphaned_calls = orphaned;

    for expected in [vec![CallId("lost-1".to_owned())], vec![]] {
        let (mut client, server) = duplex(64 * 1024);
        let task = tokio::spawn(serve(server, config.clone(), PtyManager::new(PtyLimits::default())));
        send_frame(
            &mut client,
            &frame(1, RunnerBody::Hello {
                protocol_version: PROTOCOL_VERSION,
                runner_credential: "secret".to_owned(),
            }),
        ).await;
        let RunnerBody::HelloReply { orphaned_calls, .. } =
            recv_frame(&mut client, &mut FrameDecoder::default()).await.body else {
                panic!("expected hello reply");
            };
        assert_eq!(orphaned_calls, expected);
        drop(client);
        assert!(timeout(Duration::from_secs(5), task).await.unwrap().unwrap().is_ok());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn handshake_accepts_valid_credential() {
    let (mut client, task) = connect("secret").await;
    let response = recv_frame(&mut client, &mut FrameDecoder::default()).await;
    assert!(matches!(response.body, RunnerBody::HelloReply { .. }));
    drop(client);
    assert!(timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .is_ok());
}

#[tokio::test(flavor = "current_thread")]
async fn handshake_rejects_invalid_credential() {
    let (mut client, server) = duplex(64 * 1024);
    let task = tokio::spawn(serve(
        server,
        RunnerConfig::new("secret"),
        PtyManager::new(PtyLimits::default()),
    ));
    send_frame(
        &mut client,
        &frame(
            1,
            RunnerBody::Hello {
                protocol_version: PROTOCOL_VERSION,
                runner_credential: "wrong".to_owned(),
            },
        ),
    )
    .await;
    let response = recv_frame(&mut client, &mut FrameDecoder::default()).await;
    assert!(
        matches!(response.body, RunnerBody::Error { ref code, .. } if code == "handshake_failed")
    );
    assert!(matches!(
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap(),
        Err(agent_runner::server::ServeError::HandshakeFailed)
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn pty_output_and_kill_round_trip() {
    let (mut client, task) = connect("secret").await;
    let mut decoder = FrameDecoder::default();
    assert!(matches!(
        recv_frame(&mut client, &mut decoder).await.body,
        RunnerBody::HelloReply { .. }
    ));
    send_frame(
        &mut client,
        &frame(
            2,
            RunnerBody::PtyOpen {
                session_id: PtySessionId("pty-loop".to_owned()),
                cwd: "/tmp".to_owned(),
                rows: 24,
                cols: 80,
            },
        ),
    )
    .await;
    send_frame(
        &mut client,
        &frame(
            3,
            RunnerBody::PtyWrite {
                session_id: PtySessionId("pty-loop".to_owned()),
                bytes: STANDARD.encode(b"printf runner-output\\n\n"),
            },
        ),
    )
    .await;
    let mut output = Vec::new();
    timeout(Duration::from_secs(5), async {
        loop {
            if let RunnerBody::PtyOutput { bytes, .. } =
                recv_frame(&mut client, &mut decoder).await.body
            {
                output.extend(STANDARD.decode(bytes).unwrap());
                if output.windows(13).any(|window| window == b"runner-output") {
                    break;
                }
            }
        }
    })
    .await
    .expect("PTY output timeout");
    assert!(output.windows(13).any(|window| window == b"runner-output"));
    send_frame(
        &mut client,
        &frame(
            4,
            RunnerBody::PtyKill {
                session_id: PtySessionId("pty-loop".to_owned()),
            },
        ),
    )
    .await;
    drop(client);
    assert!(timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .is_ok());
}

#[tokio::test(flavor = "current_thread")]
async fn unknown_pty_session_returns_error() {
    let (mut client, _task) = connect("secret").await;
    let mut decoder = FrameDecoder::default();
    assert!(matches!(
        recv_frame(&mut client, &mut decoder).await.body,
        RunnerBody::HelloReply { .. }
    ));
    send_frame(
        &mut client,
        &frame(
            2,
            RunnerBody::PtyKill {
                session_id: PtySessionId("missing".to_owned()),
            },
        ),
    )
    .await;
    let response = recv_frame(&mut client, &mut decoder).await;
    assert!(matches!(response.body, RunnerBody::Error { ref code, .. } if code == "pty_not_found"));
}

#[tokio::test(flavor = "current_thread")]
async fn tty_exec_session_survives_tool_cancellation() {
    let (mut client, task) = connect("secret").await;
    let mut decoder = FrameDecoder::default();
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().to_string_lossy().into_owned();

    let request_id = FrameId(2);
    send_frame(
        &mut client,
        &frame(
            request_id.0,
            RunnerBody::ToolCall {
                thread_id: ThreadId("thread-a".to_owned()),
                turn_id: TurnId("turn".to_owned()),
                call_id: CallId("tty-call".to_owned()),
                tool: "exec_command".to_owned(),
                input: json!({
                    "cmd":"read -r l; echo got:$l",
                    "tty":true,
                    "login":false,
                    "yield_time_ms":1500
                }),
                env: EnvironmentSpec {
                    cwd: cwd.clone(),
                    sandbox_profile: "workspace_write".into(),
                    network_policy: Value::Null,
                    env: Default::default(),
                    granted_overrides: Value::Null,
                },
                deadline: Value::Null,
            },
        ),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    send_frame(
        &mut client,
        &frame(
            3,
            RunnerBody::ToolCancel {
                call_id: CallId("tty-call".to_owned()),
            },
        ),
    )
    .await;

    let RunnerBody::ToolResult { output, .. } = recv_reply(&mut client, &mut decoder, request_id.0).await else {
        panic!("expected exec_command result");
    };
    assert!(output.success, "{:?}", output.model);
    let model = output.model.as_str().unwrap();
    assert!(model.contains("Process running with session ID "), "{model}");
    let start = model.find("Process running with session ID ").unwrap()
        + "Process running with session ID ".len();
    let session_id = model[start..].split_whitespace().next().unwrap().parse::<u64>().unwrap();

    send_frame(
        &mut client,
        &frame(
            4,
            RunnerBody::ToolCall {
                thread_id: ThreadId("thread-a".to_owned()),
                turn_id: TurnId("turn".to_owned()),
                call_id: CallId("tty-stdin".to_owned()),
                tool: "write_stdin".to_owned(),
                input: json!({
                    "session_id":session_id,
                    "chars":"x\n",
                    "yield_time_ms":2000
                }),
                env: EnvironmentSpec {
                    cwd,
                    sandbox_profile: "workspace_write".into(),
                    network_policy: Value::Null,
                    env: Default::default(),
                    granted_overrides: Value::Null,
                },
                deadline: Value::Null,
            },
        ),
    )
    .await;
    let RunnerBody::ToolResult { output, .. } = recv_reply(&mut client, &mut decoder, 4).await else {
        panic!("expected write_stdin result");
    };
    assert!(output.model.as_str().unwrap().contains("got:x"), "{:?}", output.model);
    drop(client);
    assert!(timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .is_ok());
}

#[tokio::test(flavor = "current_thread")]
async fn runner_sends_heartbeat() {
    let (mut client, _task) = connect("secret").await;
    let mut decoder = FrameDecoder::default();
    assert!(matches!(
        recv_frame(&mut client, &mut decoder).await.body,
        RunnerBody::HelloReply { .. }
    ));
    let response = recv_frame(&mut client, &mut decoder).await;
    assert!(matches!(response.body, RunnerBody::Heartbeat { .. }));
}

async fn recv_reply<R: AsyncRead + Unpin>(
    stream: &mut R,
    decoder: &mut FrameDecoder,
    id: u64,
) -> RunnerBody {
    loop {
        let frame = recv_frame(stream, decoder).await;
        if frame.reply_to == Some(FrameId(id)) {
            return frame.body;
        }
    }
}

fn git(dir: &std::path::Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args(args)
        .status()
        .unwrap();
    assert!(status.success());
}

#[tokio::test(flavor = "current_thread")]
async fn snapshot_restore_and_git_op_frames_reply() {
    let repo = tempfile::tempdir().unwrap();
    git(repo.path(), &["init", "-q"]);
    std::fs::write(repo.path().join("a.txt"), "one").unwrap();
    git(repo.path(), &["add", "a.txt"]);
    git(repo.path(), &["commit", "-q", "-m", "init"]);
    let worktree = repo.path().to_string_lossy().into_owned();

    let (mut client, _task) = connect("secret").await;
    let mut decoder = FrameDecoder::default();
    recv_frame(&mut client, &mut decoder).await;

    send_frame(
        &mut client,
        &frame(
            2,
            RunnerBody::Snapshot {
                worktree: worktree.clone(),
                ref_name: "refs/agent/snapshots/t/u1".into(),
            },
        ),
    )
    .await;
    let RunnerBody::SnapshotTaken { commit, .. } = recv_reply(&mut client, &mut decoder, 2).await
    else {
        panic!("expected snapshot reply");
    };

    std::fs::write(repo.path().join("a.txt"), "two").unwrap();
    std::fs::write(repo.path().join("new.txt"), "x").unwrap();
    send_frame(
        &mut client,
        &frame(
            3,
            RunnerBody::Restore {
                worktree: worktree.clone(),
                snapshot: commit,
                keep: vec![],
            },
        ),
    )
    .await;
    let body = recv_reply(&mut client, &mut decoder, 3).await;
    assert_eq!(
        body,
        RunnerBody::Restored {
            restored: vec!["a.txt".into()],
            deleted: vec!["new.txt".into()],
            skipped: vec![],
        }
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join("a.txt")).unwrap(),
        "one"
    );

    send_frame(
        &mut client,
        &frame(
            4,
            RunnerBody::GitOp {
                op: agent_runner_protocol::GitOpKind::Push {
                    worktree,
                    remote_branch: "--upload-pack=x".into(),
                    force: false,
                },
                token_ref: "secret-token".into(),
                ssh_credential: None,
            },
        ),
    )
    .await;
    let RunnerBody::Error { code, message } = recv_reply(&mut client, &mut decoder, 4).await else {
        panic!("expected git error");
    };
    assert_eq!(code, "git_failed");
    assert!(!message.contains("secret-token"));
}

#[tokio::test(flavor = "current_thread")]
async fn git_status_reports_branch_divergence_and_changes() {
    let repo = tempfile::tempdir().unwrap();
    git(repo.path(), &["init", "-q", "-b", "main"]);
    std::fs::write(repo.path().join("a.txt"), "one").unwrap();
    git(repo.path(), &["add", "a.txt"]);
    git(repo.path(), &["commit", "-q", "-m", "init"]);
    git(repo.path(), &["branch", "base"]);
    std::fs::write(repo.path().join("a.txt"), "two").unwrap();
    git(repo.path(), &["commit", "-q", "-am", "next"]);
    std::fs::write(repo.path().join("a.txt"), "three").unwrap();
    std::fs::write(repo.path().join("new.txt"), "x").unwrap();
    let worktree = repo.path().to_string_lossy().into_owned();

    let (mut client, _task) = connect("secret").await;
    let mut decoder = FrameDecoder::default();
    recv_frame(&mut client, &mut decoder).await;

    send_frame(
        &mut client,
        &frame(
            2,
            RunnerBody::GitStatus {
                worktree: worktree.clone(),
                base: Some("base".into()),
            },
        ),
    )
    .await;
    assert_eq!(
        recv_reply(&mut client, &mut decoder, 2).await,
        RunnerBody::GitStatusReport {
            branch: Some("main".into()),
            ahead: Some(1),
            behind: Some(0),
            changed: 2,
        }
    );

    send_frame(
        &mut client,
        &frame(
            3,
            RunnerBody::GitStatus {
                worktree,
                base: Some("origin/missing".into()),
            },
        ),
    )
    .await;
    assert_eq!(
        recv_reply(&mut client, &mut decoder, 3).await,
        RunnerBody::GitStatusReport {
            branch: Some("main".into()),
            ahead: None,
            behind: None,
            changed: 2,
        }
    );
}

#[tokio::test(flavor = "current_thread")]
async fn read_context_files_replies_with_docs_and_skills() {
    let repo = tempfile::tempdir().unwrap();
    std::fs::create_dir(repo.path().join(".git")).unwrap();
    std::fs::write(repo.path().join("AGENTS.md"), "be careful").unwrap();
    let skill = repo.path().join(".agents/skills/ship");
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(skill.join("SKILL.md"), "---\nname: ship\ndescription: Ship it\n---\n").unwrap();
    let cwd = repo.path().to_string_lossy().into_owned();

    let (mut client, _task) = connect("secret").await;
    let mut decoder = FrameDecoder::default();
    recv_frame(&mut client, &mut decoder).await;

    send_frame(
        &mut client,
        &frame(
            2,
            RunnerBody::ReadContextFiles {
                cwd: cwd.clone(),
                max_bytes: 1024,
            },
        ),
    )
    .await;
    let RunnerBody::ContextFilesReport {
        project_root,
        docs,
        skills,
        config,
        ..
    } = recv_reply(&mut client, &mut decoder, 2).await
    else {
        panic!("expected context files report");
    };
    assert_eq!(project_root.as_deref(), Some(cwd.as_str()));
    assert_eq!(docs.len(), 1);
    assert_eq!(docs[0].contents, "be careful");
    assert_eq!(skills.len(), 1);
    assert_eq!(skills[0].name, "ship");
    assert_eq!(config, None);
}
