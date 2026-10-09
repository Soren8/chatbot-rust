use std::path::Path;
use std::time::Duration;

use agent_runner::server::{RunnerConfig, serve};
use agent_runner::{PtyLimits, PtyManager};
use agent_runner_client::{ClientError, ClientOptions, PtyEvent, RunnerClient};
use agent_runner_protocol::{
    FrameDecoder, FrameId, GitOpKind, PROTOCOL_VERSION, RunnerBody, RunnerFrame, encode_frame,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};
use tokio::time::timeout;

fn client_options() -> ClientOptions {
    ClientOptions {
        request_timeout: Duration::from_secs(5),
        heartbeat_timeout: Duration::from_secs(1),
        git_timeout: Duration::from_secs(5),
    }
}

async fn real_runner(credential: &str) -> (RunnerClient, tokio::task::JoinHandle<()>) {
    let (client_stream, server_stream) = duplex(128 * 1024);
    let config = RunnerConfig {
        credential: credential.into(),
        shell: "/bin/sh".into(),
        heartbeat: Duration::from_millis(100),
        ..RunnerConfig::default()
    };
    let task = tokio::spawn(async move {
        let _ = serve(server_stream, config, PtyManager::new(PtyLimits::default())).await;
    });
    let (client, _) = RunnerClient::connect(client_stream, credential, client_options())
        .await
        .unwrap();
    (client, task)
}

fn git(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args(args)
        .status()
        .unwrap();
    assert!(status.success());
}

async fn write_frame<W: AsyncWrite + Unpin>(stream: &mut W, frame: RunnerFrame) {
    stream
        .write_all(&encode_frame(&frame).unwrap())
        .await
        .unwrap();
}

async fn read_frame<R: AsyncRead + Unpin>(
    stream: &mut R,
    decoder: &mut FrameDecoder,
) -> RunnerFrame {
    timeout(Duration::from_secs(3), async {
        loop {
            if let Some(frame) = decoder.next().unwrap() {
                return frame;
            }
            let mut bytes = [0; 4096];
            let count = stream.read(&mut bytes).await.unwrap();
            assert_ne!(count, 0);
            decoder.push(&bytes[..count]);
        }
    })
    .await
    .unwrap()
}

async fn fake_handshake<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> RunnerFrame {
    let mut decoder = FrameDecoder::default();
    let hello = read_frame(stream, &mut decoder).await;
    assert!(matches!(hello.body, RunnerBody::Hello { .. }));
    write_frame(
        stream,
        RunnerFrame {
            id: FrameId(1),
            reply_to: Some(hello.id),
            body: RunnerBody::HelloReply {
                protocol_version: PROTOCOL_VERSION,
                capabilities: serde_json::json!({}),
                tools: serde_json::json!([]),
                os: "test".into(),
                sandboxes: serde_json::json!([]),
                harnesses: serde_json::json!([]),
                orphaned_calls: vec![],
            },
        },
    )
    .await;
    hello
}

#[tokio::test(flavor = "current_thread")]
async fn handshake_returns_runner_info_and_rejects_wrong_credential() {
    let (client, task) = real_runner("secret").await;
    assert_eq!(client.is_connected(), true);
    assert_eq!(client.last_heartbeat().is_some(), true);
    drop(client);
    task.abort();

    let (client_stream, server_stream) = duplex(4096);
    let task = tokio::spawn(async move {
        let _ = serve(
            server_stream,
            RunnerConfig::new("secret"),
            PtyManager::new(PtyLimits::default()),
        )
        .await;
    });
    let error = match RunnerClient::connect(client_stream, "wrong", client_options()).await {
        Ok(_) => panic!("wrong credential unexpectedly connected"),
        Err(error) => error,
    };
    assert!(matches!(error, ClientError::Handshake(_)));
    task.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn pty_open_write_output_and_exit() {
    let (client, _task) = real_runner("secret").await;
    let mut pty = client.pty_open("pty-1", "/tmp", 24, 80).await.unwrap();
    client.pty_write("pty-1", b"echo hi\n").await.unwrap();
    let output = timeout(Duration::from_secs(5), async {
        loop {
            match pty.recv().await.unwrap() {
                PtyEvent::Output(bytes) if bytes.windows(2).any(|window| window == b"hi") => break,
                PtyEvent::Exited(_) => panic!("PTY exited before output"),
                _ => {}
            }
        }
    })
    .await;
    assert!(output.is_ok());
    client.pty_write("pty-1", b"exit\n").await.unwrap();
    let exit = timeout(Duration::from_secs(5), async {
        loop {
            if matches!(pty.recv().await, Some(PtyEvent::Exited(_))) {
                break;
            }
        }
    })
    .await;
    assert!(exit.is_ok());
}

#[tokio::test(flavor = "current_thread")]
async fn snapshot_restore_and_git_op_round_trip() {
    let repo = tempfile::tempdir().unwrap();
    git(repo.path(), &["init", "-q"]);
    std::fs::write(repo.path().join("a.txt"), "one").unwrap();
    git(repo.path(), &["add", "a.txt"]);
    git(repo.path(), &["commit", "-q", "-m", "init"]);

    let (client, _task) = real_runner("secret").await;
    let worktree = repo.path().to_string_lossy().into_owned();
    let (commit, _) = client
        .snapshot(&worktree, "refs/agent/snapshots/thread/turn")
        .await
        .unwrap();
    std::fs::write(repo.path().join("a.txt"), "two").unwrap();
    std::fs::write(repo.path().join("new.txt"), "x").unwrap();
    let (restored, deleted, skipped) = client.restore(&worktree, &commit, vec![]).await.unwrap();
    assert_eq!(restored, vec!["a.txt"]);
    assert_eq!(deleted, vec!["new.txt"]);
    assert!(skipped.is_empty());
    assert_eq!(
        std::fs::read_to_string(repo.path().join("a.txt")).unwrap(),
        "one"
    );

    let error = client
        .git_op(
            GitOpKind::Push {
                worktree,
                remote_branch: "missing-branch".into(),
                force: false,
            },
            "",
        )
        .await
        .unwrap_err();
    assert!(matches!(error, ClientError::Runner { code, .. } if code == "git_failed"));
}

#[tokio::test(flavor = "current_thread")]
async fn snapshot_diff_changes_and_prune_round_trip() {
    let repo = tempfile::tempdir().unwrap();
    git(repo.path(), &["init", "-q"]);
    std::fs::write(repo.path().join("a.txt"), "one\n").unwrap();
    git(repo.path(), &["add", "a.txt"]);
    git(repo.path(), &["commit", "-q", "-m", "init"]);

    let (client, _task) = real_runner("secret").await;
    let worktree = repo.path().to_string_lossy().into_owned();
    let (start, _) = client
        .snapshot(&worktree, "refs/agent/snapshots/thread/turn-1")
        .await
        .unwrap();
    std::fs::write(repo.path().join("a.txt"), "two\n").unwrap();
    std::fs::write(repo.path().join("new.txt"), "x\n").unwrap();

    let changes = client.snapshot_changes(&worktree, &start).await.unwrap();
    assert_eq!(changes, vec!["a.txt", "new.txt"]);

    let (end, _) = client
        .snapshot(&worktree, "refs/agent/snapshots/thread/turn-2")
        .await
        .unwrap();
    let (paths, patch) = client.snapshot_diff(&worktree, &start, &end).await.unwrap();
    assert_eq!(paths, vec!["a.txt", "new.txt"]);
    assert!(patch.contains("-one"), "{patch}");
    assert!(patch.contains("+two"), "{patch}");
    assert!(patch.contains("new.txt"), "{patch}");

    let deleted = client
        .prune_snapshots(&worktree, "refs/agent/snapshots/thread/", 1, 14 * 24 * 3600)
        .await
        .unwrap();
    assert_eq!(deleted.len(), 1);

    let error = client
        .snapshot_diff(&worktree, "not-a-commit", &end)
        .await
        .unwrap_err();
    assert!(matches!(error, ClientError::Runner { code, .. } if code == "git_failed"));
}

#[tokio::test(flavor = "current_thread")]
async fn fire_and_forget_errors_are_broadcast() {
    let (client, _task) = real_runner("secret").await;
    let mut errors = client.errors();
    client.pty_resize("missing-pty", 20, 80).await.unwrap();
    let error = timeout(Duration::from_secs(3), errors.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(error, ClientError::Runner { code, .. } if code == "pty_not_found"));
}

#[tokio::test(flavor = "current_thread")]
async fn heartbeat_watchdog_disconnects_and_fails_pending_requests() {
    let (mut fake, client_stream) = duplex(4096);
    let runner = tokio::spawn(async move {
        let hello = fake_handshake(&mut fake).await;
        let _ = read_frame(&mut fake, &mut FrameDecoder::default()).await;
        // Keep the frame id observed so the test confirms a request was sent.
        assert_eq!(hello.id, FrameId(1));
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let (client, _) = RunnerClient::connect(
        client_stream,
        "ignored-by-fake",
        ClientOptions {
            request_timeout: Duration::from_secs(5),
            heartbeat_timeout: Duration::from_millis(300),
            git_timeout: Duration::from_secs(5),
        },
    )
    .await
    .unwrap();
    let request_client = client.clone();
    let pending = tokio::spawn(async move {
        request_client
            .request(RunnerBody::Snapshot {
                worktree: "/tmp".into(),
                ref_name: "refs/test".into(),
            })
            .await
    });
    timeout(Duration::from_secs(2), client.closed())
        .await
        .unwrap();
    assert!(matches!(
        pending.await.unwrap(),
        Err(ClientError::Disconnected)
    ));
    runner.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn unissued_pty_output_is_a_protocol_violation() {
    let (mut fake, client_stream) = duplex(4096);
    let runner = tokio::spawn(async move {
        let hello = fake_handshake(&mut fake).await;
        write_frame(
            &mut fake,
            RunnerFrame {
                id: FrameId(2),
                reply_to: None,
                body: RunnerBody::PtyOutput {
                    session_id: agent_runner_protocol::PtySessionId("not-issued".into()),
                    bytes: "aGk=".into(),
                },
            },
        )
        .await;
        assert_eq!(hello.id, FrameId(1));
        tokio::time::sleep(Duration::from_millis(500)).await;
    });
    let (client, _) = RunnerClient::connect(client_stream, "ignored", client_options())
        .await
        .unwrap();
    timeout(Duration::from_secs(2), client.closed())
        .await
        .unwrap();
    assert!(!client.is_connected());
    runner.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn dropped_pty_stream_keeps_connection_alive() {
    let repo = tempfile::tempdir().unwrap();
    git(repo.path(), &["init", "-q"]);
    let (client, _task) = real_runner("secret").await;
    let pty = client.pty_open("pty-drop", "/tmp", 24, 80).await.unwrap();
    drop(pty);
    client
        .pty_write("pty-drop", b"yes | head -c 200000\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(client.is_connected());
    let worktree = repo.path().to_string_lossy().into_owned();
    client
        .snapshot(&worktree, "refs/agent/snapshots/t/1")
        .await
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn closed_resolves_after_runner_goes_away() {
    let (client, task) = real_runner("secret").await;
    task.abort();
    timeout(Duration::from_secs(3), client.closed())
        .await
        .unwrap();
    assert!(!client.is_connected());
    timeout(Duration::from_secs(1), client.closed())
        .await
        .unwrap();
}

async fn runner_with_claude(script: &str) -> (RunnerClient, tempfile::TempDir) {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fake-claude");
    std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (client_stream, server_stream) = duplex(128 * 1024);
    let config = RunnerConfig {
        credential: "secret".into(),
        heartbeat: Duration::from_millis(100),
        harnesses: agent_runner::harness::session::HarnessPrograms {
            claude: path.to_string_lossy().into_owned(),
            codex: "codex-not-installed".into(),
            opencode: "opencode-not-installed".into(),
            acp: "acp-not-installed".into(),
        },
        ..RunnerConfig::default()
    };
    tokio::spawn(async move {
        let _ = serve(server_stream, config, PtyManager::new(PtyLimits::default())).await;
    });
    let (client, _) = RunnerClient::connect(client_stream, "secret", client_options())
        .await
        .unwrap();
    (client, dir)
}

fn claude_payload() -> serde_json::Value {
    serde_json::json!({
        "turn_id":"turn-1","session_id":"session-1","first_turn":true,
        "permission_mode":"default","text":"hello"
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn harness_stream_yields_envelopes_until_exit() {
    let (client, _dir) = runner_with_claude(
        r#"printf '%s\n' '{"type":"result","subtype":"success","usage":{}}'"#,
    )
    .await;
    let mut stream = client
        .harness_start("h1", "claude", claude_payload())
        .await
        .unwrap();
    let mut bodies = Vec::new();
    timeout(Duration::from_secs(5), async {
        while let Some(event) = stream.recv().await {
            let envelope = event.unwrap();
            if envelope.get("exited").is_some() {
                break;
            }
            bodies.push(envelope["body"]["type"].as_str().unwrap_or("").to_owned());
        }
    })
    .await
    .unwrap();
    assert_eq!(bodies.first().map(String::as_str), Some("harness_session"));
    assert!(bodies.iter().any(|kind| kind == "turn_completed"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn harness_start_error_is_delivered_to_stream() {
    let (client, _dir) = runner_with_claude("true").await;
    let mut stream = client
        .harness_start("h1", "nonexistent", serde_json::json!({}))
        .await
        .unwrap();
    let first = timeout(Duration::from_secs(5), stream.recv())
        .await
        .unwrap()
        .expect("stream yields the start error");
    assert!(matches!(first, Err(ClientError::Runner { .. })));
    assert!(timeout(Duration::from_secs(5), stream.recv()).await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn harness_stop_ends_a_running_session() {
    let (client, _dir) = runner_with_claude(
        r#"printf '%s\n' '{"type":"system","subtype":"init","model":"sonnet"}'; sleep 30"#,
    )
    .await;
    let mut stream = client
        .harness_start("h1", "claude", claude_payload())
        .await
        .unwrap();
    let first = timeout(Duration::from_secs(5), stream.recv()).await.unwrap().unwrap().unwrap();
    assert_eq!(first["body"]["type"], "harness_session");
    client.harness_stop("h1").await.unwrap();
    let exited = timeout(Duration::from_secs(10), async {
        while let Some(event) = stream.recv().await {
            if event.unwrap().get("exited").is_some() {
                return true;
            }
        }
        false
    })
    .await
    .unwrap();
    assert!(exited);
}

#[tokio::test(flavor = "current_thread")]
async fn git_ops_outlast_the_request_timeout() {
    let (mut fake, client_stream) = duplex(4096);
    let runner = tokio::spawn(async move {
        fake_handshake(&mut fake).await;
        let request = read_frame(&mut fake, &mut FrameDecoder::default()).await;
        assert!(matches!(request.body, RunnerBody::GitOp { .. }));
        tokio::time::sleep(Duration::from_millis(800)).await;
        write_frame(
            &mut fake,
            RunnerFrame {
                id: FrameId(2),
                reply_to: Some(request.id),
                body: RunnerBody::GitOpDone,
            },
        )
        .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let (client, _) = RunnerClient::connect(
        client_stream,
        "ignored-by-fake",
        ClientOptions {
            request_timeout: Duration::from_millis(300),
            heartbeat_timeout: Duration::from_secs(5),
            git_timeout: Duration::from_secs(5),
        },
    )
    .await
    .unwrap();
    client
        .git_op(
            GitOpKind::Push {
                worktree: "/tmp".into(),
                remote_branch: "agent/branch".into(),
                force: false,
            },
            "",
        )
        .await
        .unwrap();
    runner.await.unwrap();
}
