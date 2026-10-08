use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use agent_runner::harness::session::HarnessPrograms;
use agent_runner::server::{serve, RunnerConfig};
use agent_runner::{PtyLimits, PtyManager};
use agent_runner_protocol::{
    encode_frame, FrameDecoder, FrameId, HarnessSessionId, RunnerBody, RunnerFrame,
    PROTOCOL_VERSION,
};
use serde_json::{json, Value};
use tokio::io::{duplex, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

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
    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(frame) = decoder.next().unwrap() {
                return frame;
            }
            let mut bytes = [0; 4096];
            let count = stream.read(&mut bytes).await.unwrap();
            assert_ne!(count, 0, "runner closed connection");
            decoder.push(&bytes[..count]);
        }
    })
    .await
    .unwrap()
}

async fn connect(
    programs: HarnessPrograms,
) -> (
    tokio::io::DuplexStream,
    FrameDecoder,
    tokio::task::JoinHandle<Result<(), agent_runner::server::ServeError>>,
) {
    let (mut client, server) = duplex(64 * 1024);
    let config = RunnerConfig {
        credential: "secret".into(),
        harnesses: programs,
        ..RunnerConfig::default()
    };
    let task = tokio::spawn(serve(server, config, PtyManager::new(PtyLimits::default())));
    write_frame(
        &mut client,
        RunnerFrame {
            id: FrameId(1),
            reply_to: None,
            body: RunnerBody::Hello {
                protocol_version: PROTOCOL_VERSION,
                runner_credential: "secret".into(),
            },
        },
    )
    .await;
    let mut decoder = FrameDecoder::default();
    let hello = read_frame(&mut client, &mut decoder).await;
    assert!(matches!(hello.body, RunnerBody::HelloReply { .. }));
    (client, decoder, task)
}

fn claude_payload() -> Value {
    json!({
        "turn_id":"turn-1",
        "session_id":"session-1",
        "first_turn":true,
        "permission_mode":"default",
        "mcp_config":"{}",
        "text":"hello"
    })
}

fn fake_claude() -> (tempfile::TempDir, HarnessPrograms) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fake-claude");
    std::fs::write(
        &path,
        "#!/bin/sh\nsleep 2\nprintf '%s\\n' '{\"type\":\"result\",\"subtype\":\"success\",\"usage\":{}}'\n",
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&path, permissions).unwrap();
    (
        dir,
        HarnessPrograms {
            claude: path.to_string_lossy().into_owned(),
            codex: "codex-not-installed".into(),
            opencode: "opencode-not-installed".into(),
            acp: "acp-not-installed".into(),
        },
    )
}

#[tokio::test(flavor = "current_thread")]
async fn claude_first_envelope_reports_session_and_runs_in_cwd() {
    let (dir, programs) = fake_claude();
    let (mut client, mut decoder, task) = connect(programs).await;
    let mut payload = claude_payload();
    payload.as_object_mut().unwrap().remove("mcp_config");
    payload["cwd"] = json!(dir.path().to_string_lossy());
    write_frame(
        &mut client,
        RunnerFrame {
            id: FrameId(2),
            reply_to: None,
            body: RunnerBody::HarnessStart {
                harness_session_id: HarnessSessionId("h1".into()),
                harness: "claude".into(),
                payload,
            },
        },
    )
    .await;
    let first = read_frame(&mut client, &mut decoder).await;
    let RunnerBody::HarnessEvent { envelope, .. } = first.body else {
        panic!("expected harness event, got {:?}", first.body);
    };
    assert_eq!(envelope["body"], json!({"type":"harness_session","session":"session-1"}));
    loop {
        let event = read_frame(&mut client, &mut decoder).await;
        if matches!(event.body, RunnerBody::HarnessEvent { ref envelope, .. } if envelope.get("exited").is_some()) {
            break;
        }
    }
    drop(client);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn start_forwards_events_correlated_to_start_and_exit() {
    let (_dir, programs) = fake_claude();
    let (mut client, mut decoder, task) = connect(programs).await;
    write_frame(
        &mut client,
        RunnerFrame {
            id: FrameId(2),
            reply_to: None,
            body: RunnerBody::HarnessStart {
                harness_session_id: HarnessSessionId("h1".into()),
                harness: "claude".into(),
                payload: claude_payload(),
            },
        },
    )
    .await;

    let first = read_frame(&mut client, &mut decoder).await;
    assert_eq!(first.reply_to, Some(FrameId(2)));
    assert!(matches!(first.body, RunnerBody::HarnessEvent { .. }));
    let mut saw_exit = false;
    while !saw_exit {
        let event = read_frame(&mut client, &mut decoder).await;
        assert_eq!(event.reply_to, Some(FrameId(2)));
        saw_exit = matches!(
            event.body,
            RunnerBody::HarnessEvent { envelope, .. } if envelope.get("exited").is_some()
        );
    }

    drop(client);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_start_payload_returns_invalid_payload() {
    let (mut client, mut decoder, _task) = connect(HarnessPrograms::default()).await;
    write_frame(
        &mut client,
        RunnerFrame {
            id: FrameId(2),
            reply_to: None,
            body: RunnerBody::HarnessStart {
                harness_session_id: HarnessSessionId("h1".into()),
                harness: "claude".into(),
                payload: json!({}),
            },
        },
    )
    .await;
    let response = read_frame(&mut client, &mut decoder).await;
    assert_eq!(response.reply_to, Some(FrameId(2)));
    assert!(matches!(
        response.body,
        RunnerBody::Error { code, .. } if code == "invalid_payload"
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn unsupported_input_and_answer_return_specific_errors() {
    let (_dir, programs) = fake_claude();
    let (mut client, mut decoder, _task) = connect(programs).await;
    write_frame(
        &mut client,
        RunnerFrame {
            id: FrameId(2),
            reply_to: None,
            body: RunnerBody::HarnessStart {
                harness_session_id: HarnessSessionId("h1".into()),
                harness: "claude".into(),
                payload: claude_payload(),
            },
        },
    )
    .await;

    // The session is registered before the next frame is read, while the
    // fake Claude is still sleeping.
    for (id, body) in [
        (
            3,
            RunnerBody::HarnessInput {
                harness_session_id: HarnessSessionId("h1".into()),
                input: json!({"text":"again"}),
            },
        ),
        (
            4,
            RunnerBody::HarnessAnswer {
                harness_session_id: HarnessSessionId("h1".into()),
                request_id: "req".into(),
                answer: json!({}),
            },
        ),
    ] {
        write_frame(
            &mut client,
            RunnerFrame {
                id: FrameId(id),
                reply_to: None,
                body,
            },
        )
        .await;
    }

    let mut received = Vec::new();
    while received.len() < 2 {
        let response = read_frame(&mut client, &mut decoder).await;
        if let Some(FrameId(id)) = response.reply_to {
            if id == 3 || id == 4 {
                let expected = if id == 3 {
                    "harness_input_unsupported"
                } else {
                    "harness_answer_unsupported"
                };
                assert!(
                    matches!(response.body, RunnerBody::Error { code, .. } if code == expected)
                );
                received.push(id);
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn unknown_harness_returns_unavailable_and_stop_unknown_returns_not_found() {
    let (mut client, mut decoder, _task) = connect(HarnessPrograms::default()).await;
    write_frame(
        &mut client,
        RunnerFrame {
            id: FrameId(2),
            reply_to: None,
            body: RunnerBody::HarnessStart {
                harness_session_id: HarnessSessionId("h1".into()),
                harness: "other".into(),
                payload: json!({}),
            },
        },
    )
    .await;
    let response = read_frame(&mut client, &mut decoder).await;
    assert!(
        matches!(response.body, RunnerBody::Error { code, .. } if code == "harness_unavailable")
    );

    write_frame(
        &mut client,
        RunnerFrame {
            id: FrameId(3),
            reply_to: None,
            body: RunnerBody::HarnessStop {
                harness_session_id: HarnessSessionId("missing".into()),
            },
        },
    )
    .await;
    let response = read_frame(&mut client, &mut decoder).await;
    assert_eq!(response.reply_to, Some(FrameId(3)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opencode_base_url_emits_session_then_turn_events_and_exit() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut event_writer = None;
        for _ in 0..4 {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut reader = BufReader::new(read);
            let mut request = String::new();
            reader.read_line(&mut request).await.unwrap();
            let path = request.split_whitespace().nth(1).unwrap().to_owned();
            let mut content_length = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if line.to_ascii_lowercase().starts_with("content-length:") {
                    content_length = line
                        .split(':')
                        .nth(1)
                        .unwrap()
                        .trim()
                        .parse::<usize>()
                        .unwrap();
                }
            }
            let mut body = vec![0; content_length];
            if content_length > 0 {
                reader.read_exact(&mut body).await.unwrap();
            }
            if path == "/global/health" {
                write
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"healthy\":true}")
                    .await
                    .unwrap();
            } else if path == "/session" {
                write.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"id\":\"s1\"}").await.unwrap();
            } else if path == "/event" {
                write.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
                let connected = b"data: {\"type\":\"server.connected\",\"properties\":{}}\n\n";
                write
                    .write_all(format!("{:X}\r\n", connected.len()).as_bytes())
                    .await
                    .unwrap();
                write.write_all(connected).await.unwrap();
                write.write_all(b"\r\n").await.unwrap();
                event_writer = Some(write);
            } else if path == "/session/s1/prompt_async" {
                write
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                let write = event_writer.as_mut().unwrap();
                for event in [
                    b"data: {\"type\":\"message.part.updated\",\"properties\":{\"sessionID\":\"s1\",\"part\":{\"id\":\"p1\",\"messageID\":\"m1\",\"type\":\"text\",\"text\":\"hi\"}}}\n\n".as_slice(),
                    b"data: {\"type\":\"session.idle\",\"properties\":{\"sessionID\":\"s1\"}}\n\n".as_slice(),
                ] {
                    write
                        .write_all(format!("{:X}\r\n", event.len()).as_bytes())
                        .await
                        .unwrap();
                    write.write_all(event).await.unwrap();
                    write.write_all(b"\r\n").await.unwrap();
                }
                return;
            }
        }
    });
    let mut programs = HarnessPrograms::default();
    programs.opencode = "unused".into();
    let (mut client, mut decoder, task) = connect(programs).await;
    write_frame(&mut client, RunnerFrame {
        id: FrameId(2), reply_to: None,
        body: RunnerBody::HarnessStart {
            harness_session_id: HarnessSessionId("oc".into()), harness: "opencode".into(),
            payload: json!({"turn_id":"turn-oc","cwd":"/","text":"hello","base_url":format!("http://{address}")}),
        },
    }).await;
    let mut types = Vec::new();
    loop {
        let frame = read_frame(&mut client, &mut decoder).await;
        match frame.body {
            RunnerBody::HarnessEvent { envelope, .. } if envelope.get("exited").is_some() => {
                types.push("exited".to_owned());
                break;
            }
            RunnerBody::HarnessEvent { envelope, .. } => {
                types.push(envelope["body"]["type"].as_str().unwrap_or("").to_owned())
            }
            other => panic!("unexpected OpenCode response: {other:?}"),
        }
    }
    assert_eq!(
        types,
        [
            "harness_session",
            "item_started",
            "agent_message_delta",
            "turn_completed",
            "exited"
        ]
    );
    server.await.unwrap();
    drop(client);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn opencode_spawn_failure_includes_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fake-opencode-failure");
    std::fs::write(&path, "#!/bin/sh\necho boom >&2\nexit 1\n").unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&path, permissions).unwrap();
    let mut programs = HarnessPrograms::default();
    programs.opencode = path.to_string_lossy().into_owned();
    let (mut client, mut decoder, _task) = connect(programs).await;
    write_frame(
        &mut client,
        RunnerFrame {
            id: FrameId(2),
            reply_to: None,
            body: RunnerBody::HarnessStart {
                harness_session_id: HarnessSessionId("oc-fail".into()),
                harness: "opencode".into(),
                payload: json!({"turn_id":"turn-fail","cwd":"/","text":"hello"}),
            },
        },
    )
    .await;
    let response = read_frame(&mut client, &mut decoder).await;
    assert!(
        matches!(response.body, RunnerBody::Error { code, message } if code == "harness_unavailable" && message.contains("boom"))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn opencode_server_gets_the_permission_policy() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fake-opencode-config");
    std::fs::write(
        &path,
        "#!/bin/sh\necho \"$OPENCODE_CONFIG_CONTENT\" >&2\nexit 1\n",
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&path, permissions).unwrap();
    let mut programs = HarnessPrograms::default();
    programs.opencode = path.to_string_lossy().into_owned();
    let (mut client, mut decoder, _task) = connect(programs).await;
    write_frame(
        &mut client,
        RunnerFrame {
            id: FrameId(2),
            reply_to: None,
            body: RunnerBody::HarnessStart {
                harness_session_id: HarnessSessionId("oc-config".into()),
                harness: "opencode".into(),
                payload: json!({"turn_id":"turn","cwd":"/","text":"hello","permission":{"bash":"ask"}}),
            },
        },
    )
    .await;
    let response = read_frame(&mut client, &mut decoder).await;
    assert!(
        matches!(&response.body, RunnerBody::Error { message, .. } if message.contains(r#"{"permission":{"bash":"ask"}}"#)),
        "{response:?}"
    );
}

/// Claude started with `approvals` gets an MCP permission tool hosted by the
/// runner; each tool call becomes an `approval_requested` event and the
/// answer becomes Claude's permission result.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_permission_prompts_are_answered_through_the_runner() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fake-claude");
    std::fs::write(
        &path,
        "#!/bin/sh\nd=$(dirname \"$0\")\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > \"$d/args.tmp\"\nmv \"$d/args.tmp\" \"$d/args\"\nwhile [ ! -f \"$d/release\" ]; do sleep 0.05; done\nprintf '%s\\n' '{\"type\":\"result\",\"subtype\":\"success\",\"usage\":{}}'\n",
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&path, permissions).unwrap();
    let mut programs = HarnessPrograms::default();
    programs.claude = path.to_string_lossy().into_owned();
    let (mut client, mut decoder, _task) = connect(programs).await;
    let mut payload = claude_payload();
    payload.as_object_mut().unwrap().remove("mcp_config");
    payload["approvals"] = json!(true);
    payload["cwd"] = json!(dir.path().to_string_lossy());
    write_frame(
        &mut client,
        RunnerFrame {
            id: FrameId(2),
            reply_to: None,
            body: RunnerBody::HarnessStart {
                harness_session_id: HarnessSessionId("perm".into()),
                harness: "claude".into(),
                payload,
            },
        },
    )
    .await;

    let args_path = dir.path().join("args");
    let args = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(args) = std::fs::read_to_string(&args_path) {
                return args;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let args = args.lines().collect::<Vec<_>>();
    let flag = |name: &str| {
        args[args.iter().position(|arg| *arg == name).unwrap() + 1].to_owned()
    };
    assert_eq!(flag("--permission-prompt-tool"), "mcp__chatbot__approve");
    let config: Value = serde_json::from_str(&flag("--mcp-config")).unwrap();
    let server = &config["mcpServers"]["chatbot"];
    assert_eq!(server["type"], "http");
    let url = server["url"].as_str().unwrap().to_owned();
    let authorization = server["headers"]["Authorization"]
        .as_str()
        .unwrap()
        .to_owned();

    let http = reqwest::Client::new();
    let rpc = |body: Value| {
        http.post(&url)
            .header("Authorization", &authorization)
            .header("Accept", "application/json, text/event-stream")
            .json(&body)
            .send()
    };
    let unauthorized = http
        .post(&url)
        .json(&json!({"jsonrpc":"2.0","id":0,"method":"tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), 401);
    let init: Value = rpc(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"claude","version":"1"}}}))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert!(init["result"]["capabilities"]["tools"].is_object());
    let notified = rpc(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
        .await
        .unwrap();
    assert_eq!(notified.status(), 202);
    let tools: Value = rpc(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tools["result"]["tools"][0]["name"], "approve");

    let call = |id: u64, tool: &str, input: Value| {
        let request = rpc(json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"approve","arguments":{"tool_name":tool,"input":input,"tool_use_id":format!("toolu_{id}")}}}));
        tokio::spawn(async move {
            let response: Value = request.await.unwrap().json().await.unwrap();
            serde_json::from_str::<Value>(response["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap()
        })
    };
    let bash = json!({"command":"cargo test","description":"Run tests"});
    let decision = call(3, "Bash", bash.clone());
    let approval = next_approval(&mut client, &mut decoder).await;
    assert_eq!(approval["kind"], "exec");
    assert_eq!(approval["params"]["command"], "cargo test");
    assert_eq!(approval["params"]["reason"], "Run tests");
    let bash_request = approval["request_id"].as_str().unwrap().to_owned();

    let edit = json!({"file_path":"/work/README.md","old_string":"old","new_string":"new"});
    let denied = call(4, "Edit", edit);
    let approval = next_approval(&mut client, &mut decoder).await;
    assert_eq!(approval["kind"], "patch");
    assert_eq!(
        approval["changes"],
        json!([{"path":"/work/README.md","kind":{"type":"update"},"unified_diff":"-old\n+new\n"}])
    );
    let edit_request = approval["request_id"].as_str().unwrap().to_owned();

    let fetch = json!({"url":"https://example.com"});
    let fetched = call(5, "mcp__docs__fetch", fetch.clone());
    let approval = next_approval(&mut client, &mut decoder).await;
    assert_eq!(approval["kind"], "tool");
    assert_eq!(approval["params"], json!({"server":"docs","tool":"fetch","input":fetch}));
    let fetch_request = approval["request_id"].as_str().unwrap().to_owned();

    for (id, request, decision) in [
        (6, bash_request, "accept"),
        (7, edit_request, "decline"),
        (8, fetch_request, "acceptForSession"),
    ] {
        write_frame(
            &mut client,
            RunnerFrame {
                id: FrameId(id),
                reply_to: None,
                body: RunnerBody::HarnessAnswer {
                    harness_session_id: HarnessSessionId("perm".into()),
                    request_id: request,
                    answer: json!({"decision":decision}),
                },
            },
        )
        .await;
    }
    let within = |task: tokio::task::JoinHandle<Value>| async move {
        timeout(Duration::from_secs(5), task).await.unwrap().unwrap()
    };
    assert_eq!(
        within(decision).await,
        json!({"behavior":"allow","updatedInput":bash})
    );
    assert_eq!(within(denied).await["behavior"], "deny");
    assert_eq!(
        within(fetched).await,
        json!({"behavior":"allow","updatedInput":fetch})
    );

    let other = json!({"url":"https://example.org"});
    let refetched = call(9, "mcp__docs__fetch", other.clone());
    assert_eq!(
        within(refetched).await,
        json!({"behavior":"allow","updatedInput":other})
    );
    let _rerun = call(10, "Bash", bash.clone());
    let approval = next_approval(&mut client, &mut decoder).await;
    assert_eq!(approval["kind"], "exec");

    std::fs::write(dir.path().join("release"), "").unwrap();
    wait_exited(&mut client, &mut decoder).await;

    std::fs::remove_file(dir.path().join("release")).unwrap();
    std::fs::remove_file(&args_path).unwrap();
    let mut resumed = claude_payload();
    resumed.as_object_mut().unwrap().remove("mcp_config");
    resumed["approvals"] = json!(true);
    resumed["first_turn"] = json!(false);
    resumed["cwd"] = json!(dir.path().to_string_lossy());
    write_frame(
        &mut client,
        RunnerFrame {
            id: FrameId(11),
            reply_to: None,
            body: RunnerBody::HarnessStart {
                harness_session_id: HarnessSessionId("perm-2".into()),
                harness: "claude".into(),
                payload: resumed,
            },
        },
    )
    .await;
    let args = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(args) = std::fs::read_to_string(&args_path) {
                return args;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let args = args.lines().collect::<Vec<_>>();
    let config_at = args.iter().position(|arg| *arg == "--mcp-config").unwrap() + 1;
    let config: Value = serde_json::from_str(args[config_at]).unwrap();
    let server = &config["mcpServers"]["chatbot"];
    let request = http
        .post(server["url"].as_str().unwrap())
        .header("Authorization", server["headers"]["Authorization"].as_str().unwrap())
        .json(&json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"approve","arguments":{"tool_name":"mcp__docs__fetch","input":other}}}))
        .send();
    let response: Value = timeout(Duration::from_secs(5), async {
        request.await.unwrap().json().await.unwrap()
    })
    .await
    .expect("the resumed session kept the grant");
    let decision: Value =
        serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(decision, json!({"behavior":"allow","updatedInput":other}));

    std::fs::write(dir.path().join("release"), "").unwrap();
    wait_exited(&mut client, &mut decoder).await;
}

async fn wait_exited(client: &mut tokio::io::DuplexStream, decoder: &mut FrameDecoder) {
    loop {
        let frame = read_frame(client, decoder).await;
        if let RunnerBody::HarnessEvent { envelope, .. } = frame.body {
            if envelope.get("exited").is_some() {
                return;
            }
        }
    }
}

async fn next_approval(client: &mut tokio::io::DuplexStream, decoder: &mut FrameDecoder) -> Value {
    loop {
        let frame = read_frame(client, decoder).await;
        if let RunnerBody::HarnessEvent { envelope, .. } = frame.body {
            if envelope["body"]["type"] == "approval_requested" {
                return envelope["body"].clone();
            }
        }
    }
}
