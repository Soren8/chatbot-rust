use std::time::Duration;

use agent_runner::{sandbox::SandboxMode, server::{serve, RunnerConfig}, PtyLimits, PtyManager};
use agent_runner_protocol::{encode_frame, CallId, EnvironmentSpec, FrameDecoder, FrameId, RunnerBody, RunnerFrame, ThreadId, TurnId, PROTOCOL_VERSION};
use serde_json::{json, Value};
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

struct Harness {
    stream: tokio::io::DuplexStream,
    decoder: FrameDecoder,
    next_id: u64,
}

impl Harness {
    async fn new(cwd: &std::path::Path) -> Self {
        let (mut client, server) = duplex(256 * 1024);
        let config = RunnerConfig {
            heartbeat: Duration::from_secs(30),
            sandbox: SandboxMode::Disabled,
            ..RunnerConfig::new("secret")
        };
        tokio::spawn(async move {
            let _ = serve(server, config, PtyManager::new(PtyLimits::default())).await;
        });
        let hello = RunnerFrame {
            id: FrameId(1),
            reply_to: None,
            body: RunnerBody::Hello {
                protocol_version: PROTOCOL_VERSION,
                runner_credential: "secret".to_owned(),
            },
        };
        client.write_all(&encode_frame(&hello).unwrap()).await.unwrap();
        let mut harness = Self { stream: client, decoder: FrameDecoder::default(), next_id: 2 };
        assert!(matches!(harness.receive().await.body, RunnerBody::HelloReply { .. }));
        let _ = cwd;
        harness
    }

    async fn send(&mut self, body: RunnerBody) -> FrameId {
        let id = FrameId(self.next_id);
        self.next_id += 1;
        let frame = RunnerFrame { id, reply_to: None, body };
        self.stream.write_all(&encode_frame(&frame).unwrap()).await.unwrap();
        id
    }

    async fn receive(&mut self) -> RunnerFrame {
        loop {
            if let Some(frame) = self.decoder.next().unwrap() {
                return frame;
            }
            let mut buffer = [0; 8192];
            let count = self.stream.read(&mut buffer).await.unwrap();
            assert_ne!(count, 0);
            self.decoder.push(&buffer[..count]);
        }
    }

    async fn tool(&mut self, cwd: &std::path::Path, thread: &str, id: &str, tool: &str, input: Value) -> agent_runner_protocol::ToolOutput {
        let request_id = self.send(RunnerBody::ToolCall {
            thread_id: ThreadId(thread.to_owned()),
            turn_id: TurnId("turn".to_owned()),
            call_id: CallId(id.to_owned()),
            tool: tool.to_owned(),
            input,
            env: EnvironmentSpec {
                cwd: cwd.to_string_lossy().into_owned(),
                sandbox_profile: "workspace_write".into(),
                network_policy: Value::Null,
                env: Default::default(),
                granted_overrides: Value::Null,
            },
            deadline: Value::Null,
        }).await;
        loop {
            let frame = self.receive().await;
            if frame.reply_to == Some(request_id) {
                if let RunnerBody::ToolResult { output, .. } = frame.body {
                    return output;
                }
                panic!("unexpected tool response: {:?}", frame.body);
            }
        }
    }
}

#[tokio::test]
async fn dispatches_exec_and_stdin_with_thread_session() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = Harness::new(dir.path()).await;
    let output = harness.tool(dir.path(), "thread-a", "call-1", "exec_command", json!({"cmd":"echo hi"})).await;
    assert!(output.success);
    let model = output.model.as_str().unwrap();
    assert!(model.contains("hi"));
    assert!(model.contains("exited with code 0"));

    let output = harness.tool(dir.path(), "thread-a", "call-2", "exec_command", json!({"cmd":"cat", "yield_time_ms":250})).await;
    let model = output.model.as_str().unwrap();
    let start = model.find("session ID ").unwrap() + "session ID ".len();
    let id = model[start..].split_whitespace().next().unwrap().parse::<u64>().unwrap();
    let output = harness.tool(dir.path(), "thread-a", "call-3", "write_stdin", json!({"session_id":id,"chars":"ping\n","yield_time_ms":500})).await;
    assert!(output.model.as_str().unwrap().contains("ping"));
}

#[tokio::test]
async fn confines_read_file_to_thread_cwd() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("inside.txt"), "hello file\n").unwrap();
    let mut harness = Harness::new(dir.path()).await;
    let output = harness.tool(dir.path(), "thread-a", "read-1", "read_file", json!({"path":"inside.txt"})).await;
    assert!(output.success);
    assert!(output.model.as_str().unwrap().contains("hello file"));
    let output = harness.tool(dir.path(), "thread-a", "read-2", "read_file", json!({"path":"../outside"})).await;
    assert!(!output.success);
}

#[tokio::test]
async fn dispatches_apply_patch_in_thread_cwd() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = Harness::new(dir.path()).await;
    let patch = "*** Begin Patch\n*** Add File: made.txt\n+patched\n*** End Patch\n";
    let output = harness.tool(dir.path(), "thread-a", "patch-1", "apply_patch", json!({"input": patch})).await;
    assert!(output.success, "{:?}", output.model);
    assert_eq!(output.model.as_str().unwrap(), "A made.txt");
    assert_eq!(output.item["changes"][0]["path"], "made.txt");
    assert_eq!(std::fs::read_to_string(dir.path().join("made.txt")).unwrap(), "patched\n");
}

#[tokio::test]
async fn cancellation_and_unknown_tool_return_failures() {
    let dir = tempfile::tempdir().unwrap();
    let mut harness = Harness::new(dir.path()).await;
    let request_id = harness.send(RunnerBody::ToolCall {
        thread_id: ThreadId("thread-a".to_owned()),
        turn_id: TurnId("turn".to_owned()),
        call_id: CallId("cancel-me".to_owned()),
        tool: "exec_command".to_owned(),
        input: json!({"cmd":"sleep 30", "yield_time_ms":30000}),
        env: EnvironmentSpec {
            cwd: dir.path().to_string_lossy().into_owned(),
            sandbox_profile: "workspace_write".into(),
            network_policy: Value::Null,
            env: Default::default(),
            granted_overrides: Value::Null,
        },
        deadline: Value::Null,
    }).await;
    harness.send(RunnerBody::ToolCancel { call_id: CallId("cancel-me".to_owned()) }).await;
    let result = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let frame = harness.receive().await;
            if frame.reply_to == Some(request_id) {
                if let RunnerBody::ToolResult { output, .. } = frame.body {
                    return output;
                }
            }
        }
    }).await.unwrap();
    assert!(!result.success);
    assert_eq!(result.model.as_str(), Some("cancelled"));

    let output = harness.tool(dir.path(), "thread-a", "unknown-1", "unknown", json!({})).await;
    assert!(!output.success);
}
