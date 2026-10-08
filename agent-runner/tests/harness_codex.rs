use std::time::Duration;

use agent_runner::harness::codex::{
    CodexMapper, CodexProcess, CodexTurn, approval_response, initialize_request, permissions_response,
    initialized_notification, thread_resume_request, turn_start_request,
};
use agent_runner::harness::jsonl::{JsonlDecoder, JsonlError, MAX_JSONL_LINE};
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("fixtures/codex_turn.jsonl");

fn turn() -> CodexTurn {
    CodexTurn {
        turn_id: "turn-1".into(),
        thread_id: "thread-1".into(),
        cwd: "/tmp".into(),
        text: "hello".into(),
        model: Some("gpt-5-codex".into()),
        approval_policy: json!("on-request"),
        sandbox: json!("workspace-write"),
        images: Vec::new(),
    }
}

#[test]
fn builders_match_app_server_shapes() {
    let init = initialize_request();
    assert_eq!(init["method"], "initialize");
    assert_eq!(init["params"]["clientInfo"]["name"], "chatbot-rust");
    assert_eq!(init["params"]["capabilities"]["experimentalApi"], false);
    assert_eq!(initialized_notification()["method"], "initialized");
    let start = turn_start_request(&turn(), "thread-1");
    assert_eq!(start["method"], "turn/start");
    assert_eq!(start["params"]["threadId"], "thread-1");
    assert_eq!(start["params"]["input"][0]["type"], "text");
}

#[test]
fn turn_start_sends_images_after_the_text() {
    let turn = CodexTurn {
        images: vec!["data:image/png;base64,AAAA".into()],
        ..turn()
    };
    let start = turn_start_request(&turn, "thread-1");
    assert_eq!(start["params"]["input"].as_array().unwrap().len(), 2);
    assert_eq!(
        start["params"]["input"][1],
        json!({"type":"image","url":"data:image/png;base64,AAAA"})
    );
}

#[test]
fn fixture_maps_deltas_and_lifecycle_to_shared_ids() {
    let mut mapper = CodexMapper::new("turn-1", "gpt-5-codex");
    let events: Vec<_> = FIXTURE
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .flat_map(|line| mapper.map(&line))
        .collect();
    let types: Vec<_> = events
        .iter()
        .map(|event| event.body["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        [
            "turn_started",
            "item_started",
            "agent_message_delta",
            "item_completed",
            "turn_completed"
        ]
    );
    assert_eq!(events[1].body["item"]["id"], "turn-1:1");
    assert_eq!(events[2].body["item_id"], events[3].body["item"]["id"]);
    assert_eq!(events[4].body["turn"]["status"]["status"], "completed");
}

#[test]
fn collab_items_become_subagent_calls() {
    let mut mapper = CodexMapper::new("turn-1", "gpt-5-codex");
    let events = mapper.map(&json!({"method":"item/completed","params":{"threadId":"t","turnId":"u","item":{
        "type":"collabAgentToolCall","id":"a1","tool":"sendMessage","status":"inProgress","prompt":"go",
        "agentsStates":{"child":{"status":"pendingInit"}},"receiverThreadIds":["child"],"senderThreadId":"t"
    }}}));
    let item = &events[0].body["item"];
    assert_eq!(item["type"], "subagent_call");
    assert_eq!(item["tool"], "send_input");
    assert_eq!(item["status"], "in_progress");
    assert_eq!(item["prompt"], "go");
    assert_eq!(item["target_paths"], json!(["child"]));
    assert_eq!(item["states"], json!([{"path":"child","status":"pending_init"}]));

    let events = mapper.map(&json!({"method":"item/completed","params":{"threadId":"t","turnId":"u","item":{
        "type":"subAgentActivity","id":"a2","agentPath":"/root/worker","agentThreadId":"child","kind":"started"
    }}}));
    let item = &events[0].body["item"];
    assert_eq!(item["tool"], "spawn_agent");
    assert_eq!(item["states"], json!([{"path":"/root/worker","status":"started"}]));
}

#[test]
fn server_approval_response_shapes_are_method_specific() {
    assert_eq!(
        approval_response("item/commandExecution/requestApproval", "accept")["decision"],
        "accept"
    );
    assert_eq!(
        approval_response("item/fileChange/requestApproval", "decline")["decision"],
        "decline"
    );
    assert!(
        approval_response("unrecognized", "accept")
            .get("error")
            .is_some()
    );
}

#[test]
fn permission_responses_grant_the_requested_profile() {
    let requested = json!({"network":{"enabled":true},"fileSystem":null});
    assert_eq!(
        permissions_response(&requested, "accept"),
        json!({"permissions":{"network":{"enabled":true}},"scope":"turn"})
    );
    assert_eq!(
        permissions_response(&requested, "acceptForSession"),
        json!({"permissions":{"network":{"enabled":true}},"scope":"session"})
    );
    for decision in ["decline", "cancel"] {
        assert_eq!(
            permissions_response(&requested, decision),
            json!({"permissions":{},"scope":"turn"})
        );
    }
}

#[test]
fn jsonl_handles_malformed_and_overlong_lines() {
    let mut decoder = JsonlDecoder::new();
    assert_eq!(
        decoder.push(b"{}\nnot-json\n"),
        vec![
            Ok(json!({})),
            Err(JsonlError::Malformed {
                sample: "not-json".into()
            })
        ]
    );
    assert!(decoder.push(&vec![b'x'; MAX_JSONL_LINE + 1]).is_empty());
    assert_eq!(
        decoder.push(b"\n{}\n"),
        vec![Err(JsonlError::LineTooLong), Ok(json!({}))]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_performs_handshake_and_maps_events() {
    let script = r#"echo '{"id":1,"result":{}}'; echo '{"id":2,"result":{"thread":{"id":"thread-1"}}}'; echo '{"id":3,"result":{}}'; echo '{"method":"turn/started","params":{"threadId":"thread-1","turn":{"id":"turn-1","status":"inProgress"}}}'; echo '{"method":"turn/completed","params":{"threadId":"thread-1","turn":{"id":"turn-1","status":"completed"}}}'"#;
    let mut process = CodexProcess::spawn("/bin/sh", vec!["-c".into(), script.into()], turn())
        .await
        .unwrap();
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(event) = process.recv().await {
            let done = event.body["type"] == "turn_completed";
            got.push(event);
            if done {
                break;
            }
        }
    })
    .await
    .expect("process output timed out");
    assert!(got.iter().any(|event| event.body["type"] == "turn_started"));
    assert_eq!(
        got.last().unwrap().body["turn"]["status"]["status"],
        "completed"
    );
    let _ = process.wait().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_terminal_notification_fails_turn() {
    let script = r#"printf '%s\n' '{"id":1,"result":{}}'"#;
    let mut process = CodexProcess::spawn("/bin/sh", vec!["-c".into(), script.into()], turn())
        .await
        .unwrap();
    let mut failed = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(event) = process.recv().await {
            if event.body["type"] == "turn_completed" {
                failed = event.body["turn"]["status"]["status"] == "failed";
                break;
            }
        }
    })
    .await
    .expect("process output timed out");
    assert!(failed);
}

const FAKE_SERVER: &str = r#"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG"
  case "$line" in
    *'"initialize"'*) echo '{"id":1,"result":{}}' ;;
    *'thread/start'*) echo '{"id":2,"result":{"thread":{"id":"thread-1"}}}' ;;
    *'thread/resume'*) echo '{"id":2,"result":{"thread":{"id":"thread-1"}}}' ;;
    *'turn/interrupt'*)
      echo '{"id":4,"result":{}}'
      echo '{"method":"turn/completed","params":{"threadId":"thread-1","turn":{"id":"cx-turn","status":"interrupted"}}}' ;;
    *'turn/start'*)
      echo '{"id":3,"result":{"turn":{"id":"cx-turn","status":"inProgress"}}}'
      echo '{"id":"srv-1","method":"weird/request","params":{}}'
      echo '{"method":"turn/started","params":{"threadId":"thread-1","turn":{"id":"cx-turn","status":"inProgress"}}}' ;;
  esac
done
"#;

async fn next_of_type(process: &mut CodexProcess, kind: &str) -> serde_json::Value {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let event = process.recv().await.expect("event stream ended");
            if event.body["type"] == kind {
                return event.body;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {kind}"))
}

fn logged(path: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupt_sends_turn_interrupt_request() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("stdin.jsonl");
    let script = format!("LOG='{}'\n{FAKE_SERVER}", log.display());
    let mut process = CodexProcess::spawn("/bin/sh", vec!["-c".into(), script], turn())
        .await
        .unwrap();
    next_of_type(&mut process, "turn_started").await;
    process.interrupt().await.unwrap();
    let completed = next_of_type(&mut process, "turn_completed").await;
    assert_eq!(completed["turn"]["status"]["status"], "interrupted");
    let interrupt = logged(&log)
        .into_iter()
        .find(|line| line["method"] == "turn/interrupt")
        .expect("turn/interrupt was sent");
    assert_eq!(interrupt["params"]["threadId"], "thread-1");
    assert_eq!(interrupt["params"]["turnId"], "cx-turn");
    process.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsupported_server_request_gets_jsonrpc_error() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("stdin.jsonl");
    let script = format!("LOG='{}'\n{FAKE_SERVER}", log.display());
    let mut process = CodexProcess::spawn("/bin/sh", vec!["-c".into(), script], turn())
        .await
        .unwrap();
    next_of_type(&mut process, "turn_started").await;
    // The reply is written concurrently with the events that follow it.
    let mut reply = None;
    for _ in 0..100 {
        reply = logged(&log).into_iter().find(|line| line["id"] == "srv-1");
        if reply.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let reply = reply.expect("server request was answered");
    assert_eq!(reply["error"]["code"], -32601);
    assert!(reply.get("result").is_none());
    process.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_error_fails_turn_without_waiting_for_exit() {
    let script = r#"echo '{"id":1,"result":{}}'; echo '{"id":2,"error":{"code":-32600,"message":"bad sandbox"}}'; sleep 30"#;
    let mut process = CodexProcess::spawn("/bin/sh", vec!["-c".into(), script.into()], turn())
        .await
        .unwrap();
    let error = next_of_type(&mut process, "error").await;
    assert!(error["message"].as_str().unwrap().contains("bad sandbox"));
    let completed = next_of_type(&mut process, "turn_completed").await;
    assert_eq!(completed["turn"]["status"]["status"], "failed");
    process.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_thread_is_resumed_and_reported_as_harness_session() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("stdin.jsonl");
    let script = format!("LOG='{}'\n{FAKE_SERVER}", log.display());
    let mut process = CodexProcess::spawn("/bin/sh", vec!["-c".into(), script], turn())
        .await
        .unwrap();
    let session = next_of_type(&mut process, "harness_session").await;
    assert_eq!(session["session"], "thread-1");
    next_of_type(&mut process, "turn_started").await;
    let methods: Vec<Value> = logged(&log).into_iter().map(|line| line["method"].clone()).collect();
    assert!(methods.contains(&json!("initialized")));
    assert!(methods.contains(&json!("thread/resume")));
    assert!(!methods.contains(&json!("thread/start")));
    assert_eq!(thread_resume_request(&turn())["params"]["threadId"], "thread-1");
    process.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_thread_id_starts_a_new_thread() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("stdin.jsonl");
    let script = format!("LOG='{}'\n{FAKE_SERVER}", log.display());
    let mut fresh = turn();
    fresh.thread_id = String::new();
    let mut process = CodexProcess::spawn("/bin/sh", vec!["-c".into(), script], fresh)
        .await
        .unwrap();
    let session = next_of_type(&mut process, "harness_session").await;
    assert_eq!(session["session"], "thread-1");
    next_of_type(&mut process, "turn_started").await;
    let methods: Vec<Value> = logged(&log).into_iter().map(|line| line["method"].clone()).collect();
    assert!(methods.contains(&json!("thread/start")));
    assert!(!methods.contains(&json!("thread/resume")));
    process.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_approval_waits_for_the_answer() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("stdin.jsonl");
    let script = format!(
        "LOG='{}'\n{}",
        log.display(),
        FAKE_SERVER.replace(
            r#"'{"id":"srv-1","method":"weird/request","params":{}}'"#,
            r#"'{"id":7,"method":"item/commandExecution/requestApproval","params":{"command":"cargo test","cwd":"/tmp","reason":"needs network"}}'"#,
        )
    );
    let mut process = CodexProcess::spawn("/bin/sh", vec!["-c".into(), script], turn())
        .await
        .unwrap();
    let request = next_of_type(&mut process, "approval_requested").await;
    assert_eq!(request["kind"], "exec");
    assert_eq!(request["request_id"], "7");
    assert_eq!(request["params"]["command"], "cargo test");
    next_of_type(&mut process, "turn_started").await;
    assert!(!logged(&log).iter().any(|line| line["id"] == 7));

    process.answer("7".into(), json!({"decision":"accept"})).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(reply) = logged(&log).into_iter().find(|line| line["id"] == 7) {
                return reply;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("approval was answered");
    assert_eq!(reply["result"]["decision"], "accept");
    process.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permission_request_waits_for_the_answer() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("stdin.jsonl");
    let script = format!(
        "LOG='{}'\n{}",
        log.display(),
        FAKE_SERVER.replace(
            r#"'{"id":"srv-1","method":"weird/request","params":{}}'"#,
            r#"'{"id":8,"method":"item/permissions/requestApproval","params":{"threadId":"thread-1","turnId":"cx-turn","itemId":"i1","cwd":"/tmp","reason":"fetch crates","permissions":{"network":{"enabled":true},"fileSystem":null}}}'"#,
        )
    );
    let mut process = CodexProcess::spawn("/bin/sh", vec!["-c".into(), script], turn())
        .await
        .unwrap();
    let request = next_of_type(&mut process, "approval_requested").await;
    assert_eq!(request["kind"], "permissions");
    assert_eq!(request["request_id"], "8");
    assert_eq!(request["params"]["reason"], "fetch crates");
    next_of_type(&mut process, "turn_started").await;
    assert!(!logged(&log).iter().any(|line| line["id"] == 8));

    process
        .answer("8".into(), json!({"decision":"acceptForSession"}))
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(reply) = logged(&log).into_iter().find(|line| line["id"] == 8) {
                return reply;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("permission request was answered");
    assert_eq!(
        reply["result"],
        json!({"permissions":{"network":{"enabled":true}},"scope":"session"})
    );
    process.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_input_request_waits_for_the_answers() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("stdin.jsonl");
    let script = format!(
        "LOG='{}'\n{}",
        log.display(),
        FAKE_SERVER.replace(
            r#"'{"id":"srv-1","method":"weird/request","params":{}}'"#,
            r#"'{"id":8,"method":"item/tool/requestUserInput","params":{"threadId":"thread-1","turnId":"cx-turn","itemId":"i1","isBlocking":true,"questions":[{"id":"q1","header":"Mode","question":"Which?","options":[{"label":"A","description":"first"}]}]}}'"#,
        )
    );
    let mut process = CodexProcess::spawn("/bin/sh", vec!["-c".into(), script], turn())
        .await
        .unwrap();
    let request = next_of_type(&mut process, "user_input_requested").await;
    assert_eq!(request["request_id"], "8");
    assert_eq!(request["params"]["questions"][0]["id"], "q1");
    next_of_type(&mut process, "turn_started").await;
    assert!(!logged(&log).iter().any(|line| line["id"] == 8));

    process
        .answer("8".into(), json!({"answers":{"q1":{"answers":["A"]}}}))
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(reply) = logged(&log).into_iter().find(|line| line["id"] == 8) {
                return reply;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("user input request was answered");
    assert_eq!(reply["result"], json!({"answers":{"q1":{"answers":["A"]}}}));
    process.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_elicitation_waits_for_the_users_form() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("stdin.jsonl");
    let script = format!(
        "LOG='{}'\n{}",
        log.display(),
        FAKE_SERVER.replace(
            r#"'{"id":"srv-1","method":"weird/request","params":{}}'"#,
            r#"'{"id":9,"method":"mcpServer/elicitation/request","params":{"threadId":"thread-1","turnId":"cx-turn","serverName":"jira","mode":"form","message":"Pick a project","requestedSchema":{"type":"object","properties":{"project":{"type":"string","enum":["A","B"]}}}}}'"#,
        )
    );
    let mut process = CodexProcess::spawn("/bin/sh", vec!["-c".into(), script], turn())
        .await
        .unwrap();
    let request = next_of_type(&mut process, "user_input_requested").await;
    assert_eq!(request["kind"], "mcp");
    assert_eq!(request["params"]["serverName"], "jira");
    next_of_type(&mut process, "turn_started").await;
    assert!(!logged(&log).iter().any(|line| line["id"] == 9));

    process
        .answer("9".into(), json!({"action":"accept","content":{"project":"B"}}))
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(reply) = logged(&log).into_iter().find(|line| line["id"] == 9) {
                return reply;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("elicitation was answered");
    assert_eq!(
        reply["result"],
        json!({"action":"accept","content":{"project":"B"}})
    );
    process.shutdown().await.unwrap();
}
