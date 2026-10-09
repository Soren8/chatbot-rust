use std::time::Duration;

use agent_runner::harness::acp::{
    initialize_request, permission_response, session_cancel_request, session_load_request,
    session_new_request,
    session_prompt_request, AcpMapper, AcpProcess,
};
use serde_json::{json, Value};

const FIXTURE: &str = include_str!("fixtures/acp_turn.jsonl");

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_new_error_fails_turn_with_provider_message() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("fake-acp-error");
    std::fs::write(
        &program,
        r##"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*) echo '{"id":1,"result":{}}' ;;
    *'"method":"session/new"'*) echo '{"id":2,"error":{"code":-32000,"message":"session creation failed"}}'; exit 0 ;;
  esac
done
"##,
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut process = AcpProcess::spawn(
        program.to_str().unwrap(),
        "turn-error".into(),
        "/tmp".into(),
        "hello".into(),
    )
    .await
    .unwrap();

    let completed = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(event) = process.recv().await {
            if event.body["type"] == "turn_completed" {
                return event.body;
            }
        }
        panic!("event stream ended before failed turn completion");
    })
    .await
    .expect("error turn completion timed out");
    assert_eq!(completed["turn"]["status"]["status"], "failed");
    assert_eq!(
        completed["turn"]["status"]["error"]["message"],
        "session creation failed"
    );
    let _ = process.wait().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_handles_permission_unsupported_request_and_cancelled_turn() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("stdin.jsonl");
    let script = format!(
        "LOG='{}'\n{}",
        log.display(),
        r#"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG"
  case "$line" in
    *'"method":"initialize"'*) echo '{"id":1,"result":{}}' ;;
    *'"method":"session/new"'*) echo '{"id":2,"result":{"sessionId":"session-1"}}' ;;
    *'"method":"session/prompt"'*)
      echo '{"method":"session/update","params":{"sessionId":"session-1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"hello"}}}}'
      echo '{"method":"session/update","params":{"sessionId":"session-1","update":{"sessionUpdate":"tool_call","toolCallId":"cmd-1","kind":"execute","status":"in_progress","rawInput":{"command":"echo hello"},"cwd":"/tmp"}}}'
      echo '{"id":77,"method":"session/request_permission","params":{"options":[{"optionId":"allow","name":"Allow"}]}}'
      echo '{"id":88,"method":"fs/readTextFile","params":{"path":"secret.txt"}}'
      while IFS= read -r reply; do
        printf '%s\n' "$reply" >> "$LOG"
        case "$reply" in
          *'"id":77'*) echo '{"id":3,"result":{"stopReason":"cancelled"}}'; exit 0 ;;
        esac
      done
      ;;
  esac
done
"#
    );
    let program = dir.path().join("fake-acp");
    std::fs::write(&program, format!("#!/bin/sh\n{script}")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut process = AcpProcess::spawn(
        program.to_str().unwrap(),
        "turn-1".into(),
        "/tmp".into(),
        "hello".into(),
    )
    .await
    .unwrap();

    let mut message_delta = false;
    let mut execute_call = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let event = process.recv().await.expect("event stream ended");
            if event.body["type"] == "agent_message_delta" {
                message_delta = event.body["delta"] == "hello";
            }
            if event.body["type"] == "item_updated"
                && event.body["item"]["type"] == "command_execution"
            {
                execute_call = event.body["item"]["command"] == "echo hello";
            }
            if event.body["type"] == "approval_requested" {
                assert_eq!(event.body["request_id"], "77");
                break;
            }
        }
    })
    .await
    .expect("permission request timed out");
    assert!(message_delta);
    assert!(execute_call);
    process
        .answer("77".into(), json!({"optionId":"allow"}))
        .await
        .unwrap();

    let mut completed = None;
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(event) = process.recv().await {
            if event.body["type"] == "turn_completed" {
                completed = Some(event.body);
                break;
            }
        }
    })
    .await
    .expect("turn completion timed out");
    assert_eq!(
        completed.unwrap()["turn"]["status"]["status"],
        "interrupted"
    );

    let requests: Vec<Value> = std::fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let permission = requests.iter().find(|request| request["id"] == 77).unwrap();
    assert_eq!(permission["result"]["outcome"]["optionId"], "allow");
    let unsupported = requests.iter().find(|request| request["id"] == 88).unwrap();
    assert_eq!(unsupported["error"]["code"], -32601);
    let _ = process.wait().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_maps_server_permission_decisions_to_available_options() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("stdin.jsonl");
    let script = format!(
        "LOG='{}'\n{}",
        log.display(),
        r#"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG"
  case "$line" in
    *'"method":"initialize"'*) echo '{"id":1,"result":{}}' ;;
    *'"method":"session/new"'*) echo '{"id":2,"result":{"sessionId":"session-1"}}' ;;
    *'"method":"session/prompt"'*)
      echo '{"id":77,"method":"session/request_permission","params":{"options":[{"optionId":"reject","kind":"reject_once"},{"optionId":"allow","kind":"allow_once"}]}}'
      while IFS= read -r reply; do
        printf '%s\n' "$reply" >> "$LOG"
        case "$reply" in
          *'"id":77'*) echo '{"id":3,"result":{"stopReason":"cancelled"}}'; exit 0 ;;
        esac
      done
      ;;
  esac
done
"#
    );
    let program = dir.path().join("fake-acp-decision");
    std::fs::write(&program, format!("#!/bin/sh\n{script}")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut process = AcpProcess::spawn(
        program.to_str().unwrap(),
        "turn-decision".into(),
        "/tmp".into(),
        "hello".into(),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if process.recv().await.unwrap().body["type"] == "approval_requested" {
                break;
            }
        }
    })
    .await
    .expect("permission request timed out");
    process
        .answer("77".into(), json!({"decision":"accept"}))
        .await
        .unwrap();
    let _ = process.wait().await.unwrap();
    let requests: Vec<Value> = std::fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let permission = requests.iter().find(|request| request["id"] == 77).unwrap();
    assert_eq!(permission["result"]["outcome"]["optionId"], "allow");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_resumes_session_when_agent_advertises_load_session() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("fake-acp-resume");
    let log = dir.path().join("stdin.jsonl");
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\nLOG='{}'\n{}",
            log.display(),
            r#"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG"
  case "$line" in
    *'"method":"initialize"'*) echo '{"id":1,"result":{"agentCapabilities":{"loadSession":true}}}' ;;
    *'"method":"session/load"'*) echo '{"id":2,"result":{"sessionId":"session-resumed"}}' ;;
    *'"method":"session/new"'*) echo '{"id":2,"result":{"sessionId":"session-new"}}' ;;
    *'"method":"session/prompt"'*) echo '{"id":3,"result":{"stopReason":"end_turn"}}'; exit 0 ;;
  esac
done
"#
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut process = AcpProcess::spawn_session(
        program.to_str().unwrap(),
        "turn-resume".into(),
        dir.path().to_string_lossy().into_owned(),
        "hello again".into(),
        Some("previous-session".into()),
    )
    .await
    .unwrap();
    let mut session = None;
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(event) = process.recv().await {
            if event.body["type"] == "harness_session" {
                session = Some(event.body["session"].clone());
            }
            if event.body["type"] == "turn_completed" {
                break;
            }
        }
    })
    .await
    .expect("resumed turn timed out");
    assert_eq!(session.unwrap(), "session-resumed");
    let requests: Vec<Value> = std::fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(requests.iter().any(|request| request["method"] == "session/load"
        && request["params"]["sessionId"] == "previous-session"));
    assert!(requests.iter().any(|request| request["method"] == "session/prompt"
        && request["params"]["sessionId"] == "session-resumed"));
}

#[test]
fn provider_profiles_select_acp_commands() {
    use agent_runner::harness::acp::AcpLaunchProfile;

    assert_eq!(AcpLaunchProfile::Gemini.command(), "gemini --acp");
    assert_eq!(AcpLaunchProfile::Hermes.command(), "hermes acp");
    assert_eq!(AcpLaunchProfile::Configured("fake-acp --fixture".into()).command(), "fake-acp --fixture");
    assert_eq!(agent_runner::harness::session::HarnessPrograms::default().acp_profile("gemini"), Some(AcpLaunchProfile::Gemini));
    assert_eq!(agent_runner::harness::session::HarnessPrograms::default().acp_profile("hermes"), Some(AcpLaunchProfile::Hermes));
    assert_eq!(agent_runner::harness::session::HarnessPrograms::default().acp_profile("acp"), Some(AcpLaunchProfile::Configured("gemini --acp".into())));
}

#[test]
fn builders_match_acp_shapes() {
    let init = initialize_request();
    assert_eq!(init["method"], "initialize");
    assert_eq!(init["params"]["protocolVersion"], 1);
    assert_eq!(
        init["params"]["clientCapabilities"]["fs"]["readTextFile"],
        false
    );
    assert_eq!(session_new_request("/work")["params"]["mcpServers"], json!([]));
    assert_eq!(session_load_request("s1", "/work")["method"], "session/load");
    assert_eq!(session_load_request("s1", "/work")["params"]["sessionId"], "s1");
    assert_eq!(
        session_prompt_request("s1", "hi")["params"]["prompt"][0]["text"],
        "hi"
    );
    assert_eq!(session_cancel_request("s1")["method"], "session/cancel");
    assert_eq!(
        permission_response(Some("allow")),
        json!({"outcome":{"outcome":"selected","optionId":"allow"}})
    );
    assert_eq!(permission_response(None)["outcome"]["outcome"], "cancelled");
}

#[test]
fn fixture_maps_deltas_tools_plan_and_completion() {
    let mut mapper = AcpMapper::new("turn-1");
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
            "agent_message_delta",
            "agent_message_delta",
            "reasoning_delta",
            "item_updated",
            "item_updated",
            "item_updated",
            "item_completed",
            "turn_completed"
        ]
    );
    assert_eq!(events[0].body["item_id"], events[1].body["item_id"]);
    assert_eq!(events[3].body["item"]["type"], "command_execution");
    assert_eq!(events[4].body["item"]["type"], "file_change");
    assert_eq!(events[5].body["item"]["type"], "plan");
    assert_eq!(events[7].body["turn"]["status"]["status"], "completed");
}

#[test]
fn cancelled_stop_reason_interrupts_turn() {
    let mut mapper = AcpMapper::new("turn");
    let events = mapper.map(&json!({"id":3,"result":{"stopReason":"cancelled"}}));
    assert_eq!(events[0].body["type"], "turn_completed");
    assert_eq!(events[0].body["turn"]["status"]["status"], "interrupted");
}
