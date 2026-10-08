use std::time::Duration;

use agent_runner::harness::claude::{
    claude_args, user_message_line, ClaudeMapper, ClaudeProcess, ClaudeTurn,
};
use agent_runner::harness::jsonl::{JsonlDecoder, JsonlError, MAX_JSONL_LINE};
use serde_json::{json, Value};

const FIXTURE: &str = include_str!("fixtures/claude_turn.jsonl");

#[test]
fn fixture_maps_expected_events_and_pairs_items() {
    let mut mapper = ClaudeMapper::new("turn-1", "claude-sonnet-4-6");
    let lines = FIXTURE
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap());
    let events: Vec<_> = lines.flat_map(|line| mapper.map(&line)).collect();
    let kinds: Vec<_> = events
        .iter()
        .map(|event| event.body["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "thread_settings_changed",
            "agent_message_delta",
            "agent_message_delta",
            "item_completed",
            "item_started",
            "item_completed",
            "item_started",
            "item_completed",
            "token_count",
            "turn_completed"
        ]
    );
    assert_eq!(events[1].body["item_id"], events[2].body["item_id"]);
    assert_eq!(events[1].body["item_id"], events[3].body["item"]["id"]);
    assert_eq!(events[4].body["item"]["type"], "command_execution");
    assert_eq!(events[4].body["item"]["id"], events[5].body["item"]["id"]);
    assert_eq!(events[5].body["item"]["command"], "echo ok");
    assert_eq!(events[5].body["item"]["status"], "completed");
    assert_eq!(events[7].body["item"]["type"], "file_change");
    assert_eq!(
        events[8].body["last"],
        json!({"input":123,"cached_input":10,"cache_write_input":2,"output":45,"reasoning_output":0})
    );
    assert_eq!(
        events[9].body["turn"]["status"],
        json!({"status":"completed"})
    );
    assert_eq!(
        events[0].body,
        json!({"type":"thread_settings_changed","settings":{"model":"claude-sonnet-4-6","reasoning_effort":null,"collaboration_mode":null}})
    );
}

#[test]
fn subagent_calls_summarize_their_child_messages() {
    let mut mapper = ClaudeMapper::new("turn-1", "claude-sonnet-4-6");
    let lines = [
        json!({"type":"assistant","message":{"id":"m1","content":[{"type":"tool_use","id":"t1","name":"Agent","input":{"subagent_type":"Explore","description":"find it","prompt":"look around"}}]}}),
        json!({"type":"assistant","parent_tool_use_id":"t1","message":{"id":"m2","content":[{"type":"text","text":"child text"},{"type":"tool_use","id":"c1","name":"Bash","input":{"command":"ls"}}]}}),
        json!({"type":"user","parent_tool_use_id":"t1","message":{"content":[{"type":"tool_result","tool_use_id":"c1","content":"a"}]}}),
        json!({"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t1","content":"found"}]}}),
    ];
    let events: Vec<_> = lines.iter().flat_map(|line| mapper.map(line)).collect();
    assert_eq!(events.len(), 2, "{events:#?}");
    let started = &events[0].body["item"];
    assert_eq!(started["type"], "subagent_call");
    assert_eq!(started["prompt"], "look around");
    assert_eq!(started["target_paths"], json!(["Explore"]));
    assert_eq!(started["states"], json!([{"path":"Explore","status":"running"}]));
    let done = &events[1].body["item"];
    assert_eq!(done["id"], started["id"]);
    assert_eq!(done["status"], "completed");
    assert_eq!(done["states"], json!([{"path":"Explore","status":"completed"}]));
}

#[test]
fn missing_result_fails_turn() {
    let mut mapper = ClaudeMapper::new("turn-1", "claude-sonnet-4-6");
    let event = mapper.finish_without_result(Some(7)).remove(0);
    assert_eq!(event.body["type"], "turn_completed");
    assert_eq!(event.body["turn"]["status"]["status"], "failed");
    assert_eq!(event.provider_ids["exit_code"], 7);
}

#[test]
fn jsonl_decodes_split_malformed_and_overlong_lines() {
    let mut decoder = JsonlDecoder::new();
    assert!(decoder.push(br#"{"a":"#).is_empty());
    assert_eq!(
        decoder.push(b"\"b\"}\nnot-json\n"),
        vec![
            Ok(json!({"a":"b"})),
            Err(JsonlError::Malformed {
                sample: "not-json".into()
            })
        ]
    );
    let overlong = vec![b'x'; MAX_JSONL_LINE + 1];
    assert!(decoder.push(&overlong).is_empty());
    assert_eq!(
        decoder.push(b"\n{}\n"),
        vec![Err(JsonlError::LineTooLong), Ok(json!({}))]
    );
}

fn request() -> ClaudeTurn {
    ClaudeTurn {
        turn_id: "turn-1".into(),
        session_id: "session-1".into(),
        first_turn: true,
        permission_mode: "default".into(),
        model: Some("claude-sonnet-4-6".into()),
        append_system_prompt: None,
        mcp_config: Some("/tmp/mcp.json".into()),
        cwd: None,
        images: Vec::new(),
    }
}

#[test]
fn argv_and_user_line_use_stream_json_shapes() {
    let args = claude_args(&request());
    assert!(args
        .windows(2)
        .any(|pair| pair == ["--session-id", "session-1"]));
    assert!(args
        .windows(2)
        .any(|pair| pair == ["--output-format", "stream-json"]));
    let line = user_message_line("hello", &[]);
    assert!(line.ends_with('\n'));
    assert_eq!(
        serde_json::from_str::<Value>(line.trim_end_matches('\n')).unwrap()["message"]["content"]
            [0]["text"],
        "hello"
    );
}

#[test]
fn user_line_carries_images_after_the_text() {
    let line = user_message_line(
        "look",
        &[
            "data:image/png;base64,AAAA".into(),
            "https://example.test/cat.jpg".into(),
        ],
    );
    let message: Value = serde_json::from_str(line.trim_end_matches('\n')).unwrap();
    assert_eq!(
        message["message"]["content"],
        json!([
            {"type":"text","text":"look"},
            {"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}},
            {"type":"image","source":{"type":"url","url":"https://example.test/cat.jpg"}},
        ])
    );
}

#[test]
fn mcp_config_controls_permission_prompt_tool() {
    let with = claude_args(&request());
    assert!(with.windows(2).any(|pair| pair == ["--mcp-config", "/tmp/mcp.json"]));
    assert!(with.iter().any(|arg| arg == "--permission-prompt-tool"));
    let mut bare = request();
    bare.mcp_config = None;
    let without = claude_args(&bare);
    assert!(!without.iter().any(|arg| arg == "--mcp-config"));
    assert!(!without.iter().any(|arg| arg == "--permission-prompt-tool"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_reads_fixture_and_completes() {
    let fixture = FIXTURE
        .lines()
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\\n");
    let script = format!("printf '%s\\n' '{}'", fixture.replace('\'', "'\\''"));
    let mut process =
        ClaudeProcess::spawn_with_args("/bin/sh", vec!["-c".into(), script], request(), "hello")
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
    assert!(got
        .iter()
        .any(|event| event.body["type"] == "turn_completed"));
    let _ = process.wait().await.unwrap();
}
