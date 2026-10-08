use agent_runner::harness::opencode::{prompt_body, OpenCodeClient, OpenCodeMapper, SseDecoder};
use serde_json::{json, Value};

const FIXTURE: &str = include_str!("fixtures/opencode_events.jsonl");

#[test]
fn prompt_body_sends_images_as_file_parts() {
    let body = prompt_body(
        "look",
        &[
            "data:image/webp;base64,AAAA".into(),
            "https://example.test/cat.JPG".into(),
            "https://example.test/blob".into(),
        ],
        Some(json!({"providerID":"p","modelID":"m"})),
    );
    assert_eq!(
        body,
        json!({
            "parts": [
                {"type":"text","text":"look"},
                {"type":"file","mime":"image/webp","url":"data:image/webp;base64,AAAA"},
                {"type":"file","mime":"image/jpeg","url":"https://example.test/cat.JPG"},
                {"type":"file","mime":"image/png","url":"https://example.test/blob"},
            ],
            "model": {"providerID":"p","modelID":"m"},
        })
    );
}

#[test]
fn fixture_maps_snapshots_tools_permissions_and_terminal_events() {
    let mut mapper = OpenCodeMapper::new("turn-1", "sess-1");
    let events: Vec<_> = FIXTURE
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .flat_map(|value| mapper.map(&value))
        .collect();
    let deltas: String = events
        .iter()
        .filter(|event| event.body["type"] == "agent_message_delta")
        .map(|event| event.body["delta"].as_str().unwrap())
        .collect();
    assert_eq!(deltas, "Hi there!");
    assert_eq!(
        events
            .iter()
            .filter(|event| event.body["type"] == "item_completed"
                && event.body["item"]["type"] == "command_execution")
            .count(),
        1
    );
    assert!(events
        .iter()
        .any(|event| event.body["type"] == "item_completed"
            && event.body["item"]["type"] == "file_change"));
    assert!(events
        .iter()
        .any(|event| event.body["type"] == "approval_requested"
            && event.body["permission_id"] == "perm-1"));
    assert_eq!(
        events
            .iter()
            .filter(|event| event.body["type"] == "turn_completed")
            .count(),
        1
    );
    assert_eq!(
        events.last().unwrap().body["turn"]["status"]["status"],
        "completed"
    );
    let error = json!({"type":"session.error","properties":{"sessionID":"sess-1","error":{"message":"failed"}}});
    assert_eq!(
        mapper.map(&error)[0].body["turn"]["status"]["status"],
        "failed"
    );
}

#[test]
fn sse_decoder_handles_multiline_comments_crlf_and_partial_chunks() {
    let mut decoder = SseDecoder::new();
    let decoded = decoder.push(b": heartbeat\r\ndata: {\"type\":\r\ndata: \"ready\",\r\ndata: \"properties\":{}}\r\n\r\ntrailing\r");
    assert_eq!(decoded, vec![Ok(json!({"type":"ready","properties":{}}))]);
    assert!(decoder.push(b"\n").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribes_before_prompt_and_maps_stream_events() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read);
        let mut request = String::new();
        reader.read_line(&mut request).await.unwrap();
        assert!(request.starts_with("GET /event "));
        loop {
            request.clear();
            if reader.read_line(&mut request).await.unwrap() == 0 || request == "\r\n" {
                break;
            }
        }
        write.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
        let connected = b"data: {\"type\":\"server.connected\",\"properties\":{}}\n\n";
        write
            .write_all(format!("{:X}\r\n", connected.len()).as_bytes())
            .await
            .unwrap();
        write.write_all(connected).await.unwrap();
        write.write_all(b"\r\n").await.unwrap();
        let (prompt_stream, _) = listener.accept().await.unwrap();
        let (prompt_read, mut prompt_write) = prompt_stream.into_split();
        let mut prompt_reader = BufReader::new(prompt_read);
        let mut prompt_request = String::new();
        prompt_reader.read_line(&mut prompt_request).await.unwrap();
        assert!(prompt_request.starts_with("POST /session/sess/prompt_async "));
        let mut content_length = 0;
        loop {
            let mut line = String::new();
            if prompt_reader.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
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
        let mut bytes = vec![0; content_length];
        prompt_reader.read_exact(&mut bytes).await.unwrap();
        let body = String::from_utf8(bytes).unwrap();
        let prompt: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(prompt["parts"][0]["text"], "hello");
        prompt_write
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        let message = b"data: {\"type\":\"message.part.updated\",\"properties\":{\"sessionID\":\"sess\",\"part\":{\"id\":\"p\",\"messageID\":\"m\",\"type\":\"text\",\"text\":\"hello\"}}}\n\n";
        let idle = b"data: {\"type\":\"session.idle\",\"properties\":{\"sessionID\":\"sess\"}}\n\n";
        for data in [message.as_slice(), idle.as_slice()] {
            write
                .write_all(format!("{:X}\r\n", data.len()).as_bytes())
                .await
                .unwrap();
            write.write_all(data).await.unwrap();
            write.write_all(b"\r\n").await.unwrap();
        }
    });
    let client = OpenCodeClient::new(format!("http://{address}"), None);
    let mut session = agent_runner::harness::opencode::OpenCodeSession::start(
        client, "sess", "turn", "hello", Vec::new(), None,
    )
    .await
    .unwrap();
    let mut events = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(event) = session.recv().await {
            let done = event.body["type"] == "turn_completed";
            events.push(event);
            if done {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(events
        .iter()
        .any(|event| event.body["type"] == "agent_message_delta"));
    assert_eq!(
        events.last().unwrap().body["turn"]["status"]["status"],
        "completed"
    );
    server.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn event_stream_preserves_order_within_one_chunk() {
    use futures_util::StreamExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read);
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                break;
            }
        }
        let body = b"data: {\"n\":1}\n\ndata: {\"n\":2}\n\ndata: {\"n\":3}\n\n";
        write
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        write.write_all(body).await.unwrap();
    });
    let client = OpenCodeClient::new(format!("http://{address}"), None);
    let events = client.events().await.unwrap();
    let order: Vec<_> = events
        .map(|event| event.unwrap()["n"].clone())
        .collect()
        .await;
    assert_eq!(order, vec![json!(1), json!(2), json!(3)]);
    server.await.unwrap();
}

#[test]
fn sse_decoder_finish_joins_multiline_data_with_newlines() {
    let mut decoder = SseDecoder::new();
    assert!(decoder.push(b"data: {\"a\":\ndata: 1}").is_empty());
    assert_eq!(decoder.finish(), vec![Ok(json!({"a": 1}))]);
}

#[test]
fn permission_requests_map_to_exec_and_patch_approvals() {
    let mut mapper = OpenCodeMapper::new("turn-1", "sess-1");
    let bash = json!({"type":"permission.asked","properties":{"id":"per_b","sessionID":"sess-1","permission":"bash","patterns":["ls -la"],"metadata":{},"always":["ls *"]}});
    let body = &mapper.map(&bash)[0].body;
    assert_eq!(body["type"], "approval_requested");
    assert_eq!(body["kind"], "exec");
    assert_eq!(body["request_id"], "per_b");
    assert_eq!(body["params"]["command"], "ls -la");
    let edit = json!({"type":"permission.asked","properties":{"id":"per_e","sessionID":"sess-1","permission":"edit","patterns":["a.rs"],"metadata":{"filepath":"/work/a.rs","diff":"@@ -1 +1 @@\n-a\n+b\n"},"always":["*"]}});
    let body = &mapper.map(&edit)[0].body;
    assert_eq!(body["kind"], "patch");
    assert_eq!(body["request_id"], "per_e");
    assert_eq!(
        body["changes"],
        json!([{"path":"/work/a.rs","kind":{"type":"update"},"unified_diff":"@@ -1 +1 @@\n-a\n+b\n"}])
    );
    let other = json!({"type":"permission.asked","properties":{"id":"per_x","sessionID":"sess-1","permission":"external_directory","patterns":["/etc/*"],"metadata":{},"always":[]}});
    let body = &mapper.map(&other)[0].body;
    assert_eq!(body["kind"], "other");
    assert_eq!(body["request_id"], "per_x");
}

/// Serves `/event` from `events` and records every other request, answering
/// it with `true`.
async fn fake_server(
    events: tokio::sync::mpsc::Receiver<String>,
) -> (
    String,
    tokio::sync::mpsc::UnboundedReceiver<(String, Value)>,
) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (requests, received) = tokio::sync::mpsc::unbounded_channel();
    let events = std::sync::Arc::new(tokio::sync::Mutex::new(Some(events)));
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let requests = requests.clone();
            let events = events.clone();
            tokio::spawn(async move {
                let (read, mut write) = stream.into_split();
                let mut reader = BufReader::new(read);
                loop {
                    let mut start = String::new();
                    if reader.read_line(&mut start).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let mut length = 0;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                        if line.to_ascii_lowercase().starts_with("content-length:") {
                            length = line[15..].trim().parse().unwrap();
                        }
                    }
                    if start.starts_with("GET /event ") {
                        let mut events = events.lock().await.take().unwrap();
                        write.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
                        while let Some(event) = events.recv().await {
                            let data = format!("data: {event}\n\n");
                            let chunk = format!("{:X}\r\n{data}\r\n", data.len());
                            if write.write_all(chunk.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                        let _ = write.write_all(b"0\r\n\r\n").await;
                        return;
                    }
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).await.unwrap();
                    let path = start.split(' ').nth(1).unwrap_or_default().to_owned();
                    let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let _ = requests.send((path, body));
                    write
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4\r\n\r\ntrue")
                        .await
                        .unwrap();
                }
            });
        }
    });
    (format!("http://{address}"), received)
}

async fn within<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(5), future)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permissions_are_answered_and_unsupported_ones_rejected() {
    let (events, stream) = tokio::sync::mpsc::channel(16);
    let (base, mut requests) = fake_server(stream).await;
    events
        .send(json!({"type":"server.connected","properties":{}}).to_string())
        .await
        .unwrap();
    let mut session = agent_runner::harness::opencode::OpenCodeSession::start(
        OpenCodeClient::new(base, None),
        "sess",
        "turn",
        "hello",
        Vec::new(),
        None,
    )
    .await
    .unwrap();
    let (path, _) = within(requests.recv()).await.unwrap();
    assert_eq!(path, "/session/sess/prompt_async");
    for event in [
        json!({"type":"permission.asked","properties":{"id":"per_x","sessionID":"sess","permission":"external_directory","patterns":["/etc/*"],"metadata":{},"always":[]}}),
        json!({"type":"permission.asked","properties":{"id":"per_b","sessionID":"sess","permission":"bash","patterns":["ls"],"metadata":{},"always":[]}}),
    ] {
        events.send(event.to_string()).await.unwrap();
    }
    let (path, body) = within(requests.recv()).await.unwrap();
    assert_eq!(path, "/session/sess/permissions/per_x");
    assert_eq!(body, json!({"response":"reject"}));
    let mut seen = Vec::new();
    let approval = within(async {
        loop {
            let event = session.recv().await.unwrap();
            if event.body["type"] == "approval_requested" {
                break event;
            }
            seen.push(event);
        }
    })
    .await;
    assert_eq!(approval.body["request_id"], "per_b");
    assert!(
        seen.iter().any(|event| event.body["type"] == "warning"),
        "{:?}",
        seen.iter().map(|event| &event.body).collect::<Vec<_>>()
    );
    session
        .answer("per_b", &json!({"decision":"acceptForSession"}))
        .await
        .unwrap();
    let (path, body) = within(requests.recv()).await.unwrap();
    assert_eq!(path, "/session/sess/permissions/per_b");
    assert_eq!(body, json!({"response":"always"}));
}
