use agent_runner::harness::opencode::{OpenCodeClient, OpenCodeMapper, SseDecoder};
use serde_json::{json, Value};

const FIXTURE: &str = include_str!("fixtures/opencode_events.jsonl");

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
        client, "sess", "turn", "hello", None,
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
