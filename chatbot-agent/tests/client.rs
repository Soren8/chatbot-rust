use chatbot_agent::{
    client::{HttpModelClient, ModelClient, ModelError, ProviderEndpoint, WireApi},
    model::{Prompt, ResponseEvent, WireOptions},
    wire::{self, sse::SseFramer},
};
use futures_util::StreamExt;
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

fn prompt() -> Prompt {
    Prompt {
        instructions: "Be helpful".into(),
        input: vec![],
        tools: vec![],
        parallel_tool_calls: true,
        reasoning_effort: None,
        prompt_cache_key: None,
        max_output_tokens: None,
    }
}

fn options() -> WireOptions {
    WireOptions {
        model: "test-model".into(),
        supports_custom_tools: true,
        supports_reasoning_items: true,
        tool_results_as_user_messages: false,
    }
}

async fn serve(response: Vec<u8>) -> (SocketAddr, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        let header_end = loop {
            let count = socket.read(&mut buffer).await.unwrap();
            assert!(count > 0);
            request.extend_from_slice(&buffer[..count]);
            if let Some(index) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                break index + 4;
            }
        };
        let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
        let content_length = headers
            .lines()
            .find_map(|line| {
                line.strip_prefix("content-length:")?
                    .trim()
                    .parse::<usize>()
                    .ok()
            })
            .unwrap_or(0);
        while request.len() < header_end + content_length {
            let count = socket.read(&mut buffer).await.unwrap();
            assert!(count > 0);
            request.extend_from_slice(&buffer[..count]);
        }
        let captured = String::from_utf8_lossy(&request).into_owned();
        socket.write_all(&response).await.unwrap();
        captured
    });
    (address, task)
}

fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

async fn direct_decode(api: WireApi, fixture: &[u8]) -> Vec<ResponseEvent> {
    let mut framer = SseFramer::new();
    let mut events = framer.push(fixture);
    events.extend(framer.finish());
    let mut decoded = Vec::new();
    match api {
        WireApi::Responses => {
            let mut decoder = wire::responses::StreamDecoder::new();
            for event in &events {
                decoded.extend(decoder.on_event(event).unwrap());
            }
        }
        WireApi::ChatCompletions => {
            let mut decoder = wire::chat::StreamDecoder::new();
            for event in &events {
                decoded.extend(decoder.on_event(event).unwrap());
            }
            decoded.extend(decoder.finish());
        }
        WireApi::Messages => {
            let mut decoder = wire::messages::StreamDecoder::new();
            for event in &events {
                decoded.extend(decoder.on_event(event).unwrap());
            }
        }
    }
    decoded
}

#[tokio::test]
async fn streams_each_wire_and_builds_expected_requests() {
    let cases = [
        (
            WireApi::Responses,
            "responses",
            include_bytes!("fixtures/responses_tools.sse").as_slice(),
            "authorization: bearer secret",
        ),
        (
            WireApi::ChatCompletions,
            "chat/completions",
            include_bytes!("fixtures/chat_tools.sse").as_slice(),
            "authorization: bearer secret",
        ),
        (
            WireApi::Messages,
            "messages",
            include_bytes!("fixtures/messages_tools.sse").as_slice(),
            "x-api-key: secret",
        ),
    ];
    for (api, path, fixture, auth) in cases {
        let body = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", fixture.len()).into_bytes();
        let mut canned = body;
        canned.extend_from_slice(fixture);
        let (address, task) = serve(canned).await;
        let mut endpoint = ProviderEndpoint::new(api, format!("http://{address}/v1/"));
        endpoint.api_key = Some("secret".into());
        let client = HttpModelClient::new(endpoint);
        let mut actual = client.stream(&prompt(), &options()).await.unwrap();
        let mut events = Vec::new();
        while let Some(event) = actual.next().await {
            events.push(event.unwrap());
        }
        let request = task.await.unwrap().to_ascii_lowercase();
        assert!(request.starts_with(&format!("post /v1/{path} http/1.1")));
        assert!(request.contains(auth));
        let body = request.split("\r\n\r\n").nth(1).unwrap();
        let value: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(value["stream"], true);
        assert_eq!(events, direct_decode(api, fixture).await);
        assert!(matches!(
            events.last(),
            Some(ResponseEvent::Completed { .. })
        ));
    }
}

async fn error_for(status: u16, headers: &str, body: &str) -> ModelError {
    let (address, task) = serve(response(status, headers, body.as_bytes())).await;
    let client = HttpModelClient::new(ProviderEndpoint::new(
        WireApi::Responses,
        format!("http://{address}/v1"),
    ));
    let result = match client.stream(&prompt(), &options()).await {
        Ok(_) => panic!("expected HTTP error"),
        Err(error) => error,
    };
    task.await.unwrap();
    result
}

#[tokio::test]
async fn classifies_http_errors() {
    assert!(
        matches!(error_for(429, "Retry-After: 7\r\n", "busy").await, ModelError::Retryable { retry_after: Some(delay), .. } if delay == Duration::from_secs(7))
    );
    assert!(matches!(
        error_for(
            429,
            "",
            r#"{"error":{"code":"insufficient_quota","message":"over quota"}}"#
        )
        .await,
        ModelError::UsageLimit { .. }
    ));
    assert!(matches!(
        error_for(503, "", "unavailable").await,
        ModelError::Retryable { .. }
    ));
    assert!(matches!(
        error_for(401, "", "denied").await,
        ModelError::Unauthorized { status: 401, .. }
    ));
    assert!(matches!(
        error_for(400, "", r#"{"error":{"code":"context_length_exceeded"}}"#).await,
        ModelError::ContextWindowExceeded
    ));
    assert!(matches!(
        error_for(400, "", "invalid input").await,
        ModelError::BadRequest { status: 400, .. }
    ));
}

#[tokio::test]
async fn truncated_stream_yields_retryable_error() {
    let data = b"event: response.created\ndata: {}\n\n";
    let mut canned = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", data.len()).into_bytes();
    canned.extend_from_slice(data);
    let (address, task) = serve(canned).await;
    let client = HttpModelClient::new(ProviderEndpoint::new(
        WireApi::Responses,
        format!("http://{address}/v1"),
    ));
    let mut stream = client.stream(&prompt(), &options()).await.unwrap();
    let mut items = Vec::new();
    while let Some(item) = stream.next().await {
        items.push(item);
    }
    assert!(matches!(
        items.last(),
        Some(Err(ModelError::Retryable { .. }))
    ));
    task.await.unwrap();
}

#[tokio::test]
async fn idle_stream_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        let _ = socket.read(&mut request).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
            .await
            .unwrap();
        socket
            .write_all(b"event: response.created\ndata: {}\n\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let mut endpoint = ProviderEndpoint::new(WireApi::Responses, format!("http://{address}/v1"));
    endpoint.stream_idle_timeout = Duration::from_millis(200);
    let client = HttpModelClient::new(endpoint);
    timeout(Duration::from_secs(5), async {
        let mut stream = client.stream(&prompt(), &options()).await.unwrap();
        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(first, ResponseEvent::Created);
        assert!(matches!(stream.next().await, Some(Err(ModelError::Retryable { message, .. })) if message == "stream idle timeout"));
    }).await.unwrap();
    server.abort();
}

#[tokio::test]
async fn connection_refused_is_retryable() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let client = HttpModelClient::new(ProviderEndpoint::new(
        WireApi::Responses,
        format!("http://{address}/v1"),
    ));
    let result = client.stream(&prompt(), &options()).await;
    assert!(matches!(result, Err(ModelError::Retryable { .. })));
}

#[tokio::test]
async fn context_error_in_response_stream_is_classified() {
    let data = b"event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"context_length_exceeded\",\"message\":\"too long\"}}}\n\n";
    let mut canned = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", data.len()).into_bytes();
    canned.extend_from_slice(data);
    let (address, task) = serve(canned).await;
    let client = HttpModelClient::new(ProviderEndpoint::new(
        WireApi::Responses,
        format!("http://{address}/v1"),
    ));
    let mut stream = client.stream(&prompt(), &options()).await.unwrap();
    assert!(matches!(
        stream.next().await,
        Some(Err(ModelError::ContextWindowExceeded))
    ));
    task.await.unwrap();
}
