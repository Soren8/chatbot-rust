use chatbot_agent::mcp::{McpCallResult, McpError, McpHttpClient, McpHttpConfig};
use chatbot_core::{
    agent_egress::{EgressError, Resolver},
    ExternalConnectionsConfig,
};
use std::{net::{IpAddr, SocketAddr}, time::Duration};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;

async fn read_request(socket: &mut TcpStream) -> (String, Value) {
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    let end = loop {
        let count = socket.read(&mut chunk).await.unwrap();
        assert!(count > 0);
        bytes.extend_from_slice(&chunk[..count]);
        if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8_lossy(&bytes[..end]).into_owned();
    let length = headers
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .and_then(|v| v.trim().parse::<usize>().ok())
        })
        .unwrap_or(0);
    while bytes.len() < end + length {
        let count = socket.read(&mut chunk).await.unwrap();
        assert!(count > 0);
        bytes.extend_from_slice(&chunk[..count]);
    }
    let value = serde_json::from_slice(&bytes[end..end + length]).unwrap();
    (headers, value)
}

async fn reply(socket: &mut TcpStream, content_type: &str, body: &str, extra: &str) {
    socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
}

fn config(address: SocketAddr) -> McpHttpConfig {
    McpHttpConfig::new("mock", format!("http://{address}/mcp"))
}

struct FakeResolver(Vec<IpAddr>);

impl Resolver for FakeResolver {
    fn resolve(&self, _: &str, _: u16) -> Result<Vec<IpAddr>, EgressError> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn production_constructor_rejects_public_host_resolving_to_loopback() {
    let policy = ExternalConnectionsConfig {
        enabled: true,
        allowed_users: vec!["alice".into()],
        allow_public_https: true,
        targets: Vec::new(),
    };
    let result = McpHttpClient::connect(
        McpHttpConfig::new("public", "https://public.example/mcp"),
        &policy,
        "alice",
        FakeResolver(vec!["127.0.0.1".parse().unwrap()]),
    )
    .await;
    assert!(matches!(result, Err(McpError::Egress(EgressError::Blocked))));
}

#[tokio::test]
async fn production_constructor_pins_matching_target_address() {
    let policy = ExternalConnectionsConfig {
        enabled: true,
        allowed_users: vec!["alice".into()],
        allow_public_https: false,
        targets: vec![chatbot_core::config::ExternalTarget {
            id: "internal".into(),
            base_url: "https://service.example/internal".into(),
            allowed_users: vec!["alice".into()],
            allowed_ips: vec!["10.1.2.3".parse().unwrap()],
            allow_tunneled_http: false,
        }],
    };
    let client = McpHttpClient::connect(
        McpHttpConfig::new("internal", "https://service.example/internal"),
        &policy,
        "alice",
        FakeResolver(vec!["10.1.2.3".parse().unwrap()]),
    )
    .await;
    // Startup attempts a network connection, but authorization/pinning occurs before it.
    assert!(!matches!(client, Err(McpError::Egress(_))));
}

#[tokio::test]
async fn production_constructor_rejects_private_loopback_under_default_policy() {
    let result = McpHttpClient::connect(
        config("127.0.0.1:8000".parse().unwrap()),
        &ExternalConnectionsConfig::default(),
        "alice",
        FakeResolver(vec!["127.0.0.1".parse().unwrap()]),
    )
    .await;
    assert!(matches!(result, Err(McpError::Egress(EgressError::Blocked))));
}

#[tokio::test]
async fn production_constructor_accepts_policy_allowed_public_endpoint() {
    let policy = ExternalConnectionsConfig {
        enabled: true,
        allowed_users: vec!["alice".into()],
        allow_public_https: true,
        targets: Vec::new(),
    };
    // Constructor validates before connecting; this valid endpoint need not be reachable.
    let result = McpHttpClient::connect(
        McpHttpConfig::new("public", "https://example.com/mcp"),
        &policy,
        "alice",
        FakeResolver(vec!["8.8.8.8".parse().unwrap()]),
    )
    .await;
    assert!(result.is_err());
    assert!(!matches!(result, Err(McpError::Egress(_))));
}

#[tokio::test]
async fn json_init_session_and_sse_tool_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let (_, init) = read_request(&mut socket).await;
        reply(
            &mut socket,
            "application/json",
            &json!({"jsonrpc":"2.0","id":init["id"],"result":{"protocolVersion":"2025-06-18"}})
                .to_string(),
            "Mcp-Session-Id: session-1\r\n",
        )
        .await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let (headers, initialized) = read_request(&mut socket).await;
        assert_eq!(initialized["method"], "notifications/initialized");
        assert!(headers
            .to_ascii_lowercase()
            .contains("mcp-session-id: session-1"));
        assert!(headers
            .to_ascii_lowercase()
            .contains("mcp-protocol-version: 2025-06-18"));
        reply(&mut socket, "application/json", "", "").await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let (headers, request) = read_request(&mut socket).await;
        assert!(headers
            .to_ascii_lowercase()
            .contains("mcp-session-id: session-1"));
        assert!(headers
            .to_ascii_lowercase()
            .contains("mcp-protocol-version: 2025-06-18"));
        let data = format!(
            "data: {}\ndata: {}\n\n",
            "",
            json!({"jsonrpc":"2.0","id":request["id"],"result":{"content":[{"type":"text","text":"ok"}],"isError":false}})
        );
        socket
            .write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n{data}")
                    .as_bytes(),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    let http = reqwest::Client::new();
    let mut client = McpHttpClient::connect_unchecked(config(address), http).await.unwrap();
    let result = tokio::time::timeout(
        Duration::from_millis(100),
        client.call_tool("hello", json!({}), CancellationToken::new()),
    )
    .await
    .expect("SSE response should return before the stream closes")
    .unwrap();
    assert_eq!(result.content[0]["text"], "ok");
    server.await.unwrap();
}

#[tokio::test]
async fn pagination_filters_and_schema_sanitizing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let (_, init) = read_request(&mut socket).await;
        reply(
            &mut socket,
            "application/json",
            &json!({"jsonrpc":"2.0","id":init["id"],"result":{}}).to_string(),
            "",
        )
        .await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let (_, _) = read_request(&mut socket).await;
        reply(&mut socket, "application/json", "", "").await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let (_, request) = read_request(&mut socket).await;
        assert_eq!(request["method"], "tools/list");
        let huge = "x".repeat(65 * 1024);
        let result = json!({"tools":[{"name":"keep","inputSchema":{"$schema":"x","$id":"x","properties":{"a":{"$id":"drop","type":"string"}}}},{"name":"skip","inputSchema":{"type":"object"}},{"name":"huge","inputSchema":{"description":huge}}],"nextCursor":"next"});
        reply(
            &mut socket,
            "application/json",
            &json!({"jsonrpc":"2.0","id":request["id"],"result":result}).to_string(),
            "",
        )
        .await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let (_, request) = read_request(&mut socket).await;
        assert_eq!(request["params"]["cursor"], "next");
        reply(&mut socket, "application/json", &json!({"jsonrpc":"2.0","id":request["id"],"result":{"tools":[{"name":"second","inputSchema":{"type":"object"}}]}}).to_string(), "").await;
    });
    let mut cfg = config(address);
    cfg.enabled_tools = Some(vec!["keep".into(), "huge".into(), "second".into()]);
    cfg.disabled_tools = vec!["huge".into()];
    let mut client = McpHttpClient::connect_unchecked(cfg, reqwest::Client::new())
        .await
        .unwrap();
    let tools = client.list_tools().await.unwrap();
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0].name, "keep");
    assert_eq!(tools[0].input_schema["$schema"], Value::Null);
    assert_eq!(tools[0].input_schema["properties"]["a"]["$id"], Value::Null);
    assert_eq!(tools[1].name, "second");
    server.await.unwrap();
}

#[tokio::test]
async fn json_rpc_error_timeout_cancel_and_output_format() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let (_, init) = read_request(&mut socket).await;
        reply(
            &mut socket,
            "application/json",
            &json!({"jsonrpc":"2.0","id":init["id"],"result":{}}).to_string(),
            "",
        )
        .await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let (_, _) = read_request(&mut socket).await;
        reply(&mut socket, "application/json", "", "").await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let (_, request) = read_request(&mut socket).await;
        reply(
            &mut socket,
            "application/json",
            &json!({"jsonrpc":"2.0","id":request["id"],"error":{"code":-1,"message":"bad"}})
                .to_string(),
            "",
        )
        .await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let _ = read_request(&mut socket).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    let mut cfg = config(address);
    cfg.tool_timeout = Duration::from_millis(50);
    let mut client = McpHttpClient::connect_unchecked(cfg, reqwest::Client::new())
        .await
        .unwrap();
    assert!(matches!(
        client
            .call_tool("bad", json!({}), CancellationToken::new())
            .await,
        Err(McpError::JsonRpc { code: -1, .. })
    ));
    assert!(matches!(
        client
            .call_tool("slow", json!({}), CancellationToken::new())
            .await,
        Err(McpError::Timeout)
    ));
    server.abort();
    let result = McpCallResult {
        content: vec![
            json!({"type":"text","text":"hello"}),
            json!({"type":"text","text":"world"}),
        ],
        structured: None,
        is_error: false,
    };
    assert_eq!(
        result.format_output(Duration::from_millis(1200)),
        "Wall time: 1.2000 seconds\nOutput:\nhello\nworld"
    );
}

#[tokio::test]
async fn session_expired_on_request_404() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let (_, init) = read_request(&mut socket).await;
        reply(
            &mut socket,
            "application/json",
            &json!({"jsonrpc":"2.0","id":init["id"],"result":{}}).to_string(),
            "Mcp-Session-Id: expired-session\r\n",
        )
        .await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let (_, _) = read_request(&mut socket).await;
        reply(&mut socket, "application/json", "", "").await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let (headers, _) = read_request(&mut socket).await;
        assert!(headers
            .to_ascii_lowercase()
            .contains("mcp-session-id: expired-session"));
        socket
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    let mut client = McpHttpClient::connect_unchecked(config(address), reqwest::Client::new())
        .await
        .unwrap();
    assert!(matches!(
        client.list_resources(None).await,
        Err(McpError::SessionExpired)
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn cancellation_sends_notification() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let (_, init) = read_request(&mut socket).await;
        reply(
            &mut socket,
            "application/json",
            &json!({"jsonrpc":"2.0","id":init["id"],"result":{}}).to_string(),
            "",
        )
        .await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let (_, _) = read_request(&mut socket).await;
        reply(&mut socket, "application/json", "", "").await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let (_, _) = read_request(&mut socket).await;
        let (mut socket, _) = listener.accept().await.unwrap();
        let (_, cancel) = read_request(&mut socket).await;
        assert_eq!(cancel["method"], "notifications/cancelled");
        let _ = socket.shutdown().await;
    });
    let mut cfg = config(address);
    cfg.tool_timeout = Duration::from_secs(2);
    let mut client = McpHttpClient::connect_unchecked(cfg, reqwest::Client::new())
        .await
        .unwrap();
    let cancel = CancellationToken::new();
    let child = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        child.cancel();
    });
    assert!(matches!(
        client.call_tool("slow", json!({}), cancel).await,
        Err(McpError::Cancelled)
    ));
    server.await.unwrap();
}
