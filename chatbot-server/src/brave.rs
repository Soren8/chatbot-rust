use std::time::Duration;

use anyhow::Result;
use once_cell::sync::OnceCell;
use reqwest::Client;
use serde::Deserialize;
use tracing::{info, warn};

#[derive(Deserialize)]
struct LlmContextResponse {
    grounding: Option<Grounding>,
}

#[derive(Deserialize)]
struct Grounding {
    generic: Vec<GroundingItem>,
}

#[derive(Deserialize)]
struct GroundingItem {
    url: String,
    title: Option<String>,
    snippets: Vec<String>,
}

/// Public Brave Search API base; `search_providers.brave.base_url` overrides it.
const DEFAULT_BASE_URL: &str = "https://api.search.brave.com/res/v1";

/// Whole-request bound so a stalled Brave upstream cannot hold a generation.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

static HTTP_CLIENT: OnceCell<Client> = OnceCell::new();

fn http_client() -> &'static Client {
    HTTP_CLIENT.get_or_init(|| {
        Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .expect("Brave HTTP client")
    })
}

#[derive(Clone)]
pub struct BraveClient {
    api_key: String,
    /// Explicit fake results for owned routers: `Some` returns without HTTP.
    fake_results: Option<String>,
    endpoint: String,
}

impl BraveClient {
    fn new(api_key: String, fake_results: Option<String>, base_url: Option<&str>) -> Self {
        let base_url = base_url.filter(|url| !url.is_empty()).unwrap_or(DEFAULT_BASE_URL);
        Self {
            api_key,
            fake_results,
            endpoint: format!("{}/llm/context", base_url.trim_end_matches('/')),
        }
    }

    pub async fn search(&self, query: &str) -> Result<String> {
        if let Some(ref fake) = self.fake_results {
            return Ok(fake.clone());
        }

        let response = http_client()
            .get(&self.endpoint)
            .query(&[("q", query)])
            .header("X-Subscription-Token", &self.api_key)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("Brave LLM Context transport request failed"))?;
        let status = response.status();
        if !status.is_success() {
            anyhow::bail!("Brave LLM Context returned HTTP {status}");
        }
        let resp: LlmContextResponse = response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("Brave LLM Context returned invalid JSON"))?;

        let items = resp.grounding.map(|g| g.generic).unwrap_or_default();
        if items.is_empty() {
            return Ok("No results found.".to_string());
        }

        Ok(items
            .iter()
            .filter(|item| !item.snippets.is_empty())
            .map(|item| {
                let header = match &item.title {
                    Some(title) => format!("## {}\n{}", title, item.url),
                    None => item.url.clone(),
                };
                format!("{}\n{}", header, item.snippets.join("\n"))
            })
            .collect::<Vec<_>>()
            .join("\n\n"))
    }
}

/// Returns a `BraveClient` for an explicit key, otherwise `None`.
/// `fake_results` `Some` short-circuits `search` without HTTP; `base_url`
/// `None` means the public Brave API. Dispatch calls this only in the gated
/// search branches so explicit router keys stay isolated.
pub fn brave_client_with_key(
    key: Option<&str>,
    fake_results: Option<String>,
    base_url: Option<&str>,
) -> Option<BraveClient> {
    match key {
        Some(key) if !key.is_empty() => {
            info!("Brave Search client initialized");
            Some(BraveClient::new(key.to_owned(), fake_results, base_url))
        }
        _ => {
            warn!("BRAVE_API_KEY not set; Brave Search disabled");
            None
        }
    }
}

/// Returns a `BraveClient` if `BRAVE_API_KEY` is set, otherwise `None`, at
/// the configured `search_providers.brave.base_url`.
/// Reads the env var on each call — cheap, and avoids singleton issues in tests.
/// The underlying HTTP connection pool (`http_client()`) is still a singleton.
pub fn brave_client() -> Option<BraveClient> {
    let config = chatbot_core::config::app_config();
    brave_client_with_key(
        std::env::var("BRAVE_API_KEY").ok().as_deref(),
        None,
        config.search_providers.brave.base_url.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::BraveClient;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        sync::oneshot,
    };

    async fn spawn_mock(status: &str, body: &'static str) -> (String, oneshot::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("mock address");
        let (request_tx, request_rx) = oneshot::channel();
        let status = status.to_owned();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept request");
            let mut bytes = Vec::new();
            loop {
                let mut chunk = [0; 1024];
                let count = stream.read(&mut chunk).await.expect("read request");
                assert_ne!(count, 0, "request ended before headers");
                bytes.extend_from_slice(&chunk[..count]);
                if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let request = String::from_utf8(bytes).expect("request headers are UTF-8");
            let _ = request_tx.send(request);
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.expect("write response");
        });
        (format!("http://{addr}/res/v1"), request_rx)
    }

    fn client(base_url: String) -> BraveClient {
        BraveClient::new("test-key".into(), None, Some(&base_url))
    }

    #[tokio::test]
    async fn formats_grounding_and_sends_expected_request() {
        let body = r#"{"grounding":{"generic":[{"title":"First","url":"https://one.test","snippets":["alpha","beta"]},{"title":"Second","url":"https://two.test","snippets":["gamma"]},{"title":null,"url":"https://three.test","snippets":["delta"]},{"title":"Empty","url":"https://empty.test","snippets":[]}]}}"#;
        let (endpoint, request_rx) = spawn_mock("200 OK", body).await;
        let result = client(endpoint).search("cats & dogs").await.unwrap();
        assert_eq!(
            result,
            "## First\nhttps://one.test\nalpha\nbeta\n\n## Second\nhttps://two.test\ngamma\n\nhttps://three.test\ndelta"
        );

        let request = request_rx.await.expect("mock captured request");
        let request_line = request.lines().next().expect("request line");
        assert!(request_line.contains("q=cats+%26+dogs"), "{request_line}");
        let headers = request.split("\r\n\r\n").next().unwrap();
        assert!(headers.lines().skip(1).any(|line| {
            line.split_once(':').is_some_and(|(name, value)| {
                name.eq_ignore_ascii_case("x-subscription-token") && value.trim() == "test-key"
            })
        }));
        assert!(headers.lines().skip(1).any(|line| {
            line.split_once(':').is_some_and(|(name, value)| {
                name.eq_ignore_ascii_case("accept") && value.trim() == "application/json"
            })
        }));
    }

    #[tokio::test]
    async fn empty_and_missing_grounding_return_no_results() {
        for body in [r#"{"grounding":{"generic":[]}}"#, "{}"] {
            let (endpoint, _) = spawn_mock("200 OK", body).await;
            assert_eq!(client(endpoint).search("query").await.unwrap(), "No results found.");
        }
    }

    #[tokio::test]
    async fn non_success_status_returns_contextual_error() {
        let (endpoint, _) = spawn_mock("500 Internal Server Error", "private upstream body").await;
        let query = "BRAVE_PRIVATE_QUERY_123";
        let error = client(endpoint).search(query).await.unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("500"), "status should be retained: {message}");
        assert!(!message.contains(query), "query leaked through error: {message}");
        assert!(!message.contains("private upstream body"), "body leaked through error: {message}");
    }

    #[tokio::test]
    async fn malformed_json_returns_contextual_error() {
        let (endpoint, _) = spawn_mock("200 OK", "not json BRAVE_BODY_SENTINEL").await;
        let query = "BRAVE_PRIVATE_QUERY_456";
        let error = client(endpoint).search(query).await.unwrap_err();
        let message = format!("{error:#}");
        assert!(!message.contains(query), "query leaked through error: {message}");
        assert!(!message.contains("BRAVE_BODY_SENTINEL"), "body leaked through error: {message}");
    }

    #[tokio::test]
    async fn transport_error_does_not_retain_query_url() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind unused endpoint");
        let endpoint = format!("http://{}/res/v1", listener.local_addr().unwrap());
        drop(listener);
        let query = "BRAVE_PRIVATE_QUERY_789";
        let error = client(endpoint).search(query).await.unwrap_err();
        let message = format!("{error:#}");
        assert!(!message.contains(query), "query leaked through error: {message}");
    }
}
