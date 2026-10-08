use std::{future::Future, pin::Pin};

use chatbot_agent::builtin::{SearchBackend, SearchResponse, WebSearchQuery};
use chatbot_core::agent_thread::SearchResultSummary;
use tokio_util::sync::CancellationToken;

use crate::brave::{brave_client_with_key, BraveClient};

pub struct BraveSearchBackend {
    client: BraveClient,
}

impl BraveSearchBackend {
    pub fn new(client: BraveClient) -> Self {
        Self { client }
    }

    pub fn from_key(key: Option<&str>) -> Option<Self> {
        brave_client_with_key(key).map(Self::new)
    }
}

impl SearchBackend for BraveSearchBackend {
    fn search(
        &self,
        query: WebSearchQuery,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<SearchResponse, String>> + Send>> {
        let client = self.client.clone();
        Box::pin(async move {
            // The LLM Context endpoint takes neither count nor freshness parameters.
            let text = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err("web_search cancelled".to_string()),
                result = client.search(&query.query) => result.map_err(|error| error.to_string())?,
            };

            let results = parse_results(&text);
            Ok(SearchResponse { text, results })
        })
    }
}

fn parse_results(text: &str) -> Vec<SearchResultSummary> {
    if text == "No results found." {
        return Vec::new();
    }

    text.split("\n\n")
        .filter_map(|block| {
            let mut lines = block.lines();
            let first = lines.next()?;
            let (title, url) = if let Some(title) = first.strip_prefix("## ") {
                (title.to_string(), lines.next()?.to_string())
            } else {
                (first.to_string(), first.to_string())
            };
            let snippet = lines.collect::<Vec<_>>().join("\n");
            Some(SearchResultSummary {
                title,
                url,
                snippet: (!snippet.is_empty()).then_some(snippet),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::BraveSearchBackend;
    use crate::brave::brave_client_with_key_and_fake;
    use chatbot_agent::builtin::{SearchBackend, WebSearchQuery};
    use tokio_util::sync::CancellationToken;

    fn backend(fake_text: &str) -> BraveSearchBackend {
        BraveSearchBackend::new(
            brave_client_with_key_and_fake(Some("k"), Some(fake_text.to_string()), true)
                .expect("client"),
        )
    }

    fn query() -> WebSearchQuery {
        WebSearchQuery {
            query: "test query".into(),
            count: None,
            freshness: None,
        }
    }

    #[tokio::test]
    async fn parses_titled_result() {
        let response = backend("## Example\nhttps://example.test\nA snippet")
            .search(query(), CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(response.text, "## Example\nhttps://example.test\nA snippet");
        assert_eq!(response.results.len(), 1);
        assert_eq!(response.results[0].title, "Example");
        assert_eq!(response.results[0].url, "https://example.test");
        assert_eq!(response.results[0].snippet.as_deref(), Some("A snippet"));
    }

    #[tokio::test]
    async fn parses_result_without_title() {
        let response = backend("https://example.test\nA snippet")
            .search(query(), CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(response.results.len(), 1);
        assert_eq!(response.results[0].title, "https://example.test");
        assert_eq!(response.results[0].url, "https://example.test");
        assert_eq!(response.results[0].snippet.as_deref(), Some("A snippet"));
    }

    #[tokio::test]
    async fn no_results_has_empty_summaries() {
        let response = backend("No results found.")
            .search(query(), CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(response.results, Vec::new());
    }

    #[tokio::test]
    async fn pre_cancelled_search_returns_cancelled_error() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let error = backend("## Example\nhttps://example.test\nA snippet")
            .search(query(), cancel)
            .await
            .unwrap_err();
        assert_eq!(error, "web_search cancelled");
    }
}
