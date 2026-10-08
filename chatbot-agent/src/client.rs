use crate::model::{Prompt, ResponseEvent, WireOptions};
use crate::wire::{
    self,
    sse::{SseEvent, SseFramer},
    WireError,
};
use futures_util::{Stream, StreamExt};
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, CONTENT_TYPE},
    StatusCode,
};
use serde_json::Value;
use std::{future::Future, pin::Pin, time::Duration};
use tokio::time::timeout;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireApi {
    Responses,
    ChatCompletions,
    Messages,
}

#[derive(Debug, Clone)]
pub struct ProviderEndpoint {
    pub wire_api: WireApi,
    pub base_url: String,
    pub api_key: Option<String>,
    pub extra_headers: Vec<(String, String)>,
    pub stream_idle_timeout: Duration,
}

impl ProviderEndpoint {
    pub fn new(wire_api: WireApi, base_url: impl Into<String>) -> Self {
        Self {
            wire_api,
            base_url: base_url.into(),
            api_key: None,
            extra_headers: Vec::new(),
            stream_idle_timeout: Duration::from_secs(300),
        }
    }
}

pub type ResponseStream = Pin<Box<dyn Stream<Item = Result<ResponseEvent, ModelError>> + Send>>;
pub type StreamFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ResponseStream, ModelError>> + Send + 'a>>;

pub trait ModelClient: Send + Sync {
    fn stream<'a>(&'a self, prompt: &'a Prompt, opts: &'a WireOptions) -> StreamFuture<'a>;
}

pub struct HttpModelClient {
    pub endpoint: ProviderEndpoint,
    http: reqwest::Client,
}

impl HttpModelClient {
    pub fn new(endpoint: ProviderEndpoint) -> Self {
        Self {
            endpoint,
            http: reqwest::Client::new(),
        }
    }

    fn request_url(&self) -> String {
        let base = self.endpoint.base_url.trim_end_matches('/');
        let path = match self.endpoint.wire_api {
            WireApi::Responses => "responses",
            WireApi::ChatCompletions => "chat/completions",
            WireApi::Messages => "messages",
        };
        format!("{base}/{path}")
    }

    fn headers(&self) -> Result<HeaderMap, ModelError> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(key) = &self.endpoint.api_key {
            let (name, value) = match self.endpoint.wire_api {
                WireApi::Messages => ("x-api-key", key.clone()),
                WireApi::Responses | WireApi::ChatCompletions => {
                    ("authorization", format!("Bearer {key}"))
                }
            };
            insert_header(&mut headers, name, &value)?;
        }
        if self.endpoint.wire_api == WireApi::Messages {
            insert_header(&mut headers, "anthropic-version", "2023-06-01")?;
        }
        for (name, value) in &self.endpoint.extra_headers {
            insert_header(&mut headers, name, value)?;
        }
        Ok(headers)
    }
}

impl ModelClient for HttpModelClient {
    fn stream<'a>(&'a self, prompt: &'a Prompt, opts: &'a WireOptions) -> StreamFuture<'a> {
        Box::pin(async move {
            let body = match self.endpoint.wire_api {
                WireApi::Responses => wire::responses::build_request(prompt, opts),
                WireApi::ChatCompletions => wire::chat::build_request(prompt, opts),
                WireApi::Messages => wire::messages::build_request(prompt, opts),
            }
            .map_err(|error| ModelError::Other(error.to_string()))?;
            let response = self
                .http
                .post(self.request_url())
                .headers(self.headers()?)
                .json(&body)
                .send()
                .await
                .map_err(|error| ModelError::Retryable {
                    message: error.to_string(),
                    retry_after: None,
                })?;
            if !response.status().is_success() {
                return Err(classify_response(response).await);
            }
            Ok(Box::pin(decode_stream(
                response,
                self.endpoint.wire_api,
                self.endpoint.stream_idle_timeout,
            )) as ResponseStream)
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    #[error("retryable model error: {message}")]
    Retryable {
        message: String,
        retry_after: Option<Duration>,
    },
    #[error("model context window exceeded")]
    ContextWindowExceeded,
    #[error("model usage limit: {message}")]
    UsageLimit {
        message: String,
        resets_at_s: Option<u64>,
    },
    #[error("model authorization failed ({status}): {message}")]
    Unauthorized { status: u16, message: String },
    #[error("model request failed ({status}): {message}")]
    BadRequest { status: u16, message: String },
    #[error("model request interrupted")]
    Interrupted,
    #[error("model error: {0}")]
    Other(String),
}

fn insert_header(headers: &mut HeaderMap, name: &str, value: &str) -> Result<(), ModelError> {
    let name = HeaderName::from_bytes(name.as_bytes())
        .map_err(|error| ModelError::Other(error.to_string()))?;
    let value =
        HeaderValue::from_str(value).map_err(|error| ModelError::Other(error.to_string()))?;
    headers.append(name, value);
    Ok(())
}

async fn classify_response(response: reqwest::Response) -> ModelError {
    let status = response.status();
    let retry_after = retry_after(response.headers());
    let body = response.text().await.unwrap_or_default();
    let body = body.chars().take(64 * 1024).collect::<String>();
    let value: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    if is_context_overflow(&value, &body) {
        return ModelError::ContextWindowExceeded;
    }
    let message = provider_message(&value, &body);
    if status == StatusCode::TOO_MANY_REQUESTS {
        if is_usage_limit(&value) {
            return ModelError::UsageLimit {
                message,
                resets_at_s: None,
            };
        }
        return ModelError::Retryable {
            message,
            retry_after,
        };
    }
    if status.is_server_error() || status.as_u16() == 529 {
        return ModelError::Retryable {
            message,
            retry_after,
        };
    }
    if matches!(status.as_u16(), 401 | 403) {
        return ModelError::Unauthorized {
            status: status.as_u16(),
            message,
        };
    }
    if matches!(status.as_u16(), 400 | 404 | 413 | 422) {
        return ModelError::BadRequest {
            status: status.as_u16(),
            message,
        };
    }
    ModelError::Other(format!("HTTP {}: {message}", status.as_u16()))
}

fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    if let Some(value) = headers
        .get("retry-after-ms")
        .and_then(|value| value.to_str().ok())
    {
        if let Ok(milliseconds) = value.parse::<u64>() {
            return Some(Duration::from_millis(milliseconds));
        }
    }
    headers
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
}

fn provider_message(value: &Value, fallback: &str) -> String {
    value
        .pointer("/error/message")
        .and_then(Value::as_str)
        .or_else(|| value.get("message").and_then(Value::as_str))
        .unwrap_or(fallback)
        .to_owned()
}

fn error_code(value: &Value) -> Option<&str> {
    value
        .pointer("/error/code")
        .and_then(Value::as_str)
        .or_else(|| value.pointer("/error/type").and_then(Value::as_str))
        .or_else(|| value.get("code").and_then(Value::as_str))
}

fn is_usage_limit(value: &Value) -> bool {
    matches!(
        error_code(value),
        Some("insufficient_quota" | "usage_limit_reached" | "billing_hard_limit_reached")
    )
}

fn is_context_overflow(value: &Value, message: &str) -> bool {
    error_code(value) == Some("context_length_exceeded") || {
        let message = message.to_ascii_lowercase();
        [
            "context window",
            "maximum context length",
            "prompt is too long",
        ]
        .iter()
        .any(|needle| message.contains(needle))
    }
}

fn decode_stream(
    response: reqwest::Response,
    api: WireApi,
    idle_timeout: Duration,
) -> impl Stream<Item = Result<ResponseEvent, ModelError>> + Send {
    let mut bytes = response.bytes_stream();
    async_stream::stream! {
        let mut framer = SseFramer::new();
        let mut decoder = Decoder::new(api);
        let mut completed = false;
        loop {
            let chunk = match timeout(idle_timeout, bytes.next()).await {
                Err(_) => {
                    yield Err(ModelError::Retryable { message: "stream idle timeout".into(), retry_after: None });
                    return;
                }
                Ok(Some(Err(error))) => {
                    yield Err(ModelError::Retryable { message: error.to_string(), retry_after: None });
                    return;
                }
                Ok(Some(Ok(chunk))) => chunk,
                Ok(None) => {
                    let events = framer.finish();
                    let mut decoded = match decode_events(&mut decoder, &events) {
                        Ok(events) => events,
                        Err(error) => {
                            yield Err(error);
                            return;
                        }
                    };
                    if api == WireApi::ChatCompletions {
                        decoded.extend(decoder.finish_chat());
                    }
                    for event in decoded {
                        completed |= matches!(event, ResponseEvent::Completed { .. });
                        yield Ok(event);
                    }
                    if !completed {
                        yield Err(ModelError::Retryable { message: "stream closed before response.completed".into(), retry_after: None });
                    }
                    return;
                }
            };
            let events = framer.push(&chunk);
            let decoded = match decode_events(&mut decoder, &events) {
                Ok(events) => events,
                Err(error) => {
                    yield Err(error);
                    return;
                }
            };
            for event in decoded {
                completed |= matches!(event, ResponseEvent::Completed { .. });
                yield Ok(event);
            }
        }
    }
}

fn decode_events(
    decoder: &mut Decoder,
    events: &[SseEvent],
) -> Result<Vec<ResponseEvent>, ModelError> {
    let mut decoded = Vec::new();
    for event in events {
        decoded.extend(decoder.on_event(event).map_err(map_wire_error)?);
    }
    Ok(decoded)
}

enum Decoder {
    Responses(wire::responses::StreamDecoder),
    Chat(wire::chat::StreamDecoder),
    Messages(wire::messages::StreamDecoder),
}

impl Decoder {
    fn new(api: WireApi) -> Self {
        match api {
            WireApi::Responses => Self::Responses(wire::responses::StreamDecoder::new()),
            WireApi::ChatCompletions => Self::Chat(wire::chat::StreamDecoder::new()),
            WireApi::Messages => Self::Messages(wire::messages::StreamDecoder::new()),
        }
    }

    fn on_event(&mut self, event: &SseEvent) -> Result<Vec<ResponseEvent>, WireError> {
        match self {
            Self::Responses(decoder) => decoder.on_event(event),
            Self::Chat(decoder) => decoder.on_event(event),
            Self::Messages(decoder) => decoder.on_event(event),
        }
    }

    fn finish_chat(&mut self) -> Vec<ResponseEvent> {
        match self {
            Self::Chat(decoder) => decoder.finish(),
            _ => Vec::new(),
        }
    }
}

fn map_wire_error(error: WireError) -> ModelError {
    match error {
        WireError::Provider {
            status_or_type,
            message,
        } => {
            let value: Value = serde_json::from_str(&message).unwrap_or(Value::Null);
            if is_context_overflow(&value, &message)
                || status_or_type.contains("context_length_exceeded")
            {
                ModelError::ContextWindowExceeded
            } else if ["overloaded_error", "server_error", "rate_limit_exceeded"]
                .iter()
                .any(|kind| status_or_type.contains(kind) || message.contains(kind))
            {
                ModelError::Retryable {
                    message,
                    retry_after: None,
                }
            } else {
                ModelError::Other(format!("provider error ({status_or_type}): {message}"))
            }
        }
        WireError::Json(error) => ModelError::Other(error.to_string()),
        WireError::Protocol(message) => ModelError::Other(message),
    }
}
