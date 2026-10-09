use std::{net::SocketAddr, time::Duration};

use chatbot_core::config::{agent_egress::{self, EgressError, SystemResolver}, ExternalConnectionsConfig};
use futures_util::Stream;
use reqwest::{redirect::Policy, Client, Response, Url};
use serde_json::Value;
use tokio::time::timeout;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;

pub struct RemoteOpenCode {
    policy: ExternalConnectionsConfig,
    user: String,
    base_url: String,
    username: String,
    password: String,
}

impl RemoteOpenCode {
    pub fn new(
        policy: ExternalConnectionsConfig,
        user: impl Into<String>,
        base_url: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self { policy, user: user.into(), base_url: base_url.into(), username: username.into(), password: password.into() }
    }

    pub async fn create_session(&self) -> Result<String, EgressError> {
        let value = self.request(reqwest::Method::POST, "/session", Some(serde_json::json!({}))).await?;
        value.get("id").and_then(Value::as_str).map(str::to_owned).ok_or(EgressError::Transport)
    }

    pub async fn prompt_async(&self, session: &str, text: &str) -> Result<(), EgressError> {
        self.request(reqwest::Method::POST, &format!("/session/{}/prompt_async", segment(session)?), Some(serde_json::json!({"parts":[{"type":"text","text":text}]}))).await?;
        Ok(())
    }

    pub async fn abort(&self, session: &str) -> Result<(), EgressError> {
        self.request(reqwest::Method::POST, &format!("/session/{}/abort", segment(session)?), Some(serde_json::json!({}))).await?;
        Ok(())
    }

    pub async fn answer_permission(&self, session: &str, permission: &str, response: &str) -> Result<(), EgressError> {
        if !matches!(response, "once" | "always" | "reject") { return Err(EgressError::Transport); }
        self.request(reqwest::Method::POST, &format!("/session/{}/permissions/{}", segment(session)?, segment(permission)?), Some(serde_json::json!({"response":response}))).await?;
        Ok(())
    }

    pub async fn messages(&self, session: &str) -> Result<Vec<Value>, EgressError> {
        let value = self.request(reqwest::Method::GET, &format!("/session/{}/message", segment(session)?), None).await?;
        value.as_array().cloned().ok_or(EgressError::Transport)
    }

    pub async fn events(&self) -> Result<impl Stream<Item = Result<Value, EgressError>> + 'static, EgressError> {
        let (base, pins) = agent_egress::authorize_pins(&self.policy, &self.user, &self.base_url, &SystemResolver)?;
        let url = join(&base, "/event")?;
        let client = client(&url, &pins)?;
        let response = timeout(REQUEST_TIMEOUT, client.get(url).basic_auth(&self.username, Some(&self.password)).header(reqwest::header::ACCEPT, "text/event-stream").send())
            .await.map_err(|_| EgressError::Timeout)?.map_err(map_transport)?;
        check_status(response.status())?;
        let content_type = response.headers().get(reqwest::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
        if !content_type.to_ascii_lowercase().starts_with("text/event-stream") { return Err(EgressError::Transport); }
        Ok(async_stream::stream! {
            let mut response = response;
            let mut pending = Vec::new();
            loop {
                match timeout(REQUEST_TIMEOUT, response.chunk()).await {
                    Err(_) => { yield Err(EgressError::Timeout); break; }
                    Ok(Err(err)) => { yield Err(map_transport(err)); break; }
                    Ok(Ok(None)) => break,
                    Ok(Ok(Some(chunk))) => {
                        pending.extend_from_slice(&chunk);
                        if pending.len() > MAX_JSON_BYTES { yield Err(EgressError::Transport); break; }
                        while let Some(end) = pending.windows(2).position(|w| w == b"\n\n") {
                            let frame: Vec<u8> = pending.drain(..end + 2).collect();
                            let frame = String::from_utf8_lossy(&frame);
                            let data = frame.lines().filter_map(|line| line.strip_prefix("data:")).map(str::trim_start).collect::<Vec<_>>().join("\n");
                            if data.is_empty() { continue; }
                            match serde_json::from_str(&data) {
                                Ok(value) => yield Ok(value),
                                Err(_) => { yield Err(EgressError::Transport); break; }
                            }
                        }
                    }
                }
            }
        })
    }

    async fn request(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Result<Value, EgressError> {
        let (base, pins) = agent_egress::authorize_pins(&self.policy, &self.user, &self.base_url, &SystemResolver)?;
        let url = join(&base, path)?;
        let client = client(&url, &pins)?;
        let mut request = client.request(method, url).basic_auth(&self.username, Some(&self.password)).header(reqwest::header::ACCEPT, "application/json");
        if let Some(body) = body { request = request.json(&body); }
        let response = timeout(REQUEST_TIMEOUT, request.send()).await.map_err(|_| EgressError::Timeout)?.map_err(map_transport)?;
        check_status(response.status())?;
        if response.status() == reqwest::StatusCode::NO_CONTENT { return Ok(Value::Null); }
        bounded_json(response).await
    }
}

fn segment(value: &str) -> Result<String, EgressError> {
    if value.is_empty() || value.len() > 512 || value.chars().any(|c| c.is_control() || c == '/') { return Err(EgressError::InvalidUrl); }
    Ok(urlencoding::encode(value).into_owned())
}

fn join(base: &agent_egress::CanonicalBase, path: &str) -> Result<Url, EgressError> {
    let mut url = Url::parse(base.as_str()).map_err(|_| EgressError::InvalidUrl)?;
    let prefix = url.path().trim_end_matches('/');
    url.set_path(&format!("{prefix}{path}"));
    Ok(url)
}

fn client(url: &Url, pins: &[SocketAddr]) -> Result<Client, EgressError> {
    let host = url.host_str().ok_or(EgressError::InvalidUrl)?;
    Client::builder().no_proxy().redirect(Policy::none()).pool_max_idle_per_host(0)
        .connect_timeout(Duration::from_secs(3)).timeout(REQUEST_TIMEOUT)
        .resolve_to_addrs(host, pins).build().map_err(|_| EgressError::Transport)
}

fn check_status(status: reqwest::StatusCode) -> Result<(), EgressError> {
    match status.as_u16() {
        200..=299 => Ok(()),
        401 | 403 => Err(EgressError::Authentication),
        _ => Err(EgressError::Transport),
    }
}

async fn bounded_json(response: Response) -> Result<Value, EgressError> {
    let bytes = timeout(REQUEST_TIMEOUT, response.bytes()).await.map_err(|_| EgressError::Timeout)?.map_err(map_transport)?;
    if bytes.len() > MAX_JSON_BYTES { return Err(EgressError::Transport); }
    serde_json::from_slice(&bytes).map_err(|_| EgressError::Transport)
}

fn map_transport(err: reqwest::Error) -> EgressError {
    if err.is_timeout() { EgressError::Timeout } else { EgressError::Transport }
}
