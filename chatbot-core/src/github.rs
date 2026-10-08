use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use serde_json::{json, Map, Value};
use std::fmt;
use std::time::Duration;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct GithubAppConfig {
    pub app_id: String,
    pub private_key_pem: String,
}

impl fmt::Debug for GithubAppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GithubAppConfig")
            .field("app_id", &self.app_id)
            .field("private_key_pem", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Error)]
pub enum GithubError {
    #[error("invalid GitHub signing key: {0}")]
    Key(String),
    #[error("GitHub authorization failed")]
    Unauthorized,
    #[error("GitHub resource not found")]
    NotFound,
    #[error("GitHub rejected the request: {0}")]
    Rejected(String),
    #[error("GitHub returned HTTP status {0}")]
    Http(u16),
    #[error("GitHub transport failed: {0}")]
    Transport(String),
    #[error("invalid repository name: {0}")]
    InvalidRepository(String),
    #[error("malformed GitHub response")]
    Malformed,
}

fn parse_private_key(pem: &str) -> Result<RsaKeyPair, GithubError> {
    let (begin, end, pkcs8) = if pem.contains("-----BEGIN RSA PRIVATE KEY-----") {
        (
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----END RSA PRIVATE KEY-----",
            false,
        )
    } else if pem.contains("-----BEGIN PRIVATE KEY-----") {
        (
            "-----BEGIN PRIVATE KEY-----",
            "-----END PRIVATE KEY-----",
            true,
        )
    } else {
        return Err(GithubError::Key("unsupported PEM encoding".into()));
    };
    let encoded: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .map(str::trim)
        .collect();
    if !pem.contains(begin) || !pem.contains(end) {
        return Err(GithubError::Key("invalid PEM delimiters".into()));
    }
    let der = STANDARD
        .decode(encoded)
        .map_err(|_| GithubError::Key("invalid PEM base64".into()))?;
    if pkcs8 {
        RsaKeyPair::from_pkcs8(&der).map_err(|_| GithubError::Key("invalid PKCS#8 key".into()))
    } else {
        RsaKeyPair::from_der(&der).map_err(|_| GithubError::Key("invalid PKCS#1 key".into()))
    }
}

pub fn app_jwt(config: &GithubAppConfig, now_unix: u64) -> Result<String, GithubError> {
    let key_pair = parse_private_key(&config.private_key_pem)?;
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iat": now_unix.saturating_sub(60),
            "exp": now_unix.saturating_add(540),
            "iss": config.app_id,
        }))
        .map_err(|_| GithubError::Malformed)?,
    );
    let message = format!("{header}.{claims}");
    let rng = SystemRandom::new();
    let mut signature = vec![0; key_pair.public().modulus_len()];
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, message.as_bytes(), &mut signature)
        .map_err(|_| GithubError::Key("RSA signing failed".into()))?;
    Ok(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitPermission {
    Read,
    Write,
    PullRequest,
}

pub fn permissions_for(permission: GitPermission) -> Map<String, Value> {
    let mut permissions = Map::new();
    match permission {
        GitPermission::Read => permissions.insert("contents".into(), json!("read")),
        GitPermission::Write => permissions.insert("contents".into(), json!("write")),
        GitPermission::PullRequest => {
            permissions.insert("contents".into(), json!("read"));
            permissions.insert("pull_requests".into(), json!("write"))
        }
    };
    permissions
}

pub trait GithubHttp {
    fn request(
        &self,
        method: &str,
        url: &str,
        bearer: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value), GithubError>;
}

pub struct ReqwestGithubHttp {
    client: reqwest::blocking::Client,
}

impl ReqwestGithubHttp {
    pub fn new() -> Result<Self, GithubError> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|err| GithubError::Transport(err.to_string()))?;
        Ok(Self { client })
    }
}

impl Default for ReqwestGithubHttp {
    fn default() -> Self {
        Self::new().expect("building the GitHub HTTP client should succeed")
    }
}

impl GithubHttp for ReqwestGithubHttp {
    fn request(
        &self,
        method: &str,
        url: &str,
        bearer: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value), GithubError> {
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|err| GithubError::Transport(err.to_string()))?;
        let mut request = self
            .client
            .request(method, url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header(reqwest::header::USER_AGENT, "chatbot-rust")
            .bearer_auth(bearer);
        if let Some(body) = body {
            let encoded = serde_json::to_vec(body).map_err(|_| GithubError::Malformed)?;
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(encoded);
        }
        let response = request
            .send()
            .map_err(|err| GithubError::Transport(err.to_string()))?;
        let status = response.status().as_u16();
        let bytes = response.bytes().map_err(|_| GithubError::Malformed)?;
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok((status, value))
    }
}

pub struct MintedToken {
    pub token: Zeroizing<String>,
    pub expires_at: String,
}

impl fmt::Debug for MintedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintedToken")
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

fn api_root(api_base: &str) -> &str {
    api_base.trim_end_matches('/')
}

pub fn checked_response(status: u16, value: Value) -> Result<Value, GithubError> {
    match status {
        200..=299 => Ok(value),
        401 | 403 => Err(GithubError::Unauthorized),
        404 => Err(GithubError::NotFound),
        422 => Err(GithubError::Rejected(
            value
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("request rejected")
                .to_owned(),
        )),
        other => Err(GithubError::Http(other)),
    }
}

pub fn mint_installation_token(
    http: &dyn GithubHttp,
    api_base: &str,
    app: &GithubAppConfig,
    installation_id: u64,
    repositories: &[String],
    permission: GitPermission,
    now_unix: u64,
) -> Result<MintedToken, GithubError> {
    for repository in repositories {
        if repository.is_empty() || repository.contains('/') {
            return Err(GithubError::InvalidRepository(repository.clone()));
        }
    }
    let jwt = app_jwt(app, now_unix)?;
    let body = json!({
        "repositories": repositories,
        "permissions": permissions_for(permission),
    });
    let url = format!(
        "{}/app/installations/{installation_id}/access_tokens",
        api_root(api_base)
    );
    let (status, response) = http.request("POST", &url, &jwt, Some(&body))?;
    let response = checked_response(status, response)?;
    let token = response
        .get("token")
        .and_then(Value::as_str)
        .ok_or(GithubError::Malformed)?;
    let expires_at = response
        .get("expires_at")
        .and_then(Value::as_str)
        .ok_or(GithubError::Malformed)?;
    Ok(MintedToken {
        token: Zeroizing::new(token.to_owned()),
        expires_at: expires_at.to_owned(),
    })
}

pub fn check_installation(
    http: &dyn GithubHttp,
    api_base: &str,
    token: &str,
) -> Result<Vec<String>, GithubError> {
    let url = format!("{}/installation/repositories", api_root(api_base));
    let (status, response) = http.request("GET", &url, token, None)?;
    let response = checked_response(status, response)?;
    response
        .get("repositories")
        .and_then(Value::as_array)
        .ok_or(GithubError::Malformed)?
        .iter()
        .map(|repository| {
            repository
                .get("full_name")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(GithubError::Malformed)
        })
        .collect()
}

pub fn check_user_token(
    http: &dyn GithubHttp,
    api_base: &str,
    token: &str,
) -> Result<String, GithubError> {
    let url = format!("{}/user", api_root(api_base));
    let (status, response) = http.request("GET", &url, token, None)?;
    checked_response(status, response)?
        .get("login")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(GithubError::Malformed)
}
