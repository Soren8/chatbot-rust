use chatbot_core::{agent_log::{RequestId, ThreadId}, agent_thread::EventBody};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{future::Future, pin::Pin, sync::Arc, path::PathBuf, time::{Duration, SystemTime, UNIX_EPOCH}};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};

use axum::{body::{self, Body}, http::{header, Request, Response, StatusCode}};

use crate::{
    agent_connections::authorize_agent,
    http_error::{api_error, api_error_json, map_response_build_err, map_serialization_err, HttpError},
    request_context::{extract_cookie, extract_csrf, DataRequestContext},
    services::AppServices,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PushPayload {
    pub kind: &'static str,
    pub thread_id: ThreadId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<RequestId>,
}

pub trait PushSender: Send + Sync {
    fn send<'a>(&'a self, token: &'a str, payload: PushPayload) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;
}

#[derive(Debug, Clone)]
pub struct FcmConfig {
    pub service_account_path: PathBuf,
    pub project_id: String,
    pub token_url: Option<String>,
    pub fcm_base_url: String,
}

#[derive(Deserialize)]
struct ServiceAccount {
    client_email: String,
    private_key: String,
    token_uri: String,
}

pub struct FcmSender {
    account: ServiceAccount,
    project_id: String,
    token_url: String,
    fcm_base_url: String,
    client: reqwest::Client,
    access_token: tokio::sync::Mutex<Option<(String, u64)>>,
}

impl FcmSender {
    pub fn new(config: FcmConfig) -> anyhow::Result<Self> {
        let account: ServiceAccount = serde_json::from_slice(&std::fs::read(&config.service_account_path)?)?;
        let token_url = config.token_url.unwrap_or(account.token_uri.clone());
        let fcm_base_url = if config.fcm_base_url.is_empty() { "https://fcm.googleapis.com".into() } else { config.fcm_base_url };
        Ok(Self { account, project_id: config.project_id, token_url, fcm_base_url, client: reqwest::Client::builder().timeout(Duration::from_secs(15)).build()?, access_token: tokio::sync::Mutex::new(None) })
    }

    pub fn from_optional_config(config: Option<FcmConfig>) -> Option<Self> {
        config.and_then(|config| Self::new(config).ok())
    }

    async fn bearer(&self) -> anyhow::Result<String> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        if let Some((token, expiry)) = self.access_token.lock().await.as_ref() {
            if *expiry > now + 60 { return Ok(token.clone()); }
        }
        let key_der = pem_to_der(&self.account.private_key)?;
        let key = RsaKeyPair::from_pkcs8(&key_der).map_err(|_| anyhow::anyhow!("invalid FCM private key"))?;
        let issued = now;
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"iss":self.account.client_email,"scope":"https://www.googleapis.com/auth/firebase.messaging","aud":self.token_url,"iat":issued,"exp":issued+3600}))?);
        let unsigned = format!("{header}.{claims}");
        let rng = ring::rand::SystemRandom::new();
        let mut signature = vec![0; key.public_modulus_len()];
        key.sign(&RSA_PKCS1_SHA256, &rng, unsigned.as_bytes(), &mut signature).map_err(|_| anyhow::anyhow!("FCM JWT signing failed"))?;
        let assertion = format!("{unsigned}.{}", URL_SAFE_NO_PAD.encode(signature));
        let response = self.client.post(&self.token_url).form(&[("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"), ("assertion", assertion.as_str())]).send().await?;
        let status = response.status();
        let token: Value = response.json().await?;
        if !status.is_success() { anyhow::bail!("FCM OAuth exchange failed: {status}"); }
        let access = token["access_token"].as_str().ok_or_else(|| anyhow::anyhow!("FCM OAuth response omitted token"))?.to_owned();
        let expiry = now + token["expires_in"].as_u64().unwrap_or(3600);
        *self.access_token.lock().await = Some((access.clone(), expiry));
        Ok(access)
    }
}

fn pem_to_der(pem: &str) -> anyhow::Result<Vec<u8>> {
    let encoded = pem.lines().filter(|line| !line.starts_with("-----")).collect::<String>();
    Ok(base64::engine::general_purpose::STANDARD.decode(encoded)?)
}

impl PushSender for FcmSender {
    fn send<'a>(&'a self, token: &'a str, payload: PushPayload) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            let result = async {
                let bearer = self.bearer().await?;
                let url = format!("{}/v1/projects/{}/messages:send", self.fcm_base_url.trim_end_matches('/'), self.project_id);
                let body = json!({"message":{"token":token,"data":{"kind":payload.kind,"thread_id":payload.thread_id.to_string(),"request_id":payload.request_id.map(|id| id.to_string()).unwrap_or_default()}}});
                let response = self.client.post(url).bearer_auth(bearer).json(&body).send().await?;
                let status = response.status();
                if status.is_success() { return Ok(false); }
                let response_body = response.text().await.unwrap_or_default();
                if status == StatusCode::NOT_FOUND || response_body.contains("UNREGISTERED") { return Ok(true); }
                anyhow::bail!("FCM send failed: {status}")
            }.await;
            match result {
                Ok(drop_token) => drop_token,
                Err(error) => { tracing::warn!(%error, "unable to send agent push notification"); false }
            }
        })
    }
}

pub struct NoopPushSender;

impl PushSender for NoopPushSender {
    fn send<'a>(&'a self, _token: &'a str, _payload: PushPayload) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async { false })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceInput {
    platform: String,
    token: String,
}

fn json_response(status: StatusCode, value: Value) -> Result<Response<Body>, HttpError> {
    let bytes = serde_json::to_vec(&value).map_err(|err| map_serialization_err(err, "agent_push::serialize"))?;
    Response::builder().status(status).header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store").body(Body::from(bytes))
        .map_err(|err| map_response_build_err(err, "agent_push::response"))
}

pub async fn register(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let cookie = extract_cookie(&parts.headers);
    let data = DataRequestContext::resolve(services.identity(), &parts.headers, cookie.as_deref(), "agent_push::session")?;
    if !services.identity().validate_csrf_token(cookie.as_deref(), extract_csrf(&parts.headers))
        .map_err(|err| crate::http_error::map_session_err(err, "agent_push::csrf"))? {
        return Err(api_error(StatusCode::UNAUTHORIZED, "Invalid or missing CSRF token"));
    }
    let verified = authorize_agent(&services, &data, "agent_push")?;
    let store = services.agent_push().ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "agent_push_unavailable"))?;
    let bytes = body::to_bytes(body, 8192).await.map_err(|_| api_error(StatusCode::PAYLOAD_TOO_LARGE, "agent_push_body_too_large"))?;
    let input: DeviceInput = serde_json::from_slice(&bytes).map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_agent_push_input"))?;
    store.register(verified.username(), verified.key(), &input.platform, &input.token).map_err(map_push)?;
    json_response(StatusCode::OK, json!({"registered":true}))
}

pub async fn remove(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let cookie = extract_cookie(&parts.headers);
    let data = DataRequestContext::resolve(services.identity(), &parts.headers, cookie.as_deref(), "agent_push::session")?;
    if !services.identity().validate_csrf_token(cookie.as_deref(), extract_csrf(&parts.headers))
        .map_err(|err| crate::http_error::map_session_err(err, "agent_push::csrf"))? {
        return Err(api_error(StatusCode::UNAUTHORIZED, "Invalid or missing CSRF token"));
    }
    let verified = authorize_agent(&services, &data, "agent_push")?;
    let store = services.agent_push().ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "agent_push_unavailable"))?;
    let bytes = body::to_bytes(body, 8192).await.map_err(|_| api_error(StatusCode::PAYLOAD_TOO_LARGE, "agent_push_body_too_large"))?;
    let input: DeviceInput = serde_json::from_slice(&bytes).map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_agent_push_input"))?;
    store.remove(verified.username(), verified.key(), &input.token).map_err(map_push)?;
    json_response(StatusCode::OK, json!({"removed":true}))
}

fn map_push(error: chatbot_core::agent_push::AgentPushError) -> HttpError {
    use chatbot_core::agent_push::AgentPushError;
    match error {
        AgentPushError::InvalidKey => api_error(StatusCode::UNAUTHORIZED, "Invalid encryption key."),
        AgentPushError::InvalidInput => api_error(StatusCode::BAD_REQUEST, "invalid_agent_push_input"),
        AgentPushError::Corrupt | AgentPushError::UnsupportedSchema | AgentPushError::Storage => api_error_json(StatusCode::INTERNAL_SERVER_ERROR, json!({"error":"agent_push_storage_unavailable"})),
    }
}

pub(crate) fn notify_event(
    store: chatbot_core::agent_push::AgentPushService,
    sender: Arc<dyn PushSender>,
    user: &str,
    key: &chatbot_core::enc_key::EncryptionKey,
    event: &EventBody,
    thread_id: ThreadId,
) {
    let (kind, request_id) = match event {
        EventBody::ApprovalRequested { request } => ("approval", Some(request.id)),
        EventBody::UserInputRequested { request_id, .. } => ("question", Some(*request_id)),
        EventBody::TurnCompleted { turn } => match &turn.status {
            chatbot_core::agent_thread::TurnStatus::Failed(_) => ("failed", None),
            chatbot_core::agent_thread::TurnStatus::Completed => ("done", None),
            _ => return,
        },
        _ => return,
    };
    let payload = PushPayload { kind, thread_id, request_id };
    let sender = sender.clone();
    let store = store.clone();
    let user = user.to_owned();
    let key = key.clone();
    tokio::spawn(async move {
        for token in store.devices(&user, &key).unwrap_or_default() {
            if sender.send(&token.token, payload.clone()).await {
                let _ = store.remove(&user, &key, &token.token);
            }
        }
    });
}
