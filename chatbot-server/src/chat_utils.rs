use axum::{
    body::Body,
    http::{header, Response, StatusCode},
};
use chatbot_core::{
    enc_key::EncryptionKey,
    history::{HistoryError, SetId, SetVersion},
    session::{self, ChatService, FinalizeOutcome},
};
use anyhow::Error;
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

use crate::http_error::{
    map_prepare_history_err, map_prepare_policy_err, map_prepare_validation_err,
    map_response_build_err, map_session_operation_err, HttpError,
};
use tracing::warn;

/// Appended to a root cause that does not already name the backend, so the
/// message says where the failure came from: "Connection refused by backend
/// LLM provider."
const BACKEND_CAUSE_SUFFIX: &str = " by backend LLM provider";

/// OS errno detail ("(os error 111)") never helps a user-facing message.
fn strip_os_error_detail(msg: &str) -> String {
    static OS_ERROR_NOISE: OnceLock<Regex> = OnceLock::new();
    let pattern = OS_ERROR_NOISE.get_or_init(|| Regex::new(r"\s*\(os error \d+\)").unwrap());
    pattern.replace_all(msg, "").into_owned()
}

/// One error message with any reqwest upstream URL removed; the URL may name
/// an internal host and stays in server logs only.
fn client_safe_message(cause: &(dyn std::error::Error + 'static)) -> String {
    let message = cause.to_string();
    match cause.downcast_ref::<reqwest::Error>().and_then(reqwest::Error::url) {
        Some(url) => message
            .replace(&format!(" for url ({url})"), "")
            .replace(url.as_str(), "upstream"),
        None => message,
    }
}

/// Split a provider error into the parts the UI and the browser console need.
///
/// `visible` is one clean sentence: the specific root cause followed by the
/// backend name, always "backend LLM provider" — provider error causes must be
/// brand-free (OpenAI/xAI stay in server logs and the console detail only).
/// `detail` is the full anyhow chain for the browser console (surfaced via the
/// `[ConsoleError]` stream marker in `chat.js`), without upstream URLs.
pub fn provider_error_parts(err: &Error) -> (String, String) {
    let cause = strip_os_error_detail(&client_safe_message(err.root_cause()));
    let mut chars = cause.chars();
    let mut visible = match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => cause,
    };
    visible.push_str(BACKEND_CAUSE_SUFFIX);
    if !visible.ends_with('.') {
        visible.push('.');
    }
    let detail = err
        .chain()
        .map(client_safe_message)
        .collect::<Vec<_>>()
        .join(": ")
        .replace('\n', " ");
    (visible, detail)
}

/// Marker wrapping the full provider error detail on the SSE stream. `chat.js`
/// strips this from the visible text and sinks it to `console.error`.
pub const PROVIDER_ERROR_DETAIL_OPEN: &str = "[ConsoleError]";
pub const PROVIDER_ERROR_DETAIL_CLOSE: &str = "[/ConsoleError]";

pub use crate::enc_key_cookies::{
    ENC_KEY_COOKIE_NAME, account_enc_key_cookie_name, build_enc_key_account_clear_cookie,
    build_enc_key_account_clear_cookie_with_csrf, build_enc_key_account_set_cookie,
    build_enc_key_account_set_cookie_with_csrf, build_enc_key_clear_cookie,
    build_enc_key_clear_cookie_with_csrf, build_enc_key_set_cookie,
    build_enc_key_set_cookie_with_csrf, enc_key_cookie_value, extract_account_enc_key_cookie,
    extract_enc_key, extract_enc_key_cookie, extract_enc_key_with_identity,
    promote_enc_key_cookies, promote_enc_key_cookies_with_accounts,
    promote_enc_key_cookies_with_accounts_and_config,
};
pub use crate::request_context::get_ip;

/// Settles the owned generation lease when streaming ends or is dropped.
///
/// Success persists the final text; a marked provider error releases without
/// persisting. A dropped guard persists partial text unless a provider error
/// was marked.
pub struct StreamCompletionGuard {
    on_persist: Option<Box<dyn FnOnce(&str) -> Result<Vec<String>, ()> + Send>>,
    /// Provider stream error: unlock only, do not persist tainted text.
    skip_persist: bool,
    response_text: String,
    save_thoughts: bool,
}

impl StreamCompletionGuard {
    pub fn new(
        save_thoughts: bool,
        on_persist: impl FnOnce(&str) -> Result<Vec<String>, ()> + Send + 'static,
    ) -> Self {
        Self {
            on_persist: Some(Box::new(on_persist)),
            skip_persist: false,
            response_text: String::new(),
            save_thoughts,
        }
    }

    pub fn push_chunk(&mut self, chunk: &str) {
        self.response_text.push_str(chunk);
    }

    pub fn mark_provider_error(&mut self) {
        self.skip_persist = true;
    }

    fn final_text(&self) -> String {
        if self.save_thoughts {
            self.response_text.clone()
        } else {
            chatbot_core::chat::strip_think_tags(&self.response_text)
        }
    }

    /// Normal completion (stream finished without provider error).
    pub fn complete_success(&mut self) -> Vec<String> {
        if self.skip_persist {
            self.complete_without_persist();
            return Vec::new();
        }
        match self.on_persist.take() {
            Some(persist) => match persist(&self.final_text()) {
                Ok(extras) => extras,
                Err(()) => {
                    vec!["\n[Error] Failed to persist chat history".to_string()]
                }
            },
            None => Vec::new(),
        }
    }

    /// Release without persisting.
    pub fn complete_without_persist(&mut self) {
        self.skip_persist = true;
        self.on_persist.take();
    }
}

impl Drop for StreamCompletionGuard {
    fn drop(&mut self) {
        if self.on_persist.is_none() {
            return;
        }
        // Persist partial text on cancel; release without persisting after a
        // marked provider error.
        if self.skip_persist {
            self.complete_without_persist();
        } else {
            let _ = self.complete_success();
        }
    }
}

/// Render a typed finalize outcome into stream-error chunks.
///
/// Single production renderer for `/chat` and `/regenerate` persistence.
/// Success and no-op outcomes yield no chunks; failures yield the exact
/// stream-error chunks. Mirrors the core compatibility rendering without
/// depending on it.
pub fn render_finalize_outcome(outcome: &FinalizeOutcome) -> Vec<String> {
    match outcome {
        FinalizeOutcome::GuestUpdated
        | FinalizeOutcome::DurableCommitted
        | FinalizeOutcome::NoSession => Vec::new(),
        FinalizeOutcome::KeyValidationFailed => vec![
            "\n[Error] Failed to save chat history: missing encryption key".to_string(),
        ],
        FinalizeOutcome::Conflict => vec![
            "\n[Error] Chat history conflict — reload the set and retry.".to_string(),
        ],
        FinalizeOutcome::InvalidInput(msg) => {
            vec![format!("\n[Error] Failed to save chat history: {msg}")]
        }
        FinalizeOutcome::StoreFailure => {
            vec!["\n[Error] Failed to save chat history".to_string()]
        }
    }
}

/// Persist a preprepare failure as a real history pair and return it as a 200
/// text/plain assistant turn so the client can regenerate.
///
/// Scoped variant: persists through the router's injected [`ChatService`] so
/// the saved error turn lands in that router's session mirror and durable
/// history only. Acquires its own generation lock or skips persistence when
/// busy, never unlocking another generation. Setup failures after a successful
/// prepare must persist through their acquired lease instead of calling this.
pub fn error_as_saved_chat_turn_with_service(
    chat: &ChatService,
    session: &session::SessionContext,
    set_name: Option<&str>,
    user_message: &str,
    error_message: &str,
    encryption_key: Option<&EncryptionKey>,
    insertion_index: Option<usize>,
) -> Result<Response<Body>, HttpError> {
    let set = set_name.filter(|s| !s.trim().is_empty()).unwrap_or("default");
    let assistant = format!("[Error] {error_message}");
    warn!(
        error = error_message,
        user_chars = user_message.chars().count(),
        insertion_index,
        "saving /chat or /regenerate error as assistant turn"
    );
    if chat.try_acquire_generation(&session.session_id) {
        if let Some(idx) = insertion_index {
            let _ = chat.regenerate_finalize_outcome(
                session,
                set,
                user_message,
                &assistant,
                Some(idx),
                encryption_key,
            );
        } else {
            let _ = chat.chat_finalize_outcome(session, set, user_message, &assistant, encryption_key);
        }
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("X-Accel-Buffering", "no")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from(assistant))
        .map_err(|err| map_response_build_err(err, "chat_utils::error_as_saved_chat_turn"))
}

pub(crate) fn prepare_rejection(err: session::PrepareError) -> HttpError {
    match err {
        session::PrepareError::Validation(error) => map_prepare_validation_err(&error),
        session::PrepareError::Policy(error) => map_prepare_policy_err(&error),
        session::PrepareError::History(error) => map_prepare_history_err(&error),
        session::PrepareError::Session(error) => map_session_operation_err(&error),
    }
}

/// Render a prepare failure, saving a nonempty user message only for eligible errors.
pub fn map_prepare_error(
    err: session::PrepareError,
    chat: &ChatService,
    session: &session::SessionContext,
    set_name: Option<&str>,
    user_message: &str,
    encryption_key: Option<&EncryptionKey>,
) -> Result<Response<Body>, HttpError> {
    let saved_message = match &err {
        session::PrepareError::Validation(validation) => Some(validation.message()),
        session::PrepareError::Policy(_) => None,
        session::PrepareError::History(history) => history.saved_error_message(),
        session::PrepareError::Session(op)
            if *op == session::SessionOperationError::AuthenticatedBootstrapMisuse =>
        {
            Some(op.message())
        }
        session::PrepareError::Session(_) => None,
    };
    if !user_message.trim().is_empty() {
        if let Some(message) = saved_message {
            return error_as_saved_chat_turn_with_service(
                chat, session, set_name, user_message, message, encryption_key, None,
            );
        }
    }
    Err(match err {
        session::PrepareError::Validation(validation) => map_prepare_validation_err(&validation),
        session::PrepareError::Policy(policy) => map_prepare_policy_err(&policy),
        session::PrepareError::History(history) => map_prepare_history_err(&history),
        session::PrepareError::Session(op) => map_session_operation_err(&op),
    })
}

/// Persist a /chat or /regenerate failure as a real history pair and return it
/// as a 200 text/plain assistant turn so the client can regenerate.
///
/// Compatibility wrapper: persists through the process-global chat service,
/// preserving the existing global-router behavior. Injected routers must use
/// [`error_as_saved_chat_turn_with_service`] with their own service instead.
pub fn error_as_saved_chat_turn(
    session: &session::SessionContext,
    set_name: Option<&str>,
    user_message: &str,
    error_message: &str,
    encryption_key: Option<&EncryptionKey>,
    insertion_index: Option<usize>,
) -> Result<Response<Body>, HttpError> {
    error_as_saved_chat_turn_with_service(
        &ChatService::global(),
        session,
        set_name,
        user_message,
        error_message,
        encryption_key,
        insertion_index,
    )
}

/// Standard CAS conflict body for durable set mutations.
pub fn version_conflict_json(set_id: SetId, current_version: SetVersion) -> Value {
    chatbot_core::history::HistoryService::version_conflict_body(set_id, current_version)
}

pub fn history_error_to_http(err: HistoryError) -> HttpError {
    crate::http_error::map_history_err(err, "history")
}

/// Map history errors for JSON endpoints; CONFLICT returns structured body via the pair.
pub fn history_conflict_or_err(
    err: HistoryError,
    set_id: SetId,
) -> Result<(StatusCode, Value), HttpError> {
    match err {
        HistoryError::Conflict { current_version } => Ok((
            StatusCode::CONFLICT,
            version_conflict_json(set_id, current_version),
        )),
        other => Err(history_error_to_http(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::provider_error_parts;

    #[test]
    fn anonymous_cause_names_the_backend_without_errno_noise() {
        let err = anyhow::Error::from(std::io::Error::from_raw_os_error(111))
            .context("failed to send LLM request");
        let (visible, detail) = provider_error_parts(&err);
        assert_eq!(visible, "Connection refused by backend LLM provider.");
        assert!(
            detail.contains("failed to send LLM request") && detail.contains("os error 111"),
            "console detail keeps the full diagnostic chain: {detail}"
        );
    }

    #[test]
    fn http_status_cause_also_names_the_backend() {
        let err =
            anyhow::anyhow!("HTTP 429 Too Many Requests - Rate limit exceeded, quota reached");
        let (visible, _) = provider_error_parts(&err);
        assert_eq!(
            visible,
            "HTTP 429 Too Many Requests - Rate limit exceeded, quota reached by backend LLM provider."
        );
    }
}
