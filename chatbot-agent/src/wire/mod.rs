pub mod chat;
pub mod messages;
pub mod responses;
pub mod sse;

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("provider error ({status_or_type}): {message}")]
    Provider {
        status_or_type: String,
        message: String,
    },
}
