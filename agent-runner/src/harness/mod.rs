pub mod approval_mcp;
pub mod acp;
pub mod claude;
pub mod codex;
pub mod jsonl;
pub mod opencode;
pub mod session;

use serde_json::Value;

pub const RAW_LIMIT: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct NormalizedEvent {
    pub body: Value,
    pub provider_ids: Value,
    pub raw: Option<Value>,
}

impl NormalizedEvent {
    pub fn new(body: Value, provider_ids: Value, raw: Option<Value>) -> Self {
        let raw = raw
            .filter(|value| serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() <= RAW_LIMIT));
        Self {
            body,
            provider_ids,
            raw,
        }
    }
}
