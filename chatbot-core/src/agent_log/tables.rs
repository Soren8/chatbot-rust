//! Redb table definitions and composite-key encoders.

use redb::TableDefinition;

pub const META: TableDefinition<'_, &str, u64> = TableDefinition::new("agent_log_meta");
pub const THREADS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("agent_log_threads");
pub const THREAD_KEYS: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new("agent_log_thread_keys");
pub const THREAD_TITLES: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new("agent_log_thread_titles");
pub const EVENTS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("agent_log_events");
pub const TURNS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("agent_log_turns");
pub const PENDING_REQUESTS: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new("agent_log_pending_requests");

pub(crate) fn user_prefix(owner: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + owner.len());
    key.extend_from_slice(&(owner.len() as u16).to_le_bytes());
    key.extend_from_slice(owner.as_bytes());
    key
}

pub(crate) fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut end = prefix.to_vec();
    for index in (0..end.len()).rev() {
        if end[index] != u8::MAX {
            end[index] += 1;
            end.truncate(index + 1);
            return Some(end);
        }
    }
    None
}

pub(crate) fn user_thread_key(owner: &str, id: super::ThreadId) -> Vec<u8> {
    let mut key = user_prefix(owner);
    key.extend_from_slice(id.as_bytes());
    key
}

pub(crate) fn user_request_key(owner: &str, id: super::RequestId) -> Vec<u8> {
    let mut key = user_prefix(owner);
    key.extend_from_slice(id.as_bytes());
    key
}

pub(crate) fn epoch_key(owner: &str, id: super::ThreadId, epoch: u32) -> Vec<u8> {
    let mut key = user_thread_key(owner, id);
    key.extend_from_slice(&epoch.to_be_bytes());
    key
}

pub(crate) fn server_epoch_key(owner: &str, id: super::ThreadId, epoch: u32) -> Vec<u8> {
    let mut key = user_thread_key(owner, id);
    key.push(u8::MAX);
    key.extend_from_slice(&epoch.to_be_bytes());
    key
}

pub(crate) fn event_key(id: super::ThreadId, seq: u64) -> [u8; 24] {
    let mut key = [0; 24];
    key[..16].copy_from_slice(id.as_bytes());
    key[16..].copy_from_slice(&seq.to_be_bytes());
    key
}

pub(crate) fn turn_key(id: super::ThreadId, ordinal: u32) -> [u8; 20] {
    let mut key = [0; 20];
    key[..16].copy_from_slice(id.as_bytes());
    key[16..].copy_from_slice(&ordinal.to_be_bytes());
    key
}
