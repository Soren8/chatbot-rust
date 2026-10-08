//! Tool dispatch contract used by the turn loop (tools.md §2).

use std::{future::Future, pin::Pin, sync::Arc};

use chatbot_core::agent_log::TurnId;
use tokio_util::sync::CancellationToken;

use crate::{
    model::{CallId, ToolOutputPayload, ToolSpec},
    sink::EventSink,
};

#[derive(Debug, Clone, PartialEq)]
pub enum ToolPayload {
    /// JSON arguments exactly as the model produced them.
    Function { arguments: String },
    /// Freeform input of a custom (grammar) tool.
    Custom { input: String },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolInvocation {
    pub turn_id: TurnId,
    pub call_id: CallId,
    pub name: String,
    pub payload: ToolPayload,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolResult {
    pub output: ToolOutputPayload,
    pub success: bool,
}

pub type ToolFuture = Pin<Box<dyn Future<Output = ToolResult> + Send>>;

/// Routes tool calls for one step. Tools emit their own UI items through `sink`;
/// the loop records only the model-facing call and output.
pub trait ToolRouter: Send + Sync {
    fn specs(&self) -> Vec<ToolSpec>;
    /// Whether this tool may run concurrently with other parallel-safe calls.
    fn is_parallel_safe(&self, name: &str) -> bool;
    /// Unknown tools must still resolve to an error output, never panic.
    fn dispatch(
        &self,
        call: ToolInvocation,
        sink: Arc<dyn EventSink>,
        cancel: CancellationToken,
    ) -> ToolFuture;
}
