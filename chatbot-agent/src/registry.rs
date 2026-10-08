use std::sync::{Arc, RwLock};

use tokio_util::sync::CancellationToken;

use crate::{
    model::{ToolOutputPayload, ToolSpec},
    sink::EventSink,
    tools::{ToolFuture, ToolInvocation, ToolPayload, ToolResult, ToolRouter},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationSource {
    Builtin,
    Mcp,
    Client,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationWarning {
    pub name: String,
    pub source: RegistrationSource,
}

pub trait ToolHandler: Send + Sync {
    fn spec(&self) -> ToolSpec;
    fn parallel_safe(&self) -> bool;
    fn handle(
        &self,
        invocation: ToolInvocation,
        sink: Arc<dyn EventSink>,
        cancel: CancellationToken,
    ) -> ToolFuture;
}

#[derive(Default)]
pub struct ToolRegistry {
    handlers: RwLock<Vec<(RegistrationSource, Arc<dyn ToolHandler>)>>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &self,
        source: RegistrationSource,
        handlers: impl IntoIterator<Item = Arc<dyn ToolHandler>>,
    ) -> Vec<RegistrationWarning> {
        let mut registered = self.handlers.write().expect("tool registry poisoned");
        let mut warnings = Vec::new();
        for handler in handlers {
            let name = tool_name(&handler.spec()).to_owned();
            if registered
                .iter()
                .any(|(_, prior)| tool_name(&prior.spec()) == name)
            {
                warnings.push(RegistrationWarning { name, source });
            } else {
                registered.push((source, handler));
            }
        }
        warnings
    }

    fn handler(&self, name: &str) -> Option<Arc<dyn ToolHandler>> {
        self.handlers
            .read()
            .ok()?
            .iter()
            .find(|(_, handler)| tool_name(&handler.spec()) == name)
            .map(|(_, handler)| handler.clone())
    }
}

impl ToolRouter for ToolRegistry {
    fn specs(&self) -> Vec<ToolSpec> {
        self.handlers
            .read()
            .map(|handlers| handlers.iter().map(|(_, h)| h.spec()).collect())
            .unwrap_or_default()
    }

    fn is_parallel_safe(&self, name: &str) -> bool {
        self.handler(name)
            .is_some_and(|handler| handler.parallel_safe())
    }

    fn dispatch(
        &self,
        call: ToolInvocation,
        sink: Arc<dyn EventSink>,
        cancel: CancellationToken,
    ) -> ToolFuture {
        let Some(handler) = self.handler(&call.name) else {
            return Box::pin(async move { error_result(format!("unknown tool: {}", call.name)) });
        };
        let payload_matches = matches!(
            (&handler.spec(), &call.payload),
            (ToolSpec::Function { .. }, ToolPayload::Function { .. })
                | (ToolSpec::Custom { .. }, ToolPayload::Custom { .. })
        );
        if !payload_matches {
            return Box::pin(async move {
                error_result(format!("tool payload kind mismatch: {}", call.name))
            });
        }
        let cap = call_max_output_tokens(&call).unwrap_or(10_000);
        let future = handler.handle(call, sink, cancel);
        Box::pin(async move {
            let mut result = future.await;
            if let ToolOutputPayload::Text(text) = &mut result.output {
                *text = truncate_for_model(text, cap);
            }
            result
        })
    }
}

fn call_max_output_tokens(call: &ToolInvocation) -> Option<usize> {
    let ToolPayload::Function { arguments } = &call.payload else {
        return None;
    };
    serde_json::from_str::<serde_json::Value>(arguments)
        .ok()?
        .get("max_output_tokens")?
        .as_u64()
        .map(|n| n as usize)
}

fn tool_name(spec: &ToolSpec) -> &str {
    match spec {
        ToolSpec::Function { name, .. } | ToolSpec::Custom { name, .. } => name,
    }
}

fn error_result(message: String) -> ToolResult {
    ToolResult {
        output: ToolOutputPayload::Text(message),
        success: false,
    }
}

pub fn qualify_mcp_name(server: &str, tool: &str) -> String {
    let qualified = format!("mcp__{server}__{tool}");
    if qualified.len() <= 64 {
        return qualified;
    }
    let hash = fnv1a64(qualified.as_bytes());
    let suffix = format!("__{hash:016x}");
    let keep = 64 - suffix.len();
    let mut end = keep.min(qualified.len());
    while !qualified.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", &qualified[..end])
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
    })
}

pub fn truncate_for_model(text: &str, cap_tokens: usize) -> String {
    let cap_bytes = cap_tokens.saturating_mul(4);
    if text.len() <= cap_bytes {
        return text.to_owned();
    }
    let head_limit = cap_bytes / 2;
    let tail_limit = cap_bytes - head_limit;
    let mut head_end = head_limit.min(text.len());
    while !text.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = text.len().saturating_sub(tail_limit);
    while tail_start < text.len() && !text.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    if tail_start < head_end {
        tail_start = head_end;
    }
    let removed_tokens = (text
        .len()
        .saturating_sub(head_end + text.len() - tail_start)
        + 3)
        / 4;
    format!(
        "{}…[{} tokens truncated]…{}",
        &text[..head_end],
        removed_tokens,
        &text[tail_start..]
    )
}
