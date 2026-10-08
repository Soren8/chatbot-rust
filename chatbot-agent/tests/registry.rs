use std::sync::Arc;

use chatbot_agent::{
    model::{ToolOutputPayload, ToolSpec},
    registry::{
        qualify_mcp_name, truncate_for_model, RegistrationSource, ToolHandler, ToolRegistry,
    },
    sink::EventSink,
    tools::{ToolFuture, ToolInvocation, ToolPayload, ToolRouter},
};
use chatbot_core::agent_log::TurnId;
use tokio_util::sync::CancellationToken;

#[allow(dead_code)]
mod common;

struct FakeHandler {
    spec: ToolSpec,
    parallel: bool,
}

impl ToolHandler for FakeHandler {
    fn spec(&self) -> ToolSpec {
        self.spec.clone()
    }

    fn parallel_safe(&self) -> bool {
        self.parallel
    }

    fn handle(&self, _: ToolInvocation, _: Arc<dyn EventSink>, _: CancellationToken) -> ToolFuture {
        Box::pin(async {
            chatbot_agent::tools::ToolResult {
                output: ToolOutputPayload::Text("handled".into()),
                success: true,
            }
        })
    }
}

fn handler(name: &str, custom: bool) -> Arc<dyn ToolHandler> {
    let spec = if custom {
        ToolSpec::Custom {
            name: name.into(),
            description: None,
            grammar: "text".into(),
        }
    } else {
        ToolSpec::Function {
            name: name.into(),
            description: None,
            parameters: serde_json::json!({"type":"object"}),
            strict: true,
        }
    };
    Arc::new(FakeHandler {
        spec,
        parallel: true,
    })
}

fn call(name: &str, payload: ToolPayload) -> ToolInvocation {
    ToolInvocation {
        turn_id: TurnId::new(),
        call_id: chatbot_agent::model::CallId("call-1".into()),
        name: name.into(),
        payload,
    }
}

#[tokio::test]
async fn registration_keeps_first_handler_and_warns_for_collision() {
    let registry = ToolRegistry::new();
    assert!(registry
        .register(RegistrationSource::Builtin, [handler("same", false)])
        .is_empty());
    let warnings = registry.register(RegistrationSource::Client, [handler("same", false)]);
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].name, "same");
    assert_eq!(warnings[0].source, RegistrationSource::Client);
    assert_eq!(registry.specs().len(), 1);
    let result = registry
        .dispatch(
            call(
                "same",
                ToolPayload::Function {
                    arguments: "{}".into(),
                },
            ),
            Arc::new(common::RecordingSink::default()),
            CancellationToken::new(),
        )
        .await;
    assert_eq!(result.output, ToolOutputPayload::Text("handled".into()));
}

#[tokio::test]
async fn unknown_tool_and_payload_mismatch_return_errors() {
    let registry = ToolRegistry::new();
    registry.register(
        RegistrationSource::Builtin,
        [handler("function", false), handler("custom", true)],
    );
    let sink: Arc<dyn EventSink> = Arc::new(common::RecordingSink::default());
    let unknown = registry
        .dispatch(
            call(
                "missing",
                ToolPayload::Function {
                    arguments: "{}".into(),
                },
            ),
            sink.clone(),
            CancellationToken::new(),
        )
        .await;
    assert!(!unknown.success);
    assert!(
        matches!(unknown.output, ToolOutputPayload::Text(text) if text.contains("unknown tool"))
    );
    let mismatch = registry
        .dispatch(
            call("function", ToolPayload::Custom { input: "x".into() }),
            sink,
            CancellationToken::new(),
        )
        .await;
    assert!(!mismatch.success);
    assert!(
        matches!(mismatch.output, ToolOutputPayload::Text(text) if text.contains("payload kind mismatch"))
    );
}

#[test]
fn mcp_qualification_is_bounded_and_stable() {
    let short = qualify_mcp_name("srv", "lookup");
    assert_eq!(short, "mcp__srv__lookup");
    let long_a = qualify_mcp_name(&"s".repeat(80), &"t".repeat(80));
    let long_b = qualify_mcp_name(&"s".repeat(80), &"t".repeat(80));
    assert_eq!(long_a.len(), 64);
    assert_eq!(long_a, long_b);
    assert!(long_a.as_bytes()[46..48] == *b"__");
    assert!(long_a[48..].bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_ne!(
        long_a,
        qualify_mcp_name(&"s".repeat(80), &format!("{}x", "t".repeat(79)))
    );
}

#[test]
fn output_truncation_keeps_head_and_tail_for_ascii_and_multibyte() {
    let ascii = format!("{}{}", "a".repeat(80), "z".repeat(80));
    let clipped = truncate_for_model(&ascii, 10);
    assert!(clipped.starts_with("aaaaa"));
    assert!(clipped.ends_with("zzzzz"));
    assert!(clipped.contains("tokens truncated"));

    let unicode = format!("{}{}", "é".repeat(40), "界".repeat(40));
    let clipped = truncate_for_model(&unicode, 10);
    assert!(clipped.starts_with("éé"));
    assert!(clipped.ends_with("界界"));
    assert!(std::str::from_utf8(clipped.as_bytes()).is_ok());
    assert!(clipped.contains("tokens truncated"));
}
