use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

use chatbot_agent::{
    builtin::{SearchBackend, SearchResponse, UpdatePlanTool, WebSearchQuery, WebSearchTool},
    model::{CallId, ToolOutputPayload},
    registry::ToolHandler,
    tools::{ToolInvocation, ToolPayload},
};
use chatbot_core::{
    agent_log::TurnId,
    agent_thread::{EventBody, ItemStatus, SearchResultSummary, ThreadItem},
};
use tokio_util::sync::CancellationToken;

#[allow(dead_code)]
mod common;

struct FakeBackend {
    response: Result<SearchResponse, String>,
    delay: Duration,
}

impl SearchBackend for FakeBackend {
    fn search(
        &self,
        _: WebSearchQuery,
        _: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<SearchResponse, String>> + Send>> {
        let response = self.response.clone();
        let delay = self.delay;
        Box::pin(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            response
        })
    }
}

fn invocation(name: &str, arguments: &str) -> ToolInvocation {
    invocation_with_turn(name, arguments, TurnId::new())
}

fn invocation_with_turn(name: &str, arguments: &str, turn_id: TurnId) -> ToolInvocation {
    invocation_with_call(name, arguments, turn_id, "call-1")
}

fn invocation_with_call(
    name: &str,
    arguments: &str,
    turn_id: TurnId,
    call_id: &str,
) -> ToolInvocation {
    ToolInvocation {
        turn_id,
        call_id: CallId(call_id.into()),
        name: name.into(),
        payload: ToolPayload::Function {
            arguments: arguments.into(),
        },
    }
}

fn backend(response: Result<SearchResponse, String>) -> Arc<dyn SearchBackend> {
    Arc::new(FakeBackend {
        response,
        delay: Duration::ZERO,
    })
}

#[tokio::test]
async fn builtin_function_specs_are_not_strict() {
    let plan = UpdatePlanTool::new().spec();
    let search = WebSearchTool::new(backend(Ok(SearchResponse {
        text: String::new(),
        results: Vec::new(),
    })))
    .spec();
    for spec in [plan, search] {
        match spec {
            chatbot_agent::model::ToolSpec::Function { strict, .. } => assert!(!strict),
            other => panic!("unexpected builtin spec: {other:?}"),
        }
    }
}

#[tokio::test]
async fn update_plan_emits_started_then_replaces_stably() {
    let tool = UpdatePlanTool::new();
    let sink = Arc::new(common::RecordingSink::default());
    let turn_id = TurnId::new();
    for json in [
        r#"{"plan":[{"step":"first","status":"in_progress"}]}"#,
        r#"{"explanation":"progress","plan":[{"step":"first","status":"completed"},{"step":"second","status":"in_progress"}]}"#,
    ] {
        let result = tool
            .handle(
                invocation_with_turn("update_plan", json, turn_id),
                sink.clone(),
                CancellationToken::new(),
            )
            .await;
        assert!(result.success);
        assert_eq!(
            result.output,
            ToolOutputPayload::Text("Plan updated".into())
        );
    }
    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 2);
    let (first_id, second_id) = match (&events[0], &events[1]) {
        (
            EventBody::ItemStarted {
                item: ThreadItem::Plan { id: first, .. },
            },
            EventBody::ItemUpdated {
                item: ThreadItem::Plan {
                    id: second, steps, ..
                },
            },
        ) => {
            assert_eq!(steps.len(), 2);
            (first, second)
        }
        other => panic!("unexpected plan lifecycle: {other:?}"),
    };
    assert_eq!(first_id, second_id);
    assert_eq!(first_id.0, format!("{turn_id}:plan"));
}

#[tokio::test]
async fn update_plan_rejects_invalid_and_multiple_in_progress() {
    let tool = UpdatePlanTool::new();
    let sink = Arc::new(common::RecordingSink::default());
    for json in [
        r#"{"plan":[{"step":"missing status"}]}"#,
        r#"{"plan":[{"step":"a","status":"in_progress"},{"step":"b","status":"in_progress"}]}"#,
        r#"{"plan":[],"unknown":true}"#,
    ] {
        let result = tool
            .handle(
                invocation("update_plan", json),
                sink.clone(),
                CancellationToken::new(),
            )
            .await;
        assert!(!result.success, "unexpectedly accepted {json}");
    }
    assert!(sink.events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn web_search_validates_arguments_and_emits_actual_search_item() {
    let output = "external search text";
    let expected_results = vec![
        SearchResultSummary {
            title: "First result".into(),
            url: "https://one.test".into(),
            snippet: Some("first snippet".into()),
        },
        SearchResultSummary {
            title: "Second".into(),
            url: "https://two.test".into(),
            snippet: Some("second snippet".into()),
        },
    ];
    let tool = WebSearchTool::new(backend(Ok(SearchResponse {
        text: output.into(),
        results: expected_results.clone(),
    })));
    let sink = Arc::new(common::RecordingSink::default());
    let result = tool
        .handle(
            invocation(
                "web_search",
                r#"{"query":"  cats ","count":3,"freshness":"week"}"#,
            ),
            sink.clone(),
            CancellationToken::new(),
        )
        .await;
    assert!(result.success);
    assert_eq!(result.output, ToolOutputPayload::Text(output.into()));
    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 2);
    match &events[0] {
        EventBody::ItemStarted {
            item: ThreadItem::WebSearch { query, status, .. },
        } => {
            assert_eq!(query, "  cats ");
            assert_eq!(*status, ItemStatus::InProgress);
        }
        other => panic!("unexpected start event: {other:?}"),
    }
    match &events[1] {
        EventBody::ItemCompleted {
            item:
                ThreadItem::WebSearch {
                    query,
                    results,
                    status,
                    ..
                },
        } => {
            assert_eq!(query, "  cats ");
            assert_eq!(*status, ItemStatus::Completed);
            assert_eq!(results, &expected_results);
        }
        other => panic!("unexpected completion event: {other:?}"),
    }

    for json in [
        r#"{"query":"  "}"#,
        r#"{"query":"cats","count":0}"#,
        r#"{"query":"cats","count":11}"#,
        r#"{"query":"cats","freshness":"hour"}"#,
        r#"{"query":"cats","extra":true}"#,
    ] {
        let rejected = tool
            .handle(
                invocation("web_search", json),
                sink.clone(),
                CancellationToken::new(),
            )
            .await;
        assert!(!rejected.success, "unexpectedly accepted {json}");
    }
}

#[tokio::test]
async fn web_search_calls_in_one_turn_get_distinct_item_ids() {
    let tool = WebSearchTool::new(backend(Ok(SearchResponse {
        text: "results".into(),
        results: Vec::new(),
    })));
    let sink = Arc::new(common::RecordingSink::default());
    let turn_id = TurnId::new();
    for call_id in ["call-a", "call-b"] {
        let result = tool
            .handle(
                invocation_with_call("web_search", r#"{"query":"cats"}"#, turn_id, call_id),
                sink.clone(),
                CancellationToken::new(),
            )
            .await;
        assert!(result.success);
    }
    let events = sink.events.lock().unwrap();
    let ids: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            EventBody::ItemStarted {
                item: ThreadItem::WebSearch { id, .. },
            } => Some(id.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
    assert_eq!(ids[0].0, format!("{turn_id}:web_search:call-a"));
    assert_eq!(ids[1].0, format!("{turn_id}:web_search:call-b"));
}

#[tokio::test]
async fn web_search_caps_output_and_records_backend_errors() {
    let oversized = format!("{}終", "x".repeat(8_000));
    let tool = WebSearchTool::new(backend(Ok(SearchResponse {
        text: oversized,
        results: vec![SearchResultSummary {
            title: "Long result".into(),
            url: "https://long.test".into(),
            snippet: None,
        }],
    })));
    let sink = Arc::new(common::RecordingSink::default());
    let result = tool
        .handle(
            invocation("web_search", r#"{"query":"long"}"#),
            sink.clone(),
            CancellationToken::new(),
        )
        .await;
    assert!(result.success);
    assert_eq!(
        match &result.output {
            ToolOutputPayload::Text(text) => text.len(),
            _ => 0,
        },
        8_000
    );
    match sink.events.lock().unwrap().last().unwrap() {
        EventBody::ItemCompleted {
            item:
                ThreadItem::WebSearch {
                    query,
                    status,
                    results,
                    ..
                },
        } => {
            assert_eq!(query, "long");
            assert_eq!(*status, ItemStatus::Completed);
            assert_eq!(results.len(), 1);
        }
        other => panic!("unexpected completion event: {other:?}"),
    }

    let failed = WebSearchTool::new(backend(Err("backend unavailable".into())));
    let failed_sink = Arc::new(common::RecordingSink::default());
    let result = failed
        .handle(
            invocation("web_search", r#"{"query":"fail"}"#),
            failed_sink.clone(),
            CancellationToken::new(),
        )
        .await;
    assert!(!result.success);
    assert_eq!(
        result.output,
        ToolOutputPayload::Text("backend unavailable".into())
    );
    {
        let events = failed_sink.events.lock().unwrap();
        match events.last().unwrap() {
            EventBody::ItemCompleted {
                item:
                    ThreadItem::WebSearch {
                        query,
                        status,
                        results,
                        ..
                    },
            } => {
                assert_eq!(query, "fail");
                assert_eq!(*status, ItemStatus::Failed);
                assert!(results.is_empty());
            }
            other => panic!("unexpected failure event: {other:?}"),
        }
    }
}

#[tokio::test]
async fn web_search_cancellation_marks_item_failed() {
    let backend = Arc::new(FakeBackend {
        response: Ok(SearchResponse {
            text: "too late".into(),
            results: Vec::new(),
        }),
        delay: Duration::from_secs(1),
    });
    let tool = WebSearchTool::new(backend);
    let sink = Arc::new(common::RecordingSink::default());
    let cancel = CancellationToken::new();
    let child = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        child.cancel();
    });
    let result = tool
        .handle(
            invocation("web_search", r#"{"query":"cancel"}"#),
            sink.clone(),
            cancel,
        )
        .await;
    assert!(!result.success);
    assert_eq!(
        result.output,
        ToolOutputPayload::Text("web_search cancelled".into())
    );
    {
        let events = sink.events.lock().unwrap();
        match events.last().unwrap() {
            EventBody::ItemCompleted {
                item: ThreadItem::WebSearch { status, .. },
            } => {
                assert_eq!(*status, ItemStatus::Failed);
            }
            other => panic!("unexpected cancellation event: {other:?}"),
        }
    }
}

#[tokio::test]
async fn freshness_arguments_are_validated_case_sensitively() {
    let tool = WebSearchTool::new(backend(Ok(SearchResponse {
        text: "ok".into(),
        results: Vec::new(),
    })));
    for (freshness, accepted) in [
        ("day", true),
        ("week", true),
        ("month", true),
        ("year", true),
        ("hour", false),
        ("WEEK", false),
    ] {
        let result = tool
            .handle(
                invocation(
                    "web_search",
                    &format!(r#"{{"query":"cats","freshness":"{freshness}"}}"#),
                ),
                Arc::new(common::RecordingSink::default()),
                CancellationToken::new(),
            )
            .await;
        assert_eq!(result.success, accepted, "freshness={freshness}");
    }
}
