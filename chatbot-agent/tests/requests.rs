use std::{sync::Arc, time::Duration};

use chatbot_agent::{
    builtin::RequestUserInputTool,
    model::{CallId, ToolOutputPayload},
    registry::ToolHandler,
    requests::{Answers, RequestError, RequestFuture, UserInputBroker, UserInputRequest},
    tools::{ToolInvocation, ToolPayload},
};
use chatbot_core::{
    agent_log::TurnId,
    agent_thread::{Answer, EventBody, ThreadItem},
};
use tokio_util::sync::CancellationToken;

#[allow(dead_code)]
mod common;

struct FakeBroker {
    response: Result<Answers, RequestError>,
    delay: Duration,
}

impl UserInputBroker for FakeBroker {
    fn ask(&self, _: TurnId, _: UserInputRequest) -> RequestFuture {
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

fn invocation(arguments: &str, turn_id: TurnId, call_id: &str) -> ToolInvocation {
    ToolInvocation {
        turn_id,
        call_id: CallId(call_id.into()),
        name: "request_user_input".into(),
        payload: ToolPayload::Function {
            arguments: arguments.into(),
        },
    }
}

fn tool(
    response: Result<Answers, RequestError>,
    delay: Duration,
    timeout: Duration,
) -> RequestUserInputTool {
    RequestUserInputTool::new(Arc::new(FakeBroker { response, delay }), timeout)
}

fn answer() -> Answers {
    vec![Answer {
        question_id: "choice".into(),
        selected: vec!["yes".into()],
        text: None,
    }]
}

#[tokio::test]
async fn answered_request_emits_ordered_events_and_returns_compact_json() {
    let tool = tool(Ok(answer()), Duration::ZERO, Duration::from_secs(1));
    let sink = Arc::new(common::RecordingSink::default());
    let turn_id = TurnId::new();
    let result = tool
        .handle(
            invocation(
                r#"{"questions":[{"id":"choice","question":"Proceed?"}]}"#,
                turn_id,
                "call-x",
            ),
            sink.clone(),
            CancellationToken::new(),
        )
        .await;
    assert!(result.success);
    assert_eq!(
        result.output,
        ToolOutputPayload::Text(r#"[{"question_id":"choice","selected":["yes"]}]"#.into())
    );
    assert!(!tool.parallel_safe());

    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 4);
    let request_id = match &events[0] {
        EventBody::UserInputRequested {
            request_id,
            questions,
        } => {
            assert_eq!(questions.len(), 1);
            *request_id
        }
        event => panic!("unexpected request event: {event:?}"),
    };
    let item_id = match &events[1] {
        EventBody::ItemStarted {
            item: ThreadItem::UserInputRequest { id, .. },
        } => id,
        event => panic!("unexpected start event: {event:?}"),
    };
    assert_eq!(item_id.0, format!("{turn_id}:user_input:call-x"));
    assert!(
        matches!(events[2], EventBody::UserInputAnswered { request_id: id } if id == request_id)
    );
    match &events[3] {
        EventBody::ItemCompleted {
            item:
                ThreadItem::UserInputRequest {
                    id,
                    answers: Some(values),
                    ..
                },
        } => {
            assert_eq!(id, item_id);
            assert_eq!(values, &answer());
        }
        event => panic!("unexpected completion event: {event:?}"),
    }
}

#[tokio::test]
async fn timeout_returns_no_answer_and_completes_request() {
    let tool = tool(
        Ok(answer()),
        Duration::from_millis(50),
        Duration::from_millis(1),
    );
    let sink = Arc::new(common::RecordingSink::default());
    let result = tool
        .handle(
            invocation(
                r#"{"questions":[{"id":"choice","question":"Proceed?"}]}"#,
                TurnId::new(),
                "call-1",
            ),
            sink.clone(),
            CancellationToken::new(),
        )
        .await;
    assert!(!result.success);
    assert_eq!(result.output, ToolOutputPayload::Text("no answer".into()));
    let events = sink.events.lock().unwrap();
    assert!(matches!(
        events.as_slice(),
        [
            EventBody::UserInputRequested { .. },
            EventBody::ItemStarted { .. },
            EventBody::UserInputAnswered { .. },
            EventBody::ItemCompleted {
                item: ThreadItem::UserInputRequest { answers: None, .. }
            }
        ]
    ));
}

#[tokio::test]
async fn cancellation_completes_request_as_failed() {
    let tool = tool(Ok(answer()), Duration::from_secs(1), Duration::from_secs(2));
    let sink = Arc::new(common::RecordingSink::default());
    let cancel = CancellationToken::new();
    let child = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(5)).await;
        child.cancel();
    });
    let result = tool
        .handle(
            invocation(
                r#"{"questions":[{"id":"choice","question":"Proceed?"}]}"#,
                TurnId::new(),
                "call-1",
            ),
            sink.clone(),
            cancel,
        )
        .await;
    assert!(!result.success);
    assert!(
        matches!(result.output, ToolOutputPayload::Text(ref text) if text.contains("cancelled"))
    );
    let events = sink.events.lock().unwrap();
    assert!(matches!(
        events.as_slice(),
        [
            EventBody::UserInputRequested { .. },
            EventBody::ItemStarted { .. },
            EventBody::UserInputAnswered { .. },
            EventBody::ItemCompleted {
                item: ThreadItem::UserInputRequest { answers: None, .. }
            }
        ]
    ));
}

#[tokio::test]
async fn invalid_question_arguments_do_not_create_requests() {
    let tool = tool(
        Err(RequestError::Closed),
        Duration::ZERO,
        Duration::from_secs(1),
    );
    for invalid in [
        r#"{"questions":[]}"#,
        r#"{"questions":[{"id":"q","question":"1"},{"id":"q","question":"2"}]}"#,
        r#"{"questions":[{"id":" ","question":"q"}]}"#,
        r#"{"questions":[{"id":"q","header":"1234567890123","question":"q"}]}"#,
        r#"{"questions":[{"id":"q","question":"q","options":[{"label":"1"},{"label":"2"},{"label":"3"},{"label":"4"},{"label":"5"}]}]}"#,
        r#"{"questions":[{"id":"q","question":"q"},{"id":"2","question":"2"},{"id":"3","question":"3"},{"id":"4","question":"4"},{"id":"5","question":"5"}]}"#,
    ] {
        let sink = Arc::new(common::RecordingSink::default());
        let result = tool
            .handle(
                invocation(invalid, TurnId::new(), "call-1"),
                sink.clone(),
                CancellationToken::new(),
            )
            .await;
        assert!(!result.success, "accepted {invalid}");
        assert!(
            sink.events.lock().unwrap().is_empty(),
            "emitted for {invalid}"
        );
    }
}
