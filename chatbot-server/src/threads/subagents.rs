use std::{sync::Arc, time::Duration};

use chatbot_agent::{
    model::{ToolOutputPayload, ToolSpec},
    registry::ToolHandler,
    sink::EventSink,
    tools::{ToolFuture, ToolInvocation, ToolPayload, ToolResult},
};
use chatbot_core::{
    agent_log::{CustodyMode, NewThread, RuntimeKind, ThreadId, TurnId},
    agent_thread::{EventBody, EventOrigin, ThreadItem, ThreadSettings, ThreadSummary, UserInput},
    config::PrivacyLevel,
    enc_key::EncryptionKey,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::{
    harness::TurnBackend,
    hub::{LoadedThread, ThreadHub},
    provider::ResolvedProvider,
    runner_tools::RunnerWorkspace,
};

#[derive(Clone)]
pub struct CollabContext {
    pub hub: Arc<ThreadHub>,
    pub owner: String,
    pub parent: ThreadId,
    pub key: EncryptionKey,
    pub provider: ResolvedProvider,
    pub workspace: Option<RunnerWorkspace>,
}

pub fn handlers(context: CollabContext) -> Vec<Arc<dyn ToolHandler>> {
    ["spawn_agent", "wait_agent", "list_agents", "close_agent"]
        .into_iter()
        .map(|name| Arc::new(SubagentTool { context: context.clone(), name }) as Arc<dyn ToolHandler>)
        .collect()
}

struct SubagentTool {
    context: CollabContext,
    name: &'static str,
}

impl ToolHandler for SubagentTool {
    fn spec(&self) -> ToolSpec {
        let (description, parameters) = match self.name {
            "spawn_agent" => ("Start a child agent", json!({"type":"object","required":["prompt"],"properties":{"prompt":{"type":"string"},"name":{"type":"string"}},"additionalProperties":false})),
            "wait_agent" => ("Wait for a child agent to finish", json!({"type":"object","required":["thread_id"],"properties":{"thread_id":{"type":"string"},"timeout_ms":{"type":"integer"}},"additionalProperties":false})),
            "list_agents" => ("List this thread's child agents", json!({"type":"object","properties":{},"additionalProperties":false})),
            _ => ("Interrupt a child agent", json!({"type":"object","required":["thread_id"],"properties":{"thread_id":{"type":"string"}},"additionalProperties":false})),
        };
        ToolSpec::Function { name: self.name.into(), description: Some(description.into()), parameters, strict: false }
    }

    fn parallel_safe(&self) -> bool { self.name == "list_agents" }

    fn handle(&self, call: ToolInvocation, _: Arc<dyn EventSink>, cancel: CancellationToken) -> ToolFuture {
        let context = self.context.clone();
        let name = self.name;
        Box::pin(async move {
            let result = async {
                let ToolPayload::Function { arguments } = call.payload else { return Err("expected function arguments".to_owned()) };
                let args: Value = serde_json::from_str(&arguments).map_err(|e| format!("invalid arguments: {e}"))?;
                match name {
                    "spawn_agent" => spawn(context, &args).await,
                    "wait_agent" => wait(context, &args, cancel).await,
                    "list_agents" => list(context).await,
                    _ => close(context, &args).await,
                }
            }.await;
            match result {
                Ok(value) => ToolResult { output: ToolOutputPayload::Text(value.to_string()), success: true },
                Err(error) => ToolResult { output: ToolOutputPayload::Text(error), success: false },
            }
        })
    }
}

async fn spawn(context: CollabContext, args: &Value) -> Result<Value, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Args { prompt: String, name: Option<String> }
    let args: Args = serde_json::from_value(args.clone()).map_err(|e| e.to_string())?;
    let log = context.hub.log();
    let key = context.key.clone();
    let new = NewThread {
        owner: context.owner.clone(), conversation_id: None, runtime: RuntimeKind::Native,
        privacy: PrivacyLevel::Private, custody: CustodyMode::Attended,
        parent_thread_id: Some(context.parent),
        agent_path: Some(args.name.unwrap_or_else(|| format!("agent-{}", now_ms()))),
    };
    let now = now_ms();
    let (index, _) = tokio::task::spawn_blocking(move || log.create_thread(new, &key, now))
        .await.map_err(|e| e.to_string())?.map_err(|e| e.to_string())?;
    let child = context.hub.load(&context.owner, index.id, &context.key).await.map_err(|e| e.to_string())?;
    let settings = ThreadSettings {
        model: context.provider.wire.model.clone(),
        reasoning_effort: context.provider.reasoning_effort.clone(),
        collaboration_mode: None,
        permission_profile: None,
        model_profile: None,
    };
    let thread = ThreadSummary {
        id: index.id,
        runtime: index.runtime,
        privacy: format!("{:?}", index.privacy).to_lowercase(),
        custody: index.custody,
        parent_thread_id: index.parent_thread_id,
        agent_path: index.agent_path.clone(),
        settings,
        status: index.status,
        created_at_ms: index.created_at_ms,
        updated_at_ms: index.updated_at_ms,
    };
    child.emit(context.hub.log(), None, EventOrigin::Control, EventBody::ThreadStarted { thread }, now_ms()).await.map_err(|e| e.to_string())?;
    let actor = child.actor(context.hub.log()).await.map_err(|e| e.to_string())?;
    let workspace = context.workspace.clone().map(|mut workspace| { workspace.thread_id = child.id; workspace.grants = child.grants.clone(); workspace });
    let (turn_id, _) = actor.start_or_queue(
        vec![UserInput::Text { text: args.prompt }],
        TurnBackend::Native(context.provider.clone(), workspace, None, None, None), false,
    ).await.ok_or_else(|| "could not start child turn".to_owned())?;
    Ok(json!({"thread_id": child.id, "turn_id": turn_id}))
}

async fn owned_child(context: &CollabContext, id: ThreadId) -> Result<(Arc<LoadedThread>, chatbot_core::agent_log::ThreadIndex), String> {
    let index = context.hub.log().get_thread(&context.owner, id).map_err(|e| e.to_string())?.ok_or_else(|| "thread not found".to_owned())?;
    if index.parent_thread_id != Some(context.parent) { return Err("thread is not a child of this thread".into()); }
    let loaded = context.hub.load(&context.owner, id, &context.key).await.map_err(|e| e.to_string())?;
    Ok((loaded, index))
}

async fn list(context: CollabContext) -> Result<Value, String> {
    let rows = context.hub.log().list_threads(&context.owner).map_err(|e| e.to_string())?;
    let children: Vec<_> = rows.into_iter().filter(|row| row.parent_thread_id == Some(context.parent)).map(|row| json!({"thread_id":row.id,"agent_path":row.agent_path,"status":row.status})).collect();
    Ok(json!(children))
}

async fn close(context: CollabContext, args: &Value) -> Result<Value, String> {
    let id = parse_id(args)?;
    let (child, _) = owned_child(&context, id).await?;
    let turns = context.hub.log().turns(&context.owner, id).map_err(|e| e.to_string())?;
    if let Some(turn) = turns.into_iter().rev().find(|turn| turn.status == "in_progress") {
        if let Ok(actor) = child.actor(context.hub.log()).await { actor.interrupt(turn.turn_id).await; }
    }
    Ok(json!({"closed":true}))
}

async fn wait(context: CollabContext, args: &Value, cancel: CancellationToken) -> Result<Value, String> {
    let id = parse_id(args)?;
    let (child, _) = owned_child(&context, id).await?;
    let mut events = child.events.subscribe();
    let duration = args.get("timeout_ms").and_then(Value::as_u64).unwrap_or(300_000).min(300_000);
    let collect = async {
        loop {
            if let Some(result) = completion(&context, &child).await? { return Ok(result); }
            tokio::select! {
                event = events.recv() => match event {
                    Ok(event) if matches!(event.body, EventBody::TurnCompleted { .. }) => {},
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {},
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return Err("child event stream closed".into()),
                },
                _ = cancel.cancelled() => return Err("wait cancelled".into()),
            }
        }
    };
    match timeout(Duration::from_millis(duration), collect).await {
        Ok(result) => result,
        Err(_) => Ok(json!({"status":"running"})),
    }
}

async fn completion(context: &CollabContext, child: &LoadedThread) -> Result<Option<Value>, String> {
    let log = context.hub.log();
    let owner = context.owner.clone();
    let id = child.id;
    let run_key = child.run_key.clone();
    let records = tokio::task::spawn_blocking(move || log.read(&owner, id, &run_key, 0, usize::MAX)).await.map_err(|e| e.to_string())?.map_err(|e| e.to_string())?;
    let mut open = None;
    let mut latest_text = String::new();
    let mut status = None;
    for record in records {
        let event = chatbot_core::agent_thread::decode(id, &record).map_err(|e| e.to_string())?;
        match event.body {
            EventBody::TurnStarted { turn } => { open = Some(turn.id); latest_text.clear(); status = None; }
            EventBody::ItemCompleted { item: ThreadItem::AgentMessage { text, .. } } if open.is_some() => latest_text = text,
            EventBody::TurnCompleted { turn } => { if open == Some(turn.id) { status = Some(turn.status); open = None; } }
            _ => {}
        }
    }
    Ok(status.map(|status| json!({"status":status,"message":latest_text})))
}

fn parse_id(args: &Value) -> Result<ThreadId, String> {
    serde_json::from_value(args.get("thread_id").cloned().ok_or_else(|| "thread_id is required".to_owned())?).map_err(|e| format!("invalid thread_id: {e}"))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
