use std::{collections::BTreeMap, path::PathBuf, sync::{Arc, atomic::{AtomicUsize, Ordering}}, time::Duration};

use agent_runner_client::RunnerClient;
use agent_runner_protocol::{CallId, EnvironmentSpec, SkillEntry};
use agent_runner_client::{ThreadId as RunnerThreadId, TurnId as RunnerTurnId};
use chatbot_agent::{
    approval::ApprovalGate,
    exec_policy::{
        exec_approval, parse_command, AskForApproval, Commands, EffectivePolicy, ExecApproval,
        Policy,
    },
    model::{ContentItem, ImageRef, ResponseItem, Role, ToolOutputPayload, ToolSpec},
    registry::ToolHandler,
    requests::ApprovalBroker,
    sink::EventSink,
    tools::{ToolFuture, ToolInvocation, ToolPayload, ToolResult},
};
use chatbot_core::{
    agent_log::ThreadId,
    agent_thread::{
        ApprovalKind, CommandSource, EventBody, FileChangeEntry, FileChangeKind, ItemId,
        ItemStatus, OutputRef, SandboxSummary, ThreadItem, UserInput,
    },
};
use serde::Deserialize;
use base64::Engine as _;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

const TOOL_NAMES: [&str; 7] = [
    "exec_command",
    "write_stdin",
    "read_file",
    "list_dir",
    "grep_files",
    "view_image",
    "apply_patch",
];

#[derive(Clone)]
pub struct RunnerWorkspace {
    pub client: RunnerClient,
    pub cwd: PathBuf,
    pub thread_id: ThreadId,
    pub profile: PermissionProfile,
    /// Untrusted workspaces load no project docs or skills.
    pub trusted: bool,
    pub disabled_tools: Vec<String>,
    pub policy: EffectivePolicy,
    pub hooks: Vec<RepoHook>,
    pub grants: Arc<super::grants::ExecGrants>,
    /// Set when a GitHub repository is attached; registers the git tools.
    pub git: Option<super::repositories::GitAccess>,
}

pub fn operator_policy() -> Policy {
    let dir = std::env::var_os("CHATBOT_AGENT_RULES_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/chatbot/agent-rules"));
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Policy::default();
    };
    let mut paths: Vec<_> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "rules"))
        .collect();
    paths.sort();
    let policies = paths.into_iter().filter_map(|path| {
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                tracing::warn!(file = %path.display(), %error, "ignoring unreadable operator rule file");
                return None;
            }
        };
        match Policy::parse(&text) {
            Ok(policy) => Some(policy),
            Err(error) => {
                tracing::warn!(file = %path.display(), line = error.line, %error, "ignoring invalid operator rule file");
                None
            }
        }
    });
    Policy::merge(policies)
}

pub fn effective_policy(rules: &[(String, String)], trusted: bool) -> EffectivePolicy {
    effective_policy_with_user(rules, trusted, "")
}

pub fn effective_policy_with_user(
    rules: &[(String, String)],
    trusted: bool,
    user_text: &str,
) -> EffectivePolicy {
    let user = match Policy::parse(user_text) {
        Ok(policy) => policy,
        Err(error) => {
            tracing::warn!(line = error.line, %error, "ignoring invalid user rule text");
            Policy::default()
        }
    };
    let repo = if trusted {
        Policy::merge(rules.iter().filter_map(|(name, text)| match Policy::parse(text) {
            Ok(policy) => match EffectivePolicy::new(Policy::default(), Policy::default(), policy.clone()) {
                Ok(_) => Some(policy),
                Err(error) => {
                    tracing::warn!(file = name, line = error.line, %error, "ignoring repository rule file");
                    None
                }
            },
            Err(error) => {
                tracing::warn!(file = name, line = error.line, %error, "ignoring invalid repository rule file");
                None
            }
        }))
    } else {
        Policy::default()
    };
    EffectivePolicy::new(operator_policy(), user, repo).unwrap_or_default()
}

#[derive(Deserialize)]
struct RawRepoConfig {
    permission_profile: Option<String>,
    #[serde(default)]
    disabled_tools: Vec<String>,
    #[serde(default)]
    hooks: Vec<RepoHook>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RepoHook {
    event: String,
    matcher: Option<String>,
    command: String,
    timeout_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct RepoConfig {
    pub profile: Option<PermissionProfile>,
    pub disabled_tools: Vec<String>,
    pub hooks: Vec<RepoHook>,
}

pub fn parse_repo_config(text: &str) -> Option<RepoConfig> {
    let mut value: toml::Value = match toml::from_str(text) {
        Ok(value) => value,
        Err(error) => {
            tracing::warn!(%error, "ignoring invalid repository agent config");
            return None;
        }
    };
    if let Some(table) = value.as_table_mut() {
        for key in table.keys().filter(|key| **key != "permission_profile" && **key != "disabled_tools" && **key != "hooks") {
            tracing::warn!(key, "ignoring unknown repository agent config key");
        }
        table.retain(|key, _| key == "permission_profile" || key == "disabled_tools" || key == "hooks");
    }
    let config: RawRepoConfig = match value.try_into() {
        Ok(config) => config,
        Err(error) => {
            tracing::warn!(%error, "ignoring invalid repository agent config");
            return None;
        }
    };
    let profile = match config.permission_profile {
        Some(value) => match PermissionProfile::parse(Some(&value)) {
            Some(profile) => Some(profile),
            None => {
                tracing::warn!(profile = %value, "ignoring invalid repository permission profile");
                None
            }
        },
        None => None,
    };
    Some(RepoConfig { profile, disabled_tools: config.disabled_tools, hooks: config.hooks })
}

/// The UI's access preset (agent-loop.md §11.2), stored as
/// `ThreadSettings::permission_profile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionProfile {
    ReadOnly,
    Auto,
    FullAuto,
    /// Review turns: read-only sandbox and approvals never (agent-loop.md §1).
    Review,
}

pub fn stricter_profile(
    requested: PermissionProfile,
    repository: PermissionProfile,
) -> PermissionProfile {
    if requested == PermissionProfile::Review {
        return PermissionProfile::Review;
    }
    if requested.rank() <= repository.rank() {
        requested
    } else {
        repository
    }
}

impl PermissionProfile {
    fn rank(self) -> u8 {
        match self {
            Self::ReadOnly | Self::Review => 0,
            Self::Auto => 1,
            Self::FullAuto => 2,
        }
    }

    pub fn parse(value: Option<&str>) -> Option<Self> {
        match value {
            None | Some("auto") => Some(Self::Auto),
            Some("read-only") => Some(Self::ReadOnly),
            Some("full-auto") => Some(Self::FullAuto),
            Some(_) => None,
        }
    }

    fn sandbox(self) -> &'static str {
        match self {
            Self::ReadOnly | Self::Review => "read_only",
            Self::Auto | Self::FullAuto => "workspace_write",
        }
    }

    fn approval(self) -> AskForApproval {
        match self {
            Self::FullAuto | Self::Review => AskForApproval::Never,
            Self::ReadOnly | Self::Auto => AskForApproval::OnRequest,
        }
    }
}

const PROJECT_DOC_MAX_BYTES: u32 = 32 * 1024;
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(30 * 60);

pub fn context_message(text: String, role: Role) -> ResponseItem {
    ResponseItem::Message {
        id: None,
        role,
        content: vec![ContentItem::InputText(text)],
        phase: None,
    }
}

/// Runs turn-level hooks and returns their model context, or a blocking reason.
pub async fn turn_hooks(
    workspace: &RunnerWorkspace,
    event: &str,
    input: &[UserInput],
    turn_id: chatbot_core::agent_log::TurnId,
    sink: &Arc<dyn EventSink>,
    cancel: &CancellationToken,
) -> Result<Vec<ResponseItem>, String> {
    if !workspace.trusted {
        return Ok(Vec::new());
    }
    let call = ToolInvocation {
        turn_id,
        call_id: chatbot_agent::model::CallId(format!("{}:{event}", turn_id)),
        name: event.into(),
        payload: ToolPayload::Function { arguments: json!({"input": input}).to_string() },
    };
    let mut context = Vec::new();
    for (index, hook) in workspace.hooks.iter().enumerate().filter(|(_, hook)| hook.event == event) {
        let payload = json!({"event":event,"input":input,"thread_id":workspace.thread_id.to_string(),"turn_id":turn_id.to_string()});
        let (_, output) = run_hook(workspace, &call, sink, hook, index, &payload, cancel).await;
        if let Ok(value) = hook_json(&output) {
            if value["decision"] == "block" {
                return Err(value["reason"].as_str().unwrap_or("blocked by hook").to_owned());
            }
            if let Some(additional) = value["additional_context"].as_str() {
                context.push(context_message(format!("[hook context]\n{additional}"), Role::Developer));
            }
        }
    }
    Ok(context)
}

pub async fn compact_hooks(
    workspace: &RunnerWorkspace,
    event: &str,
    turn_id: chatbot_core::agent_log::TurnId,
    sink: &Arc<dyn EventSink>,
    cancel: &CancellationToken,
) -> bool {
    if !workspace.trusted {
        return true;
    }
    let call = ToolInvocation {
        turn_id,
        call_id: chatbot_agent::model::CallId(format!("{turn_id}:{event}")),
        name: event.into(),
        payload: ToolPayload::Function { arguments: "{}".into() },
    };
    for (index, hook) in workspace.hooks.iter().enumerate().filter(|(_, hook)| hook.event == event) {
        let payload = json!({"event":event,"thread_id":workspace.thread_id.to_string(),"turn_id":turn_id.to_string()});
        let (_, output) = run_hook(workspace, &call, sink, hook, index, &payload, cancel).await;
        if event == "PreCompact" && hook_json(&output).is_ok_and(|value| value["decision"] == "block") {
            return false;
        }
    }
    true
}

pub async fn stop_hook(
    workspace: &RunnerWorkspace,
    last_agent_message: String,
    turn_id: chatbot_core::agent_log::TurnId,
    sink: &Arc<dyn EventSink>,
    cancel: &CancellationToken,
) -> Option<String> {
    if !workspace.trusted {
        return None;
    }
    let event = "Stop";
    static STOP_HOOK_INVOCATION: AtomicUsize = AtomicUsize::new(0);
    let call = ToolInvocation {
        turn_id,
        call_id: chatbot_agent::model::CallId(format!(
            "{}:{event}:{}",
            turn_id,
            STOP_HOOK_INVOCATION.fetch_add(1, Ordering::Relaxed)
        )),
        name: event.into(),
        payload: ToolPayload::Function { arguments: json!({"last_agent_message": last_agent_message}).to_string() },
    };
    let payload = json!({"event": event, "last_agent_message": last_agent_message, "thread_id": workspace.thread_id.to_string(), "turn_id": turn_id.to_string()});
    for (index, hook) in workspace.hooks.iter().enumerate().filter(|(_, hook)| hook.event == event) {
        let (_, output) = run_hook(workspace, &call, sink, hook, index, &payload, cancel).await;
        if let Ok(value) = hook_json(&output) {
            if value["decision"] == "block" {
                return Some(value["reason"].as_str().unwrap_or("blocked by hook").to_owned());
            }
        }
    }
    None
}

/// The skills catalog (developer message), project docs (user instructions
/// message) and the body of each skill the input mentions as `$name`, for the
/// workspace cwd (agent-loop.md §6.1–§6.3).
pub async fn context_items(workspace: &RunnerWorkspace, input: &[UserInput]) -> Vec<ResponseItem> {
    if !workspace.trusted {
        return Vec::new();
    }
    let (_, docs, skills, _, _) = match workspace
        .client
        .read_context_files(workspace.cwd.to_string_lossy(), PROJECT_DOC_MAX_BYTES)
        .await
    {
        Ok(files) => files,
        Err(error) => {
            tracing::warn!(%error, "reading workspace context files failed");
            return Vec::new();
        }
    };
    let message = |role, text: String| ResponseItem::Message {
        id: None,
        role,
        content: vec![ContentItem::InputText(text)],
        phase: None,
    };
    let mut items = Vec::new();
    if !skills.is_empty() {
        let catalog: Vec<String> = skills
            .iter()
            .map(|skill| format!("- {}: {} ({})", skill.name, skill.description, skill.path))
            .collect();
        items.push(message(
            Role::Developer,
            format!(
                "## Skills\nThese skills are available in this workspace. Load a skill with `load_skill` before following it.\n{}",
                catalog.join("\n")
            ),
        ));
    }
    if !docs.is_empty() {
        let docs: Vec<String> = docs
            .iter()
            .map(|doc| {
                format!(
                    "<project_instructions path=\"{}\">\n{}\n</project_instructions>",
                    doc.path, doc.contents
                )
            })
            .collect();
        items.push(message(Role::User, docs.join("\n\n")));
    }
    let mentioned: Vec<&str> = input
        .iter()
        .filter_map(|input| match input {
            UserInput::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .flat_map(|text| text.split(|c: char| !(c.is_alphanumeric() || matches!(c, '$' | '-' | '_'))))
        .filter_map(|word| word.strip_prefix('$'))
        .collect();
    for skill in &skills {
        if mentioned.contains(&skill.name.as_str()) {
            items.push(message(Role::User, skill_text(skill)));
        }
    }
    items
}

fn skill_text(skill: &SkillEntry) -> String {
    format!(
        "<skill name=\"{}\" path=\"{}\">\n{}\n</skill>",
        skill.name, skill.path, skill.body
    )
}

/// Returns a skill's body when its frontmatter allows implicit invocation;
/// other skills load only when the user mentions them.
struct LoadSkillTool {
    workspace: RunnerWorkspace,
}

impl ToolHandler for LoadSkillTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec::Function {
            name: "load_skill".into(),
            description: Some("Load the instructions of a skill from the skills catalog".into()),
            parameters: json!({"type":"object","required":["name"],"properties":{"name":{"type":"string"}},"additionalProperties":false}),
            strict: false,
        }
    }

    fn parallel_safe(&self) -> bool {
        true
    }

    fn handle(
        &self,
        call: ToolInvocation,
        _sink: Arc<dyn EventSink>,
        _cancel: CancellationToken,
    ) -> ToolFuture {
        let workspace = self.workspace.clone();
        Box::pin(async move {
            let Some(name) = arguments(&call)["name"].as_str().map(str::to_owned) else {
                return failure("name is required");
            };
            if !workspace.trusted {
                return failure("skills are not loaded from an untrusted repository");
            }
            let skills = match workspace
                .client
                .read_context_files(workspace.cwd.to_string_lossy(), PROJECT_DOC_MAX_BYTES)
                .await
            {
                Ok((_, _, skills, _, _)) => skills,
                Err(error) => return failure(format!("reading skills failed: {error}")),
            };
            match skills.iter().find(|skill| skill.name == name) {
                None => failure(format!("unknown skill {name}")),
                Some(skill) if !skill.allow_implicit_invocation => failure(format!(
                    "skill {name} cannot be loaded by the model; the user must mention ${name}"
                )),
                Some(skill) => ToolResult {
                    output: ToolOutputPayload::Text(skill_text(skill)),
                    success: true,
                },
            }
        })
    }
}

/// Runner-backed tools. `exec_command` runs without review when the exec
/// policy allows it under `on-request` approvals and asks otherwise;
/// `apply_patch` always asks.
pub fn handlers(
    workspace: RunnerWorkspace,
    broker: Arc<dyn ApprovalBroker>,
) -> Vec<Arc<dyn ToolHandler>> {
    TOOL_NAMES
        .iter()
        .map(|name| {
            let tool: Arc<dyn ToolHandler> = Arc::new(RunnerTool::new(workspace.clone(), name));
            let cwd = workspace.cwd.to_string_lossy().into_owned();
            let sandbox = workspace.profile.sandbox();
            match *name {
                "exec_command" => {
                    let describe_cwd = cwd.clone();
                    let gate = ApprovalGate::new(
                        tool.clone(),
                        broker.clone(),
                        APPROVAL_TIMEOUT,
                        move |call| {
                            let argv = shell_argv(&arguments(call));
                            let proposed_prefix = match parse_command(&argv) {
                                Commands::Parsed(commands) if commands.len() == 1 => {
                                    commands.into_iter().next()
                                }
                                _ => None,
                            };
                            ApprovalKind::Exec {
                                argv,
                                cwd: describe_cwd.clone(),
                                reason: None,
                                proposed_prefix,
                            }
                        },
                        workspace.thread_id,
                        sandbox,
                        cwd.clone(),
                    )
                    .with_memory(workspace.grants.clone());
                    Arc::new(PolicyGate {
                        direct: tool,
                        gated: Arc::new(gate),
                        policy: workspace.policy.clone(),
                        approval: workspace.profile.approval(),
                        cwd: workspace.cwd.clone(),
                        workspace: workspace.clone(),
                    }) as Arc<dyn ToolHandler>
                }
                // Read-only runs reject patches in the runner; full-auto never asks.
                "apply_patch" if workspace.profile != PermissionProfile::Auto => tool,
                "apply_patch" => Arc::new(ApprovalGate::new(
                    tool,
                    broker.clone(),
                    APPROVAL_TIMEOUT,
                    |call| ApprovalKind::Patch {
                        changes: patch_changes(&arguments(call)),
                        grant_root: None,
                    },
                    workspace.thread_id,
                    sandbox,
                    cwd,
                )),
                _ => tool,
            }
        })
        .chain(std::iter::once(
            Arc::new(LoadSkillTool { workspace: workspace.clone() }) as Arc<dyn ToolHandler>
        ))
        .chain(
            workspace
                .git
                .clone()
                .filter(|_| {
                    matches!(
                        workspace.profile,
                        PermissionProfile::Auto | PermissionProfile::FullAuto
                    )
                })
                .into_iter()
                .flat_map(|access| {
                    super::repositories::git_tools(
                        access,
                        workspace.thread_id,
                        workspace.cwd.to_string_lossy().into_owned(),
                        workspace.profile.sandbox(),
                        broker.clone(),
                    )
                }),
        )
        .filter(|handler| {
            fn name(spec: &ToolSpec) -> &str {
                match spec {
                    ToolSpec::Function { name, .. } | ToolSpec::Custom { name, .. } => name,
                }
            }
            !workspace.disabled_tools.iter().any(|disabled| disabled == name(&handler.spec()))
        })
        .map(|handler| {
            let name = match handler.spec() {
                ToolSpec::Function { name, .. } | ToolSpec::Custom { name, .. } => name,
            };
            let hooks: Vec<_> = workspace.hooks.iter().filter(|hook| {
                (hook.event == "PreToolUse" || hook.event == "PostToolUse")
                    && hook.matcher.as_deref().is_none_or(|matcher| matcher == "*" || matcher == name)
            }).cloned().collect();
            if hooks.is_empty() || !workspace.trusted {
                handler
            } else {
                Arc::new(HookedTool { inner: handler, hooks, workspace: workspace.clone(), name }) as Arc<dyn ToolHandler>
            }
        })
        .collect()
}

struct HookedTool {
    inner: Arc<dyn ToolHandler>,
    hooks: Vec<RepoHook>,
    workspace: RunnerWorkspace,
    name: String,
}

impl ToolHandler for HookedTool {
    fn spec(&self) -> ToolSpec { self.inner.spec() }
    fn parallel_safe(&self) -> bool { self.inner.parallel_safe() }
    fn handle(&self, call: ToolInvocation, sink: Arc<dyn EventSink>, cancel: CancellationToken) -> ToolFuture {
        let inner = self.inner.clone();
        let hooks = self.hooks.clone();
        let workspace = self.workspace.clone();
        let name = self.name.clone();
        Box::pin(async move {
            let input = arguments(&call);
            for (index, hook) in hooks.iter().enumerate().filter(|(_, hook)| hook.event == "PreToolUse") {
                let payload = json!({"event":"PreToolUse","tool":name,"input":input,"thread_id":workspace.thread_id.to_string(),"turn_id":call.turn_id.to_string()});
                let (_, output) = run_hook(&workspace, &call, &sink, hook, index, &payload, &cancel).await;
                if let Ok(value) = hook_json(&output) {
                    if value["decision"] == "block" {
                        return failure(format!("blocked by hook: {}", value["reason"].as_str().unwrap_or("blocked")));
                    }
                }
            }
            let mut result = inner.handle(call.clone(), sink.clone(), cancel.clone()).await;
            let mut text = match &result.output {
                ToolOutputPayload::Text(text) => Some(text.clone()),
                _ => None,
            };
            for (index, hook) in hooks.iter().enumerate().filter(|(_, hook)| hook.event == "PostToolUse") {
                let payload = json!({"event":"PostToolUse","tool":name,"input":input,"output":text.clone().unwrap_or_default(),"success":result.success});
                let (_, output) = run_hook(&workspace, &call, &sink, hook, index, &payload, &cancel).await;
                if let Ok(value) = hook_json(&output) {
                    if let Some(context) = value["additional_context"].as_str() {
                        if let Some(text) = text.as_mut() { text.push_str(&format!("\n\n[hook context]\n{context}")); }
                    }
                    if value["mark_failure"] == true { result.success = false; }
                }
            }
            if let Some(text) = text { result.output = ToolOutputPayload::Text(text); }
            result
        })
    }
}

fn hook_json(output: &str) -> Result<Value, serde_json::Error> {
    let start = output.find('{').ok_or_else(|| <serde_json::Error as serde::de::Error>::custom("missing JSON"))?;
    let end = output.rfind('}').ok_or_else(|| <serde_json::Error as serde::de::Error>::custom("missing JSON"))?;
    serde_json::from_str(&output[start..=end])
}

async fn run_hook(workspace: &RunnerWorkspace, call: &ToolInvocation, sink: &Arc<dyn EventSink>, hook: &RepoHook, index: usize, payload: &Value, cancel: &CancellationToken) -> (ItemStatus, String) {
    use chatbot_core::agent_thread::HookEvent;
    let event = hook.event.clone();
    let id = ItemId(format!("{}:hook:{index}:{event}", call.call_id.0));
    let started_item = ThreadItem::Hook { id: id.clone(), event: HookEvent(event.clone()), status: ItemStatus::InProgress, output: None };
    let _ = sink.emit(call.turn_id, vec![EventBody::ItemStarted { item: started_item }]).await;
    let encoded = base64::engine::general_purpose::STANDARD.encode(payload.to_string());
    let cmd = format!("printf %s '{}' | base64 -d | ({})", encoded, hook.command);
    let env = EnvironmentSpec { cwd: workspace.cwd.to_string_lossy().into_owned(), sandbox_profile: workspace.profile.sandbox().into(), network_policy: json!({}), env: BTreeMap::new(), granted_overrides: json!([]) };
    let output = tokio::select! {
        _ = cancel.cancelled() => Err("timed out".to_owned()),
        result = workspace.client.tool_call(RunnerThreadId(workspace.thread_id.to_string()), RunnerTurnId(call.turn_id.to_string()), CallId(format!("{}:hook:{index}:{event}", call.call_id.0)), "exec_command", json!({"cmd":cmd,"yield_time_ms":hook.timeout_ms.unwrap_or(60_000).clamp(250,30_000)}), env, Duration::from_secs(30 * 60)) => result.map_err(|e| e.to_string()),
    };
    let (status, stdout) = match output {
        Ok(output) => { let text = output.model.as_str().map(str::to_owned).unwrap_or_else(|| output.model.to_string()); let timed_out = output.item.get("session_id").is_some(); (if output.success && !timed_out { ItemStatus::Completed } else { ItemStatus::Failed }, if timed_out { "timed out".into() } else { text }) },
        Err(error) => (ItemStatus::Failed, error),
    };
    let truncated: String = stdout.chars().take(4096).collect();
    let completed = ThreadItem::Hook { id, event: HookEvent(event), status: status.clone(), output: Some(truncated.clone()) };
    let _ = sink.emit(call.turn_id, vec![EventBody::ItemCompleted { item: completed }]).await;
    (status, stdout)
}

fn arguments(call: &ToolInvocation) -> Value {
    match &call.payload {
        ToolPayload::Function { arguments } => {
            serde_json::from_str(arguments).unwrap_or(Value::Null)
        }
        ToolPayload::Custom { input } => json!({"input": input}),
    }
}

fn shell_argv(input: &Value) -> Vec<String> {
    let command = input.get("cmd").and_then(Value::as_str).unwrap_or_default();
    vec!["bash".into(), "-lc".into(), command.into()]
}

fn patch_changes(input: &Value) -> Vec<FileChangeEntry> {
    let text = input
        .get("input")
        .and_then(Value::as_str)
        .unwrap_or_default();
    apply_patch::parse_patch_lenient(text)
        .unwrap_or_default()
        .into_iter()
        .map(|hunk| match hunk {
            apply_patch::Hunk::AddFile { path, .. } => (path, FileChangeKind::Add),
            apply_patch::Hunk::DeleteFile { path } => (path, FileChangeKind::Delete),
            apply_patch::Hunk::UpdateFile {
                path, move_path, ..
            } => (path, FileChangeKind::Update { move_path }),
        })
        .map(|(path, kind)| FileChangeEntry {
            path,
            kind,
            unified_diff: String::new(),
        })
        .collect()
}

/// Changes the runner reports for an applied patch.
fn applied_changes(item: &Value) -> Vec<FileChangeEntry> {
    item.get("changes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|change| {
            let kind = match change.get("kind")?.as_str()? {
                "add" => FileChangeKind::Add,
                "delete" => FileChangeKind::Delete,
                "update" => FileChangeKind::Update {
                    move_path: change
                        .get("move_path")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                },
                _ => return None,
            };
            Some(FileChangeEntry {
                path: change.get("path")?.as_str()?.to_owned(),
                kind,
                unified_diff: change
                    .get("unified_diff")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            })
        })
        .collect()
}

/// Applies the exec policy before an `exec_command` call: allowed commands run
/// directly, prompts go through the approval gate, forbidden ones fail.
struct PolicyGate {
    direct: Arc<dyn ToolHandler>,
    gated: Arc<dyn ToolHandler>,
    policy: EffectivePolicy,
    approval: AskForApproval,
    cwd: PathBuf,
    workspace: RunnerWorkspace,
}

impl ToolHandler for PolicyGate {
    fn spec(&self) -> ToolSpec {
        self.direct.spec()
    }

    fn parallel_safe(&self) -> bool {
        false
    }

    fn handle(
        &self,
        call: ToolInvocation,
        sink: Arc<dyn EventSink>,
        cancel: CancellationToken,
    ) -> ToolFuture {
        let argv = shell_argv(&arguments(&call));
        let evaluation = self.policy.evaluate(&argv, &self.cwd, &self.cwd);
        match exec_approval(&evaluation, &self.approval, false) {
            ExecApproval::RunSandboxed => self.direct.handle(call, sink, cancel),
            ExecApproval::Deny { reason } => {
                let cwd = self.cwd.clone();
                Box::pin(async move { denied_exec(&call, sink, reason, &cwd).await })
            }
            ExecApproval::Ask => {
                let workspace = self.workspace.clone();
                let hooks: Vec<_> = workspace.hooks.iter().enumerate()
                    .filter(|(_, hook)| workspace.trusted && hook.event == "PermissionRequest" && hook.matcher.as_deref().is_none_or(|matcher| matcher == "*" || matcher == "exec_command"))
                    .map(|(index, hook)| (index, hook.clone()))
                    .collect();
                let gated = self.gated.clone();
                let direct = self.direct.clone();
                let cwd = self.cwd.clone();
                Box::pin(async move {
                    let mut allow = false;
                    let mut deny = None;
                    for (index, hook) in hooks {
                        let payload = json!({"event":"PermissionRequest","tool":"exec_command","input":arguments(&call),"thread_id":workspace.thread_id.to_string(),"turn_id":call.turn_id.to_string()});
                        let (_, output) = run_hook(&workspace, &call, &sink, &hook, index, &payload, &cancel).await;
                        if let Ok(value) = hook_json(&output) {
                            match value["decision"].as_str() {
                                Some("deny") => deny = Some(value["reason"].as_str().unwrap_or("denied by permission hook").to_owned()),
                                Some("allow") => allow = true,
                                _ => {}
                            }
                        }
                    }
                    if let Some(reason) = deny {
                        denied_exec(&call, sink, reason, &cwd).await
                    } else if allow {
                        direct.handle(call, sink, cancel).await
                    } else {
                        gated.handle(call, sink, cancel).await
                    }
                })
            }
        }
    }
}

pub fn direct_tool(workspace: RunnerWorkspace, name: &'static str) -> Arc<dyn ToolHandler> {
    Arc::new(RunnerTool::new(workspace, name))
}

async fn denied_exec(call: &ToolInvocation, sink: Arc<dyn EventSink>, reason: String, cwd: &PathBuf) -> ToolResult {
    let command = arguments(call).get("cmd").and_then(Value::as_str).unwrap_or_default().to_owned();
    let output = format!("exec denied: {reason}");
    let item_id = ItemId(format!("{}:runner:{}", call.turn_id, call.call_id.0));
    let tty = arguments(call).get("tty").and_then(Value::as_bool).unwrap_or(false);
    let cwd = cwd.to_string_lossy().into_owned();
    let started = command_item(item_id.clone(), command.clone(), cwd.clone(), ItemStatus::InProgress, String::new(), None, None, "workspace_write", tty);
    let _ = sink.emit(call.turn_id, vec![EventBody::ItemStarted { item: started }]).await;
    let item = command_item(item_id, command, cwd, ItemStatus::Failed, output.clone(), None, None, "workspace_write", tty);
    let _ = sink.emit(call.turn_id, vec![EventBody::ItemCompleted { item }]).await;
    failure(output)
}

struct RunnerTool {
    workspace: RunnerWorkspace,
    name: &'static str,
}

impl RunnerTool {
    fn new(workspace: RunnerWorkspace, name: &'static str) -> Self {
        Self { workspace, name }
    }
}

impl ToolHandler for RunnerTool {
    fn spec(&self) -> ToolSpec {
        let (description, parameters) = match self.name {
            "exec_command" => (
                "Run a shell command in the workspace",
                json!({"type":"object","required":["cmd"],"properties":{"cmd":{"type":"string"},"workdir":{"type":"string"},"tty":{"type":"boolean"},"yield_time_ms":{"type":"integer"},"max_output_tokens":{"type":"integer"},"login":{"type":"boolean"}},"additionalProperties":false}),
            ),
            "write_stdin" => (
                "Write to or poll a running command session",
                json!({"type":"object","properties":{"session_id":{"type":"integer"},"chars":{"type":"string"},"yield_time_ms":{"type":"integer"},"max_output_tokens":{"type":"integer"}},"required":["session_id"],"additionalProperties":false}),
            ),
            "read_file" => (
                "Read a file in the workspace",
                json!({"type":"object","required":["path"],"properties":{"path":{"type":"string"},"offset":{"type":"integer"},"limit":{"type":"integer"}},"additionalProperties":false}),
            ),
            "list_dir" => (
                "List files in the workspace",
                json!({"type":"object","properties":{"path":{"type":"string"},"depth":{"type":"integer"},"limit":{"type":"integer"},"include_ignored":{"type":"boolean"}},"additionalProperties":false}),
            ),
            "grep_files" => (
                "Search files in the workspace",
                json!({"type":"object","required":["pattern"],"properties":{"pattern":{"type":"string"},"path":{"type":"string"},"glob":{"type":"string"},"limit":{"type":"integer"}},"additionalProperties":false}),
            ),
            "view_image" => (
                "View an image file from the workspace",
                json!({"type":"object","required":["path"],"properties":{"path":{"type":"string"},"detail":{"type":"string","enum":["high","original"]}},"additionalProperties":false}),
            ),
            _ => (
                "Apply a patch to workspace files",
                json!({"type":"object","required":["input"],"properties":{"input":{"type":"string"}},"additionalProperties":false}),
            ),
        };
        ToolSpec::Function {
            name: self.name.into(),
            description: Some(description.into()),
            parameters,
            strict: false,
        }
    }

    fn parallel_safe(&self) -> bool {
        matches!(self.name, "read_file" | "list_dir" | "grep_files" | "view_image")
    }

    fn handle(
        &self,
        call: ToolInvocation,
        sink: Arc<dyn EventSink>,
        cancel: CancellationToken,
    ) -> ToolFuture {
        let workspace = self.workspace.clone();
        let name = self.name;
        Box::pin(async move {
            let input = match call.payload {
                ToolPayload::Function { arguments } => {
                    match serde_json::from_str::<Value>(&arguments) {
                        Ok(value) => value,
                        Err(error) => return failure(format!("invalid {name} arguments: {error}")),
                    }
                }
                ToolPayload::Custom { input } => json!({"input": input}),
            };
            let cwd = workspace.cwd.to_string_lossy().into_owned();
            let command = input
                .get("cmd")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let tty = input.get("tty").and_then(Value::as_bool).unwrap_or(false);
            let working_dir = input
                .get("workdir")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| cwd.clone());
            let item_id = ItemId(format!("{}:runner:{}", call.turn_id, call.call_id.0));
            let started = std::time::Instant::now();
            if name == "exec_command" {
                let item = command_item(
                    item_id.clone(),
                    command.clone(),
                    working_dir.clone(),
                    ItemStatus::InProgress,
                    String::new(),
                    None,
                    None,
                    workspace.profile.sandbox(),
                    tty,
                );
                if let Err(error) = sink
                    .emit(call.turn_id, vec![EventBody::ItemStarted { item }])
                    .await
                {
                    return failure(error.to_string());
                }
            } else if name == "apply_patch" {
                let item = ThreadItem::FileChange {
                    id: item_id.clone(),
                    changes: Vec::new(),
                    status: ItemStatus::InProgress,
                };
                if let Err(error) = sink
                    .emit(call.turn_id, vec![EventBody::ItemStarted { item }])
                    .await
                {
                    return failure(error.to_string());
                }
            }
            let call_id = CallId(format!("{}:{}", call.turn_id, call.call_id.0));
            let env = EnvironmentSpec {
                cwd: cwd.clone(),
                sandbox_profile: workspace.profile.sandbox().into(),
                network_policy: json!({}),
                env: BTreeMap::new(),
                granted_overrides: json!([]),
            };
            let result = tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = workspace.client.tool_cancel(call_id.clone()).await;
                    Err("tool call cancelled".to_owned())
                }
                result = workspace.client.tool_call(
                    RunnerThreadId(workspace.thread_id.to_string()),
                    RunnerTurnId(call.turn_id.to_string()),
                    call_id.clone(),
                    name,
                    input,
                    env,
                    Duration::from_secs(30 * 60),
                ) => result.map_err(|error| error.to_string()),
            };
            let (text, success, output) = match result {
                Ok(output) => (
                    output
                        .model
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| output.model.to_string()),
                    output.success,
                    Some(output),
                ),
                Err(error) => (error, false, None),
            };
            if name == "exec_command" {
                let status = if success {
                    ItemStatus::Completed
                } else if cancel.is_cancelled() {
                    ItemStatus::Interrupted
                } else {
                    ItemStatus::Failed
                };
                let (exit_code, duration_ms) = output
                    .as_ref()
                    .and_then(|output| {
                        output.item.get("exit_code").map(|code| {
                            (
                                code.as_i64().map(|n| n as i32),
                                output.item.get("duration_ms").and_then(Value::as_u64),
                            )
                        })
                    })
                    .unwrap_or((None, None));
                let item = command_item(
                    item_id.clone(),
                    command,
                    working_dir,
                    status,
                    text.clone(),
                    exit_code,
                    duration_ms.or_else(|| Some(started.elapsed().as_millis() as u64)),
                    workspace.profile.sandbox(),
                    tty,
                );
                let _ = sink
                    .emit(call.turn_id, vec![EventBody::ItemCompleted { item }])
                    .await;
            } else if name == "apply_patch" {
                let item = ThreadItem::FileChange {
                    id: item_id.clone(),
                    changes: output
                        .as_ref()
                        .filter(|_| success)
                        .map(|output| applied_changes(&output.item))
                        .unwrap_or_default(),
                    status: if success {
                        ItemStatus::Completed
                    } else {
                        ItemStatus::Failed
                    },
                };
                let _ = sink
                    .emit(call.turn_id, vec![EventBody::ItemCompleted { item }])
                    .await;
            }
            if name == "view_image" && success {
                let output = output.as_ref().expect("successful tool has output");
                let mime = output.item["mime"].as_str().unwrap_or_default();
                let data = output.item["data"].as_str().unwrap_or_default();
                let detail = output.item["detail"].as_str().map(str::to_owned);
                let path = output.item["path"].as_str().unwrap_or_default().to_owned();
                let _ = sink
                    .emit(
                        call.turn_id,
                        vec![EventBody::ItemCompleted {
                            item: ThreadItem::ImageView {
                                id: item_id,
                                path,
                            },
                        }],
                    )
                    .await;
                return ToolResult {
                    output: ToolOutputPayload::Items(vec![
                        ContentItem::InputText(text.clone()),
                        ContentItem::InputImage(ImageRef {
                            url: format!("data:{mime};base64,{data}"),
                            detail,
                        }),
                    ]),
                    success,
                };
            }
            ToolResult {
                output: ToolOutputPayload::Text(text),
                success,
            }
        })
    }
}

fn command_item(
    id: ItemId,
    command: String,
    cwd: String,
    status: ItemStatus,
    output: String,
    exit_code: Option<i32>,
    duration_ms: Option<u64>,
    sandbox: &str,
    tty: bool,
) -> ThreadItem {
    ThreadItem::CommandExecution {
        id,
        command,
        cwd,
        source: CommandSource::Agent,
        session_id: None,
        tty,
        status,
        output: OutputRef::Inline { text: output },
        exit_code,
        duration_ms,
        sandbox: SandboxSummary {
            profile: sandbox.into(),
            network: false,
        },
    }
}

fn failure(message: impl Into<String>) -> ToolResult {
    ToolResult {
        output: ToolOutputPayload::Text(message.into()),
        success: false,
    }
}
