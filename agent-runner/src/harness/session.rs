use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use agent_runner_protocol::{FrameId, HarnessSessionId, RunnerBody};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::{mpsc, Mutex};

use super::claude::{ClaudeProcess, ClaudeTurn};
use super::codex::{CodexProcess, CodexTurn};
use crate::server::{send, Outbound};

#[derive(Debug, Clone)]
pub struct HarnessPrograms {
    pub claude: String,
    pub codex: String,
}

impl Default for HarnessPrograms {
    fn default() -> Self {
        Self {
            claude: "claude".to_owned(),
            codex: "codex".to_owned(),
        }
    }
}

type Sink = mpsc::Sender<Outbound>;
type SessionMap = Arc<Mutex<HashMap<HarnessSessionId, mpsc::Sender<()>>>>;

#[derive(Clone, Default)]
pub struct HarnessSessions {
    sessions: SessionMap,
}

#[derive(Deserialize)]
struct ClaudePayload {
    turn_id: String,
    session_id: String,
    first_turn: bool,
    permission_mode: String,
    model: Option<String>,
    append_system_prompt: Option<String>,
    mcp_config: String,
    text: String,
}

#[derive(Deserialize)]
struct CodexPayload {
    turn_id: String,
    thread_id: String,
    cwd: String,
    text: String,
    model: Option<String>,
    approval_policy: Value,
    sandbox: Value,
}

enum Process {
    Claude(ClaudeProcess),
    Codex(CodexProcess),
}

enum PayloadError {
    Invalid(String),
    Spawn(io::Error),
}

impl HarnessSessions {
    pub(crate) async fn start(
        &self,
        id: HarnessSessionId,
        harness: String,
        payload: Value,
        programs: &HarnessPrograms,
        sink: Sink,
        reply_to: FrameId,
    ) {
        let (control_tx, control_rx) = mpsc::channel(1);
        {
            let mut sessions = self.sessions.lock().await;
            if sessions.contains_key(&id) {
                error(
                    &sink,
                    Some(reply_to),
                    "harness_exists",
                    "harness session already exists",
                )
                .await;
                return;
            }
            sessions.insert(id.clone(), control_tx);
        }

        let process = match harness.as_str() {
            "claude" => match serde_json::from_value::<ClaudePayload>(payload) {
                Ok(payload) => ClaudeProcess::spawn(
                    &programs.claude,
                    ClaudeTurn {
                        turn_id: payload.turn_id,
                        session_id: payload.session_id,
                        first_turn: payload.first_turn,
                        permission_mode: payload.permission_mode,
                        model: payload.model,
                        append_system_prompt: payload.append_system_prompt,
                        mcp_config: payload.mcp_config,
                    },
                    &payload.text,
                )
                .await
                .map(Process::Claude)
                .map_err(PayloadError::Spawn),
                Err(err) => Err(PayloadError::Invalid(err.to_string())),
            },
            "codex" => match serde_json::from_value::<CodexPayload>(payload) {
                Ok(payload) => CodexProcess::spawn(
                    &programs.codex,
                    Vec::new(),
                    CodexTurn {
                        turn_id: payload.turn_id,
                        thread_id: payload.thread_id,
                        cwd: payload.cwd,
                        text: payload.text,
                        model: payload.model,
                        approval_policy: payload.approval_policy,
                        sandbox: payload.sandbox,
                    },
                )
                .await
                .map(Process::Codex)
                .map_err(PayloadError::Spawn),
                Err(err) => Err(PayloadError::Invalid(err.to_string())),
            },
            _ => {
                self.remove(&id).await;
                error(
                    &sink,
                    Some(reply_to),
                    "harness_unavailable",
                    "unknown harness",
                )
                .await;
                return;
            }
        };

        let process = match process {
            Ok(process) => process,
            Err(PayloadError::Invalid(message)) => {
                self.remove(&id).await;
                error(&sink, Some(reply_to), "invalid_payload", &message).await;
                return;
            }
            Err(PayloadError::Spawn(err)) => {
                self.remove(&id).await;
                error(
                    &sink,
                    Some(reply_to),
                    "harness_unavailable",
                    &err.to_string(),
                )
                .await;
                return;
            }
        };
        let sessions = self.sessions.clone();
        tokio::spawn(run_session(
            id, process, control_rx, sessions, sink, reply_to,
        ));
    }

    pub(crate) async fn input(
        &self,
        id: &HarnessSessionId,
        _input: Value,
        sink: &Sink,
        reply_to: FrameId,
    ) {
        self.unsupported(id, sink, reply_to, "harness_input_unsupported")
            .await;
    }

    pub(crate) async fn answer(
        &self,
        id: &HarnessSessionId,
        _request_id: String,
        _answer: Value,
        sink: &Sink,
        reply_to: FrameId,
    ) {
        self.unsupported(id, sink, reply_to, "harness_answer_unsupported")
            .await;
    }

    pub(crate) async fn stop(&self, id: &HarnessSessionId, sink: &Sink, reply_to: FrameId) {
        let sender = self.sessions.lock().await.remove(id);
        match sender {
            Some(sender) => {
                let _ = sender.send(()).await;
            }
            None => {
                error(
                    sink,
                    Some(reply_to),
                    "harness_not_found",
                    "harness session not found",
                )
                .await
            }
        }
    }

    pub async fn stop_all(&self) {
        let senders = {
            let mut sessions = self.sessions.lock().await;
            sessions
                .drain()
                .map(|(_, sender)| sender)
                .collect::<Vec<_>>()
        };
        for sender in senders {
            let _ = sender.send(()).await;
        }
    }

    async fn unsupported(&self, id: &HarnessSessionId, sink: &Sink, reply_to: FrameId, code: &str) {
        if self.sessions.lock().await.contains_key(id) {
            error(
                sink,
                Some(reply_to),
                code,
                "harness operation is unsupported",
            )
            .await;
        } else {
            error(
                sink,
                Some(reply_to),
                "harness_not_found",
                "harness session not found",
            )
            .await;
        }
    }

    async fn remove(&self, id: &HarnessSessionId) {
        self.sessions.lock().await.remove(id);
    }
}

async fn run_session(
    id: HarnessSessionId,
    mut process: Process,
    mut control: mpsc::Receiver<()>,
    sessions: SessionMap,
    sink: Sink,
    reply_to: FrameId,
) {
    loop {
        tokio::select! {
            event = recv(&mut process) => match event {
                Some(event) => {
                    let envelope = serde_json::json!({"body":event.body,"provider_ids":event.provider_ids,"raw":event.raw});
                    if send(&sink, Some(reply_to), RunnerBody::HarnessEvent { harness_session_id: id.clone(), envelope }).await.is_err() {
                        shutdown(&mut process).await;
                        break;
                    }
                }
                None => break,
            },
            command = control.recv() => {
                if command.is_some() {
                    interrupt(&mut process).await;
                    shutdown(&mut process).await;
                }
                break;
            }
        }
    }
    let code = wait(&mut process).await;
    let _ = send(
        &sink,
        Some(reply_to),
        RunnerBody::HarnessEvent {
            harness_session_id: id.clone(),
            envelope: serde_json::json!({"exited":code}),
        },
    )
    .await;
    sessions.lock().await.remove(&id);
}

async fn recv(process: &mut Process) -> Option<super::NormalizedEvent> {
    match process {
        Process::Claude(process) => process.recv().await,
        Process::Codex(process) => process.recv().await,
    }
}

async fn interrupt(process: &mut Process) {
    match process {
        Process::Claude(process) => {
            let _ = process.interrupt().await;
        }
        Process::Codex(process) => {
            let _ = process.interrupt().await;
        }
    }
}

async fn shutdown(process: &mut Process) {
    match process {
        Process::Claude(process) => {
            let _ = process.shutdown().await;
        }
        Process::Codex(process) => {
            let _ = process.shutdown().await;
        }
    }
}

async fn wait(process: &mut Process) -> Option<i32> {
    match process {
        Process::Claude(process) => process.wait().await.ok().flatten(),
        Process::Codex(process) => process.wait().await.ok().flatten(),
    }
}

async fn error(sink: &Sink, reply_to: Option<FrameId>, code: &str, message: &str) {
    let _ = send(
        sink,
        reply_to,
        RunnerBody::Error {
            code: code.to_owned(),
            message: message.to_owned(),
        },
    )
    .await;
}
