use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_runner_protocol::{
    encode_frame, FrameDecoder, FrameError, FrameId, GitOpKind, RunnerBody, RunnerFrame,
    PROTOCOL_VERSION,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::sync::watch;
use tokio::time;

use zeroize::Zeroizing;

use crate::journal::CallJournal;
use crate::limits::CgroupLimiter;
use crate::harness::session::{HarnessPrograms, HarnessSessions};
use crate::tools::exec::{ExecContext, ExecSessions};
use crate::tools::{self, ToolOutcome};
use crate::{git, sandbox::{self, SandboxMode, SandboxProfile, NetworkMode, ShellEnvironmentPolicy}, PtyEvent, PtyManager, PtySpawn};

struct ToolCalls {
    sessions: tokio::sync::Mutex<HashMap<String, Arc<ExecSessions>>>,
    cancellations: Arc<tokio::sync::Mutex<HashMap<String, watch::Sender<bool>>>>,
}

impl Default for ToolCalls {
    fn default() -> Self {
        Self {
            sessions: tokio::sync::Mutex::new(HashMap::new()),
            cancellations: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RunnerConfig {
    pub credential: String,
    pub shell: String,
    pub heartbeat: Duration,
    pub harnesses: HarnessPrograms,
    pub sandbox: SandboxMode,
    pub hidden_paths: Vec<PathBuf>,
    pub journal: Option<CallJournal>,
    pub orphaned_calls: Arc<Mutex<Vec<String>>>,
}

impl RunnerConfig {
    pub fn new(credential: impl Into<String>) -> Self {
        Self {
            credential: credential.into(),
            shell: "/bin/sh".to_owned(),
            heartbeat: Duration::from_secs(5),
            harnesses: HarnessPrograms::default(),
            sandbox: SandboxMode::Bwrap { program: "bwrap".into() },
            hidden_paths: Vec::new(),
            journal: None,
            orphaned_calls: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self::new(String::new())
    }
}

#[derive(Debug, Error)]
pub enum ServeError {
    #[error("connection I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("invalid runner frame: {0}")]
    Frame(#[from] FrameError),
    #[error("connection writer stopped")]
    WriterStopped,
    #[error("runner handshake failed")]
    HandshakeFailed,
}

const OUTBOUND_QUEUE: usize = 256;

pub(crate) struct Outbound {
    reply_to: Option<FrameId>,
    body: RunnerBody,
}

pub async fn serve<S>(stream: S, config: RunnerConfig, ptys: PtyManager) -> Result<(), ServeError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, writer) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel(OUTBOUND_QUEUE);
    let writer_task = tokio::spawn(write_frames(writer, rx));
    let mut reader = reader;
    let mut decoder = FrameDecoder::default();
    let hello = read_frame(&mut reader, &mut decoder).await?;

    let (hello_id, version, credential) = match hello.body {
        RunnerBody::Hello {
            protocol_version,
            runner_credential,
        } => (hello.id, protocol_version, runner_credential),
        _ => {
            send(
                &tx,
                Some(hello.id),
                RunnerBody::Error {
                    code: "handshake_failed".to_owned(),
                    message: "expected hello".to_owned(),
                },
            )
            .await?;
            drop(tx);
            writer_task.await.map_err(|_| ServeError::WriterStopped)??;
            return Err(ServeError::HandshakeFailed);
        }
    };

    if version != PROTOCOL_VERSION
        || !constant_time_eq(credential.as_bytes(), config.credential.as_bytes())
    {
        send(
            &tx,
            Some(hello_id),
            RunnerBody::Error {
                code: "handshake_failed".to_owned(),
                message: "runner handshake rejected".to_owned(),
            },
        )
        .await?;
        drop(tx);
        writer_task.await.map_err(|_| ServeError::WriterStopped)??;
        return Err(ServeError::HandshakeFailed);
    }

    let sandbox_probe = match &config.sandbox {
        SandboxMode::Bwrap { program } => {
            let program = program.clone();
            tokio::task::spawn_blocking(move || sandbox::probe(&program))
                .await
                .unwrap_or_else(|error| Err(error.to_string()))
        }
        SandboxMode::Disabled => Ok(()),
    };
    let sandboxes = match &config.sandbox {
        SandboxMode::Disabled => json!(["disabled"]),
        SandboxMode::Bwrap { .. } if sandbox_probe.is_ok() => json!(["bwrap"]),
        SandboxMode::Bwrap { .. } => json!([]),
    };
    let orphaned_calls = config.orphaned_calls.lock().expect("orphaned calls poisoned").drain(..)
        .map(agent_runner_protocol::CallId)
        .collect();
    send(
        &tx,
        Some(hello_id),
        RunnerBody::HelloReply {
            protocol_version: PROTOCOL_VERSION,
            capabilities: json!({"pty": true, "command_resource_limits": CgroupLimiter::current().mode()}),
            tools: json!([]),
            os: std::env::consts::OS.to_owned(),
            sandboxes,
            harnesses: json!(["claude", "codex", "opencode", "acp"]),
            orphaned_calls,
        },
    )
    .await?;

    let mut heartbeat = time::interval(config.heartbeat.max(Duration::from_millis(1)));
    let harnesses = HarnessSessions::default();
    let tool_calls = ToolCalls::default();
    heartbeat.tick().await;
    let sandbox_probe = sandbox_probe.err();
    let result = loop {
        tokio::select! {
            frame = read_frame(&mut reader, &mut decoder) => {
                match frame {
                    Ok(frame) => handle_frame(frame, &config, sandbox_probe.as_deref(), &ptys, &harnesses, &tool_calls, &tx).await,
                    Err(ServeError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
                        break Ok(());
                    }
                    Err(error) => break Err(error),
                }
            }
            _ = heartbeat.tick() => {
                if let Err(error) = send(&tx, None, RunnerBody::Heartbeat {
                    load: json!({}),
                    active_calls: Vec::new(),
                }).await {
                    break Err(error);
                }
            }
        }
    };

    harnesses.stop_all().await;
    for cancel in tool_calls.cancellations.lock().await.values() {
        let _ = cancel.send(true);
    }
    for sessions in tool_calls.sessions.lock().await.values() {
        sessions.kill_all().await;
    }
    writer_task.abort();
    result
}

async fn handle_frame(
    frame: RunnerFrame,
    config: &RunnerConfig,
    sandbox_error: Option<&str>,
    ptys: &PtyManager,
    harnesses: &HarnessSessions,
    tool_calls: &ToolCalls,
    tx: &mpsc::Sender<Outbound>,
) {
    let reply_to = Some(frame.id);
    match frame.body {
        RunnerBody::ToolCall { thread_id, call_id, tool, input, env, .. } => {
            let sandbox_mode = config.sandbox.clone();
            let hidden_paths = config.hidden_paths.clone();
            let sandbox_error = sandbox_error.map(str::to_owned);
            let thread = thread_id.0.clone();
            let sessions = {
                let mut sessions = tool_calls.sessions.lock().await;
                sessions
                    .entry(thread_id.0)
                    .or_insert_with(|| Arc::new(ExecSessions::new()))
                    .clone()
            };
            let preserve_session = tool == "exec_command"
                && input.get("tty").and_then(Value::as_bool).unwrap_or(false);
            if let Some(journal) = &config.journal {
                let _ = journal.begin(call_id.0.clone());
            }
            let (cancel_tx, mut cancel_rx) = watch::channel(false);
            tool_calls.cancellations.lock().await.insert(call_id.0.clone(), cancel_tx);
            let tool_calls_cancel = tool_calls.cancellations.clone();
            let journal = config.journal.clone();
            let tx = tx.clone();
            let reply_id = frame.id;
            tokio::spawn(async move {
                let root = PathBuf::from(env.cwd);
                let execution = async {
                    match tool.as_str() {
                        "exec_command" => {
                            let profile = match SandboxProfile::parse(&env.sandbox_profile) {
                                Ok(profile) => profile,
                                Err(error) => return ToolOutcome::new(format!("sandbox_unavailable: {error}"), false),
                            };
                            let network = match NetworkMode::parse(&env.network_policy) {
                                Ok(network) => network,
                                Err(error) => return ToolOutcome::new(format!("sandbox_unavailable: {error}"), false),
                            };
                            let policy = ShellEnvironmentPolicy { set: env.env.clone(), ..ShellEnvironmentPolicy::default() };
                            let shell_env = sandbox::build_env(&policy, std::env::vars(), &env.sandbox_profile, &thread);
                            let context = ExecContext { sandbox: sandbox_mode.clone(), profile, network, env: shell_env, hidden: hidden_paths.clone(), probe_error: sandbox_error.clone(), limits: crate::limits::ResourceLimits::default() };
                            sessions.exec_command_with_context(input, &root, &root, &context).await
                        },
                        "write_stdin" => sessions.write_stdin(input, &root, &root).await,
                        "read_file" => tools::files::read_file(input, &root, &root).await,
                        "view_image" => tools::files::view_image(input, &root, &root).await,
                        "list_dir" => tools::files::list_dir(input, &root, &root).await,
                        "grep_files" => tools::files::grep_files(input, &root, &root).await,
                        "apply_patch" => tools::patch::apply_patch(input, &root, &env.sandbox_profile).await,
                        _ => ToolOutcome::new(format!("unknown tool {tool}"), false),
                    }
                };
                let outcome = if preserve_session {
                    execution.await
                } else {
                    tokio::select! {
                        _ = cancel_rx.changed() => ToolOutcome::new("cancelled", false),
                        outcome = execution => outcome,
                    }
                };
                tool_calls_cancel.lock().await.remove(&call_id.0);
                if let Some(journal) = journal {
                    let _ = journal.end(&call_id.0);
                }
                let output = agent_runner_protocol::ToolOutput {
                    model: Value::String(outcome.model),
                    item: outcome.item,
                    success: outcome.success,
                    history_token_cap: None,
                };
                let _ = send(&tx, Some(reply_id), RunnerBody::ToolResult { call_id, output }).await;
            });
        }
        RunnerBody::ToolCancel { call_id } => {
            if let Some(cancel) = tool_calls.cancellations.lock().await.get(&call_id.0) {
                let _ = cancel.send(true);
            }
        }
        RunnerBody::PtyOpen {
            session_id,
            cwd,
            rows,
            cols,
        } => {
            let mut env = BTreeMap::new();
            env.insert("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned());
            env.insert("HOME".to_owned(), cwd.clone());
            let spec = PtySpawn {
                program: config.shell.clone(),
                args: Vec::new(),
                cwd,
                env,
                size: Some((cols, rows)),
            };
            match ptys
                .open(session_id.clone(), spec)
                .and_then(|()| ptys.attach(&session_id))
            {
                Ok(mut attachment) => {
                    if !attachment.scrollback.is_empty() {
                        let scrollback = std::mem::take(&mut attachment.scrollback);
                        let _ = send(
                            tx,
                            None,
                            RunnerBody::PtyOutput {
                                session_id: session_id.clone(),
                                bytes: STANDARD.encode(scrollback),
                            },
                        )
                        .await;
                    }
                    let manager = ptys.clone();
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        while let Some(event) = attachment.recv().await {
                            let body = match event {
                                PtyEvent::Output(bytes) => RunnerBody::PtyOutput {
                                    session_id: session_id.clone(),
                                    bytes: STANDARD.encode(bytes),
                                },
                                PtyEvent::Exited(exit_code) => RunnerBody::PtyExited {
                                    session_id: session_id.clone(),
                                    exit_code,
                                },
                            };
                            let exited = matches!(body, RunnerBody::PtyExited { .. });
                            let delivered = send(&tx, None, body).await.is_ok();
                            if exited {
                                let _ = manager.remove(&session_id);
                            }
                            if exited || !delivered {
                                break;
                            }
                        }
                    });
                }
                Err(error) => {
                    let code = if matches!(error, crate::PtyError::NotFound) {
                        "pty_not_found"
                    } else {
                        "pty_open_failed"
                    };
                    let _ = send(
                        tx,
                        reply_to,
                        RunnerBody::Error {
                            code: code.to_owned(),
                            message: error.to_string(),
                        },
                    )
                    .await;
                }
            }
        }
        RunnerBody::PtyWrite { session_id, bytes } => match STANDARD.decode(bytes) {
            Err(error) => {
                let _ = send(
                    tx,
                    reply_to,
                    RunnerBody::Error {
                        code: "invalid_base64".to_owned(),
                        message: error.to_string(),
                    },
                )
                .await;
            }
            Ok(bytes) => pty_result(tx, reply_to, ptys.write(&session_id, &bytes)).await,
        },
        RunnerBody::PtyResize {
            session_id,
            rows,
            cols,
        } => {
            pty_result(tx, reply_to, ptys.resize(&session_id, cols, rows)).await;
        }
        RunnerBody::PtyKill { session_id } => {
            pty_result(tx, reply_to, ptys.kill(&session_id)).await
        }
        RunnerBody::Snapshot { worktree, ref_name } => {
            let tx = tx.clone();
            tokio::spawn(async move {
                let message = format!("agent snapshot {ref_name}");
                let body = match git::snapshot(Path::new(&worktree), &ref_name, &message).await {
                    Ok(snapshot) => RunnerBody::SnapshotTaken {
                        commit: snapshot.commit,
                        not_restorable: snapshot.not_restorable,
                    },
                    Err(error) => git_error(error),
                };
                let _ = send(&tx, reply_to, body).await;
            });
        }
        RunnerBody::Restore {
            worktree,
            snapshot,
            keep,
        } => {
            let tx = tx.clone();
            tokio::spawn(async move {
                let body = match git::restore(Path::new(&worktree), &snapshot, &keep).await {
                    Ok(report) => RunnerBody::Restored {
                        restored: report.restored,
                        deleted: report.deleted,
                        skipped: report.skipped,
                    },
                    Err(error) => git_error(error),
                };
                let _ = send(&tx, reply_to, body).await;
            });
        }
        RunnerBody::SnapshotDiff { worktree, from, to } => {
            let tx = tx.clone();
            tokio::spawn(async move {
                let worktree = Path::new(&worktree);
                let body = match git::diff_paths(worktree, &from, &to).await {
                    Ok(paths) => match git::diff(worktree, &from, &to).await {
                        Ok(patch) => RunnerBody::SnapshotDiffReport { paths, patch },
                        Err(error) => git_error(error),
                    },
                    Err(error) => git_error(error),
                };
                let _ = send(&tx, reply_to, body).await;
            });
        }
        RunnerBody::SnapshotChanges { worktree, snapshot } => {
            let tx = tx.clone();
            tokio::spawn(async move {
                let body = match git::changed_paths(Path::new(&worktree), &snapshot).await {
                    Ok(paths) => RunnerBody::SnapshotChangesReport { paths },
                    Err(error) => git_error(error),
                };
                let _ = send(&tx, reply_to, body).await;
            });
        }
        RunnerBody::PruneSnapshots {
            worktree,
            prefix,
            keep_latest,
            max_age_secs,
        } => {
            let tx = tx.clone();
            tokio::spawn(async move {
                let body = match git::prune_snapshots(
                    Path::new(&worktree),
                    &prefix,
                    keep_latest as usize,
                    Duration::from_secs(max_age_secs),
                )
                .await
                {
                    Ok(deleted) => RunnerBody::SnapshotsPruned { deleted },
                    Err(error) => git_error(error),
                };
                let _ = send(&tx, reply_to, body).await;
            });
        }
        RunnerBody::ReadContextFiles { cwd, max_bytes } => {
            let tx = tx.clone();
            tokio::spawn(async move {
                let files =
                    crate::context::read_context_files(Path::new(&cwd), max_bytes as usize).await;
                let body = RunnerBody::ContextFilesReport {
                    project_root: files.project_root,
                    docs: files.docs,
                    skills: files.skills,
                    config: files.config,
                    rules: files.rules,
                };
                let _ = send(&tx, reply_to, body).await;
            });
        }
        RunnerBody::GitStatus { worktree, base } => {
            let tx = tx.clone();
            tokio::spawn(async move {
                let body = match git::status(Path::new(&worktree), base.as_deref()).await {
                    Ok(status) => RunnerBody::GitStatusReport {
                        branch: status.branch,
                        ahead: status.divergence.map(|(ahead, _)| ahead),
                        behind: status.divergence.map(|(_, behind)| behind),
                        changed: status.changed,
                    },
                    Err(error) => git_error(error),
                };
                let _ = send(&tx, reply_to, body).await;
            });
        }
        RunnerBody::GitOp {
            op,
            token_ref,
            ssh_credential,
        } => {
            let tx = tx.clone();
            tokio::spawn(async move {
                let token = Zeroizing::new(token_ref);
                let token = (!token.is_empty()).then_some(token.as_str());
                let ssh_credential = ssh_credential.map(|credential| {
                    (Zeroizing::new(credential.private_key), Zeroizing::new(credential.known_hosts))
                });
                let result = match op {
                    GitOpKind::Clone {
                        url,
                        dest,
                        branch,
                        filter,
                    } => {
                        git::clone_with_ssh(
                            &url,
                            Path::new(&dest),
                            branch.as_deref(),
                            &filter,
                            token,
                            ssh_credential.as_ref().map(|(key, hosts)| git::SshCredential {
                                private_key: key.as_str(),
                                known_hosts: hosts.as_str(),
                            }),
                        )
                        .await
                    }
                    GitOpKind::Fetch { repo } => git::fetch_with_ssh(
                        Path::new(&repo),
                        token,
                        ssh_credential.as_ref().map(|(key, hosts)| git::SshCredential {
                            private_key: key.as_str(),
                            known_hosts: hosts.as_str(),
                        }),
                    )
                    .await,
                    GitOpKind::Worktree {
                        repo,
                        dest,
                        branch,
                        base,
                    } => {
                        git::worktree_add(
                            Path::new(&repo),
                            Path::new(&dest),
                            &branch,
                            &base,
                        )
                        .await
                    }
                    GitOpKind::Push {
                        worktree,
                        remote_branch,
                        force,
                    } => git::push_with_ssh(
                        Path::new(&worktree),
                        &remote_branch,
                        force,
                        token,
                        ssh_credential.as_ref().map(|(key, hosts)| git::SshCredential {
                            private_key: key.as_str(),
                            known_hosts: hosts.as_str(),
                        }),
                    )
                    .await,
                };
                let body = match result {
                    Ok(()) => RunnerBody::GitOpDone,
                    Err(error) => git_error(error),
                };
                let _ = send(&tx, reply_to, body).await;
            });
        }
        RunnerBody::HarnessStart {
            harness_session_id,
            harness,
            payload,
        } => {
            harnesses
                .start(
                    harness_session_id,
                    harness,
                    payload,
                    &config.harnesses,
                    tx.clone(),
                    frame.id,
                )
                .await;
        }
        RunnerBody::HarnessInput {
            harness_session_id,
            input,
        } => {
            harnesses
                .input(&harness_session_id, input, tx, frame.id)
                .await;
        }
        RunnerBody::HarnessAnswer {
            harness_session_id,
            request_id,
            answer,
        } => {
            harnesses
                .answer(&harness_session_id, request_id, answer, tx, frame.id)
                .await;
        }
        RunnerBody::HarnessStop { harness_session_id } => {
            harnesses.stop(&harness_session_id, tx, frame.id).await;
        }
        _ => {
            let _ = send(
                tx,
                reply_to,
                RunnerBody::Error {
                    code: "unsupported".to_owned(),
                    message: "unsupported runner request".to_owned(),
                },
            )
            .await;
        }
    }
}

fn git_error(error: git::GitError) -> RunnerBody {
    RunnerBody::Error {
        code: "git_failed".to_owned(),
        message: error.to_string(),
    }
}

async fn pty_result(
    tx: &mpsc::Sender<Outbound>,
    reply_to: Option<FrameId>,
    result: Result<(), crate::PtyError>,
) {
    if let Err(error) = result {
        let code = if matches!(error, crate::PtyError::NotFound) {
            "pty_not_found"
        } else {
            "pty_operation_failed"
        };
        let _ = send(
            tx,
            reply_to,
            RunnerBody::Error {
                code: code.to_owned(),
                message: error.to_string(),
            },
        )
        .await;
    }
}

pub(crate) async fn send(
    tx: &mpsc::Sender<Outbound>,
    reply_to: Option<FrameId>,
    body: RunnerBody,
) -> Result<(), ServeError> {
    tx.send(Outbound { reply_to, body })
        .await
        .map_err(|_| ServeError::WriterStopped)
}

async fn write_frames<W>(mut writer: W, mut rx: mpsc::Receiver<Outbound>) -> Result<(), ServeError>
where
    W: AsyncWrite + Unpin,
{
    let mut next_id = 1;
    while let Some(outbound) = rx.recv().await {
        let bytes = encode_frame(&RunnerFrame {
            id: FrameId(next_id),
            reply_to: outbound.reply_to,
            body: outbound.body,
        })?;
        next_id += 1;
        writer.write_all(&bytes).await?;
    }
    writer.shutdown().await?;
    Ok(())
}

async fn read_frame<R>(
    reader: &mut R,
    decoder: &mut FrameDecoder,
) -> Result<RunnerFrame, ServeError>
where
    R: AsyncRead + Unpin,
{
    loop {
        if let Some(frame) = decoder.next()? {
            return Ok(frame);
        }
        let mut buffer = [0u8; 8192];
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return Err(ServeError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed",
            )));
        }
        decoder.push(&buffer[..count]);
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}
