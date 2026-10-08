use std::collections::BTreeMap;
use std::io;
use std::time::Duration;

use agent_runner_protocol::{
    encode_frame, FrameDecoder, FrameError, FrameId, RunnerBody, RunnerFrame, PROTOCOL_VERSION,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::json;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time;

use crate::{PtyEvent, PtyManager, PtySpawn};

#[derive(Debug, Clone)]
pub struct RunnerConfig {
    pub credential: String,
    pub shell: String,
    pub heartbeat: Duration,
}

impl RunnerConfig {
    pub fn new(credential: impl Into<String>) -> Self {
        Self {
            credential: credential.into(),
            shell: "/bin/sh".to_owned(),
            heartbeat: Duration::from_secs(5),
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

struct Outbound {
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

    send(
        &tx,
        Some(hello_id),
        RunnerBody::HelloReply {
            protocol_version: PROTOCOL_VERSION,
            capabilities: json!({"pty": true}),
            tools: json!([]),
            os: std::env::consts::OS.to_owned(),
            sandboxes: json!([]),
            harnesses: json!([]),
            orphaned_calls: Vec::new(),
        },
    )
    .await?;

    let mut heartbeat = time::interval(config.heartbeat.max(Duration::from_millis(1)));
    heartbeat.tick().await;
    let result = loop {
        tokio::select! {
            frame = read_frame(&mut reader, &mut decoder) => {
                match frame {
                    Ok(frame) => handle_frame(frame, &config, &ptys, &tx).await,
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

    writer_task.abort();
    result
}

async fn handle_frame(
    frame: RunnerFrame,
    config: &RunnerConfig,
    ptys: &PtyManager,
    tx: &mpsc::Sender<Outbound>,
) {
    let reply_to = Some(frame.id);
    match frame.body {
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

async fn send(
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
