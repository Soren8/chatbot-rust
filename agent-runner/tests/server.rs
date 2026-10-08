use std::time::Duration;

use agent_runner::server::{serve, RunnerConfig};
use agent_runner::{PtyLimits, PtyManager};
use agent_runner_protocol::{
    encode_frame, FrameDecoder, FrameId, PtySessionId, RunnerBody, RunnerFrame, PROTOCOL_VERSION,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use tokio::io::{duplex, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

fn frame(id: u64, body: RunnerBody) -> RunnerFrame {
    RunnerFrame {
        id: FrameId(id),
        reply_to: None,
        body,
    }
}

async fn send_frame<W: AsyncWrite + Unpin>(stream: &mut W, frame: &RunnerFrame) {
    stream
        .write_all(&encode_frame(frame).unwrap())
        .await
        .unwrap();
}

async fn recv_frame<R: AsyncRead + Unpin>(
    stream: &mut R,
    decoder: &mut FrameDecoder,
) -> RunnerFrame {
    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(frame) = decoder.next().unwrap() {
                return frame;
            }
            let mut buffer = [0; 4096];
            let count = stream.read(&mut buffer).await.unwrap();
            assert_ne!(count, 0, "runner closed connection");
            decoder.push(&buffer[..count]);
        }
    })
    .await
    .expect("runner response timeout")
}

async fn connect(
    credential: &str,
) -> (
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<Result<(), agent_runner::server::ServeError>>,
) {
    let (mut client, server) = duplex(64 * 1024);
    let ptys = PtyManager::new(PtyLimits::default());
    let config = RunnerConfig {
        credential: credential.to_owned(),
        shell: "/bin/sh".to_owned(),
        heartbeat: Duration::from_millis(100),
    };
    let task = tokio::spawn(serve(server, config, ptys));
    send_frame(
        &mut client,
        &frame(
            1,
            RunnerBody::Hello {
                protocol_version: PROTOCOL_VERSION,
                runner_credential: credential.to_owned(),
            },
        ),
    )
    .await;
    (client, task)
}

#[tokio::test(flavor = "current_thread")]
async fn handshake_accepts_valid_credential() {
    let (mut client, task) = connect("secret").await;
    let response = recv_frame(&mut client, &mut FrameDecoder::default()).await;
    assert!(matches!(response.body, RunnerBody::HelloReply { .. }));
    drop(client);
    assert!(timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .is_ok());
}

#[tokio::test(flavor = "current_thread")]
async fn handshake_rejects_invalid_credential() {
    let (mut client, server) = duplex(64 * 1024);
    let task = tokio::spawn(serve(
        server,
        RunnerConfig::new("secret"),
        PtyManager::new(PtyLimits::default()),
    ));
    send_frame(
        &mut client,
        &frame(
            1,
            RunnerBody::Hello {
                protocol_version: PROTOCOL_VERSION,
                runner_credential: "wrong".to_owned(),
            },
        ),
    )
    .await;
    let response = recv_frame(&mut client, &mut FrameDecoder::default()).await;
    assert!(
        matches!(response.body, RunnerBody::Error { ref code, .. } if code == "handshake_failed")
    );
    assert!(matches!(
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap(),
        Err(agent_runner::server::ServeError::HandshakeFailed)
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn pty_output_and_kill_round_trip() {
    let (mut client, task) = connect("secret").await;
    let mut decoder = FrameDecoder::default();
    assert!(matches!(
        recv_frame(&mut client, &mut decoder).await.body,
        RunnerBody::HelloReply { .. }
    ));
    send_frame(
        &mut client,
        &frame(
            2,
            RunnerBody::PtyOpen {
                session_id: PtySessionId("pty-loop".to_owned()),
                cwd: "/tmp".to_owned(),
                rows: 24,
                cols: 80,
            },
        ),
    )
    .await;
    send_frame(
        &mut client,
        &frame(
            3,
            RunnerBody::PtyWrite {
                session_id: PtySessionId("pty-loop".to_owned()),
                bytes: STANDARD.encode(b"printf runner-output\\n\n"),
            },
        ),
    )
    .await;
    let mut output = Vec::new();
    timeout(Duration::from_secs(5), async {
        loop {
            if let RunnerBody::PtyOutput { bytes, .. } =
                recv_frame(&mut client, &mut decoder).await.body
            {
                output.extend(STANDARD.decode(bytes).unwrap());
                if output.windows(13).any(|window| window == b"runner-output") {
                    break;
                }
            }
        }
    })
    .await
    .expect("PTY output timeout");
    assert!(output.windows(13).any(|window| window == b"runner-output"));
    send_frame(
        &mut client,
        &frame(
            4,
            RunnerBody::PtyKill {
                session_id: PtySessionId("pty-loop".to_owned()),
            },
        ),
    )
    .await;
    drop(client);
    assert!(timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .is_ok());
}

#[tokio::test(flavor = "current_thread")]
async fn unknown_pty_session_returns_error() {
    let (mut client, _task) = connect("secret").await;
    let mut decoder = FrameDecoder::default();
    assert!(matches!(
        recv_frame(&mut client, &mut decoder).await.body,
        RunnerBody::HelloReply { .. }
    ));
    send_frame(
        &mut client,
        &frame(
            2,
            RunnerBody::PtyKill {
                session_id: PtySessionId("missing".to_owned()),
            },
        ),
    )
    .await;
    let response = recv_frame(&mut client, &mut decoder).await;
    assert!(matches!(response.body, RunnerBody::Error { ref code, .. } if code == "pty_not_found"));
}

#[tokio::test(flavor = "current_thread")]
async fn runner_sends_heartbeat() {
    let (mut client, _task) = connect("secret").await;
    let mut decoder = FrameDecoder::default();
    assert!(matches!(
        recv_frame(&mut client, &mut decoder).await.body,
        RunnerBody::HelloReply { .. }
    ));
    let response = recv_frame(&mut client, &mut decoder).await;
    assert!(matches!(response.body, RunnerBody::Heartbeat { .. }));
}
