#![cfg(unix)]

use std::collections::BTreeMap;
use std::time::Duration;

use agent_runner::{PtyAttachment, PtyError, PtyEvent, PtyLimits, PtyManager, PtySpawn, PtyStatus};
use agent_runner_protocol::PtySessionId;
use tokio::time::{timeout, Instant};

fn spawn(program: &str, args: &[&str]) -> PtySpawn {
    PtySpawn {
        program: program.to_owned(),
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        cwd: "/tmp".to_owned(),
        env: BTreeMap::new(),
        size: None,
    }
}

fn id(name: &str) -> PtySessionId {
    PtySessionId(name.to_owned())
}

async fn next_event(attachment: &mut PtyAttachment) -> PtyEvent {
    timeout(Duration::from_secs(5), attachment.recv())
        .await
        .expect("PTY event timeout")
        .expect("PTY event stream closed")
}

#[tokio::test(flavor = "current_thread")]
async fn process_output_and_exit_status() {
    let manager = PtyManager::new(PtyLimits::default());
    let session = id("process-output");
    manager
        .open(
            session.clone(),
            spawn("/bin/sh", &["-c", "printf hello; exit 3"]),
        )
        .unwrap();
    let mut attachment = manager.attach(&session).unwrap();
    let mut output = Vec::new();
    loop {
        match next_event(&mut attachment).await {
            PtyEvent::Output(bytes) => output.extend(bytes),
            PtyEvent::Exited(code) => {
                assert!(output.windows(5).any(|window| window == b"hello"));
                assert_eq!(code, Some(3));
                break;
            }
        }
    }
    assert_eq!(
        manager.status(&session).unwrap(),
        PtyStatus::Exited(Some(3))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn cat_echo_round_trip() {
    let manager = PtyManager::new(PtyLimits::default());
    let session = id("cat-echo");
    manager
        .open(session.clone(), spawn("/bin/cat", &[]))
        .unwrap();
    let mut attachment = manager.attach(&session).unwrap();
    manager.write(&session, b"echo-check\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut output = Vec::new();
    while Instant::now() < deadline {
        if let PtyEvent::Output(bytes) = next_event(&mut attachment).await {
            output.extend(bytes);
            if output.windows(10).any(|window| window == b"echo-check") {
                manager.kill(&session).unwrap();
                return;
            }
        }
    }
    panic!("cat did not echo input");
}

#[tokio::test(flavor = "current_thread")]
async fn resize_succeeds() {
    let manager = PtyManager::new(PtyLimits::default());
    let session = id("resize");
    manager
        .open(session.clone(), spawn("/bin/cat", &[]))
        .unwrap();
    manager.resize(&session, 90, 30).unwrap();
    manager.kill(&session).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn attach_receives_prior_scrollback() {
    let manager = PtyManager::new(PtyLimits::default());
    let session = id("prior-scrollback");
    manager
        .open(
            session.clone(),
            spawn("/bin/sh", &["-c", "printf prior-output"]),
        )
        .unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            if manager.status(&session).unwrap() != PtyStatus::Running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("child exit timeout");
    let attachment = manager.attach(&session).unwrap();
    assert!(attachment
        .scrollback
        .windows(12)
        .any(|window| window == b"prior-output"));
}

#[tokio::test(flavor = "current_thread")]
async fn scrollback_retains_only_tail() {
    let manager = PtyManager::new(PtyLimits {
        scrollback_bytes: 5,
        ..PtyLimits::default()
    });
    let session = id("scrollback-tail");
    manager
        .open(
            session.clone(),
            spawn("/bin/sh", &["-c", "printf 0123456789"]),
        )
        .unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            if manager.status(&session).unwrap() != PtyStatus::Running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("child exit timeout");
    let attachment = manager.attach(&session).unwrap();
    assert_eq!(attachment.scrollback, b"56789");
}

#[tokio::test(flavor = "current_thread")]
async fn backpressure_preserves_all_bytes() {
    let manager = PtyManager::new(PtyLimits {
        scrollback_bytes: 0,
        client_buffer_bytes: 8,
        ..PtyLimits::default()
    });
    let session = id("backpressure");
    manager
        .open(
            session.clone(),
            spawn(
                "/bin/sh",
                &["-c", "sleep 0.2; stty -onlcr; yes | head -c 200000"],
            ),
        )
        .unwrap();
    let mut attachment = manager.attach(&session).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut total = 0;
    timeout(Duration::from_secs(10), async {
        loop {
            match attachment.recv().await {
                Some(PtyEvent::Output(bytes)) => total += bytes.len(),
                Some(PtyEvent::Exited(code)) => {
                    assert_eq!(code, Some(0));
                    break;
                }
                None => panic!("PTY event stream closed before exit"),
            }
        }
    })
    .await
    .expect("backpressure reader did not resume");
    assert_eq!(total, 200000);
}

#[tokio::test(flavor = "current_thread")]
async fn environment_is_cleared_except_term_and_supplied_values() {
    let manager = PtyManager::new(PtyLimits::default());
    let session = id("cleared-env");
    let mut spec = spawn("/usr/bin/env", &[]);
    spec.env
        .insert("RUNNER_TEST_VALUE".to_owned(), "present".to_owned());
    manager.open(session.clone(), spec).unwrap();
    let mut attachment = manager.attach(&session).unwrap();
    let mut output = Vec::new();
    loop {
        match next_event(&mut attachment).await {
            PtyEvent::Output(bytes) => output.extend(bytes),
            PtyEvent::Exited(code) => {
                assert_eq!(code, Some(0));
                break;
            }
        }
    }
    let mut lines: Vec<Vec<u8>> = output
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| line.iter().copied().filter(|byte| *byte != b'\r').collect())
        .collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        vec![
            b"RUNNER_TEST_VALUE=present".to_vec(),
            b"TERM=xterm-256color".to_vec()
        ]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn input_lease_is_exclusive_until_released() {
    let manager = PtyManager::new(PtyLimits::default());
    let session = id("input-lease");
    manager
        .open(session.clone(), spawn("/bin/cat", &[]))
        .unwrap();
    let attachment_a = manager.attach(&session).unwrap();
    let attachment_b = manager.attach(&session).unwrap();
    manager
        .write_with_lease(&session, attachment_a.viewer_id, b"first\n")
        .unwrap();
    assert!(matches!(
        manager.write_with_lease(&session, attachment_b.viewer_id, b"second\n"),
        Err(PtyError::LeaseHeld)
    ));
    manager
        .release_lease(&session, attachment_a.viewer_id)
        .unwrap();
    manager
        .write_with_lease(&session, attachment_b.viewer_id, b"second\n")
        .unwrap();
    manager.kill(&session).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn dropped_saturated_viewer_releases_output_and_lease() {
    let manager = PtyManager::new(PtyLimits {
        scrollback_bytes: 0,
        client_buffer_bytes: 8,
        ..PtyLimits::default()
    });
    let session = id("dropped-viewer");
    manager
        .open(
            session.clone(),
            spawn("/bin/sh", &["-c", "sleep 0.2; yes | head -c 4096; cat"]),
        )
        .unwrap();
    let stalled = manager.attach(&session).unwrap();
    manager
        .write_with_lease(&session, stalled.viewer_id, b"")
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    drop(stalled);
    let mut next = manager.attach(&session).unwrap();
    manager
        .write_with_lease(&session, next.viewer_id, b"\x04")
        .unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            match next.recv().await {
                Some(PtyEvent::Exited(_)) => break,
                Some(PtyEvent::Output(_)) => {}
                None => panic!("PTY event stream closed before exit"),
            }
        }
    })
    .await
    .expect("output stalled after saturated viewer was dropped");
}
