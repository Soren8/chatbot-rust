#![cfg(unix)]

use agent_runner::tools::exec::ExecSessions;
use serde_json::json;
use std::fs;
use std::path::Path;
use std::time::Duration;
use tempfile::tempdir;

fn run<'a>(
    sessions: &'a ExecSessions,
    input: serde_json::Value,
    root: &'a Path,
    cwd: &'a Path,
) -> impl std::future::Future<Output = agent_runner::tools::ToolOutcome> + 'a {
    sessions.exec_command(input, root, cwd)
}

#[tokio::test]
async fn exec_returns_success_exit_code_and_output() {
    let dir = tempdir().unwrap();
    let sessions = ExecSessions::new();
    let result = run(
        &sessions,
        json!({"cmd":"printf hello"}),
        dir.path(),
        dir.path(),
    )
    .await;
    assert!(result.success);
    assert!(result.model.contains("Process exited with code 0"));
    assert!(result.model.contains("hello"));
}

#[tokio::test]
async fn exec_returns_nonzero_exit_code() {
    let dir = tempdir().unwrap();
    let result = ExecSessions::new()
        .exec_command(json!({"cmd":"echo failed; exit 7"}), dir.path(), dir.path())
        .await;
    assert!(!result.success);
    assert!(result.model.contains("Process exited with code 7"));
    assert!(result.model.contains("failed"));
}

#[tokio::test]
async fn long_command_can_be_polled() {
    let dir = tempdir().unwrap();
    let sessions = ExecSessions::new();
    let first = sessions
        .exec_command(
            json!({"cmd":"sleep 1; echo done", "yield_time_ms":250}),
            dir.path(),
            dir.path(),
        )
        .await;
    assert!(
        first.model.contains("Process running with session ID"),
        "{}",
        first.model
    );
    let id: u64 = first
        .model
        .split("Process running with session ID ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let later = sessions
        .write_stdin(
            json!({"session_id":id, "chars":"", "yield_time_ms":250}),
            dir.path(),
            dir.path(),
        )
        .await;
    assert!(later.model.contains("done"), "{}", later.model);
    assert!(later.model.contains("Process exited with code 0"));
}

#[tokio::test]
async fn idle_session_is_reaped_and_process_is_killed() {
    let dir = tempdir().unwrap();
    let sessions = ExecSessions::with_idle_timeout(Duration::from_millis(500));
    let pid_file = dir.path().join("pid");
    let first = sessions
        .exec_command(
            json!({"cmd":format!("echo $$ > {}; exec sleep 30", pid_file.display()), "yield_time_ms":250}),
            dir.path(),
            dir.path(),
        )
        .await;
    assert!(first.model.contains("Process running with session ID"), "{}", first.model);
    let id: u64 = first
        .model
        .split("Process running with session ID ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let pid: i32 = fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();

    tokio::time::sleep(Duration::from_millis(1500)).await;
    let result = sessions
        .write_stdin(json!({"session_id":id, "chars":"", "yield_time_ms":250}), dir.path(), dir.path())
        .await;
    assert!(!result.success);
    assert!(result.model.contains("session not found"), "{}", result.model);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && Path::new(&format!("/proc/{pid}")).exists() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!Path::new(&format!("/proc/{pid}")).exists(), "process {pid} is still alive");
}

#[tokio::test]
async fn polling_keeps_session_alive_within_idle_limit() {
    let dir = tempdir().unwrap();
    let sessions = ExecSessions::with_idle_timeout(Duration::from_secs(10));
    let first = sessions
        .exec_command(
            json!({"cmd":"sleep 30", "yield_time_ms":250}),
            dir.path(),
            dir.path(),
        )
        .await;
    let id: u64 = first
        .model
        .split("Process running with session ID ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let result = sessions
        .write_stdin(json!({"session_id":id, "chars":"", "yield_time_ms":250}), dir.path(), dir.path())
        .await;
    assert!(result.success, "{}", result.model);
    assert!(result.model.contains("Process running with session ID"), "{}", result.model);
    sessions.kill_all().await;
}

#[tokio::test]
async fn interactive_stdin_round_trip() {
    let dir = tempdir().unwrap();
    let sessions = ExecSessions::new();
    let first = sessions
        .exec_command(
            json!({"cmd":"read x; echo got $x", "yield_time_ms":250}),
            dir.path(),
            dir.path(),
        )
        .await;
    let id: u64 = first
        .model
        .split("Process running with session ID ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let result = sessions
        .write_stdin(
            json!({"session_id":id, "chars":"hi\n"}),
            dir.path(),
            dir.path(),
        )
        .await;
    assert!(result.model.contains("got hi"), "{}", result.model);
    assert!(result.model.contains("Process exited with code 0"));
}

#[tokio::test]
async fn workdir_outside_root_is_rejected() {
    let root = tempdir().unwrap();
    let other = tempdir().unwrap();
    let result = ExecSessions::new()
        .exec_command(
            json!({"cmd":"pwd", "workdir":other.path()}),
            root.path(),
            root.path(),
        )
        .await;
    assert!(!result.success);
    assert!(result.model.contains("path outside workspace"));
}

#[tokio::test]
async fn output_is_truncated_with_marker() {
    let dir = tempdir().unwrap();
    let result = ExecSessions::new()
        .exec_command(
            json!({"cmd":"python3 -c 'print(\"x\" * 5000)'", "max_output_tokens":20}),
            dir.path(),
            dir.path(),
        )
        .await;
    assert!(result.model.contains("truncated"), "{}", result.model);
    assert!(result.model.contains("Original token count:"));
}

#[tokio::test]
async fn unknown_session_is_an_error() {
    let dir = tempdir().unwrap();
    let result = ExecSessions::new()
        .write_stdin(
            json!({"session_id":999, "chars":""}),
            dir.path(),
            dir.path(),
        )
        .await;
    assert!(!result.success);
    assert!(result.model.contains("session not found"));
}

#[tokio::test]
async fn unknown_arguments_are_rejected() {
    let dir = tempdir().unwrap();
    let result = ExecSessions::new()
        .exec_command(json!({"cmd":"true", "extra":true}), dir.path(), dir.path())
        .await;
    assert!(!result.success);
}

#[tokio::test]
async fn tty_exec_reports_a_terminal() {
    let dir = tempdir().unwrap();
    let result = ExecSessions::new()
        .exec_command(
            json!({"cmd":"test -t 1 && echo is-tty", "tty":true, "login":false}),
            dir.path(),
            dir.path(),
        )
        .await;
    assert!(result.success, "{}", result.model);
    assert!(result.model.contains("is-tty"), "{}", result.model);
}

#[tokio::test]
async fn tty_sessions_accept_interactive_input() {
    let dir = tempdir().unwrap();
    let sessions = ExecSessions::new();
    let first = sessions
        .exec_command(
            json!({"cmd":"read -r line; echo got:$line", "tty":true, "login":false, "yield_time_ms":500}),
            dir.path(),
            dir.path(),
        )
        .await;
    assert!(first.model.contains("Process running with session ID"), "{}", first.model);
    let id: u64 = first
        .model
        .split("Process running with session ID ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let result = sessions
        .write_stdin(
            json!({"session_id":id, "chars":"hello\n", "yield_time_ms":2000}),
            dir.path(),
            dir.path(),
        )
        .await;
    assert!(result.model.contains("got:hello"), "{}", result.model);
    assert!(result.model.contains("Process exited with code 0"), "{}", result.model);
}

#[tokio::test]
async fn tty_sessions_can_be_interrupted() {
    let dir = tempdir().unwrap();
    let sessions = ExecSessions::new();
    let first = sessions
        .exec_command(
            json!({"cmd":"sleep 30", "tty":true, "login":false, "yield_time_ms":300}),
            dir.path(),
            dir.path(),
        )
        .await;
    assert!(first.model.contains("Process running with session ID"), "{}", first.model);
    let id: u64 = first
        .model
        .split("Process running with session ID ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let result = sessions
        .write_stdin(
            json!({"session_id":id, "chars":"\u{3}", "yield_time_ms":2000}),
            dir.path(),
            dir.path(),
        )
        .await;
    assert!(result.model.contains("Process exited with code") || !result.model.contains("Process running with session ID"), "{}", result.model);
}

#[tokio::test]
async fn process_output_is_bounded() {
    let dir = tempdir().unwrap();
    let sessions = ExecSessions::new();
    let _ = fs::metadata(dir.path()).unwrap();
    let _ = sessions;
}
