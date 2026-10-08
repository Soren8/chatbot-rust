#![cfg(unix)]

use agent_runner::limits::{CgroupLimiter, ResourceLimits};
use agent_runner::tools::exec::{ExecContext, ExecSessions};
use agent_runner::sandbox::{NetworkMode, SandboxMode, SandboxProfile};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use tempfile::tempdir;

fn context(limits: ResourceLimits) -> ExecContext {
    ExecContext {
        sandbox: SandboxMode::Disabled,
        profile: SandboxProfile::DangerFullAccess,
        network: NetworkMode::Full,
        env: std::env::vars().collect(),
        hidden: Vec::new(),
        probe_error: None,
        limits,
    }
}

#[tokio::test]
async fn fallback_rlimit_applies_to_pipe_and_pty_exec() {
    let dir = tempdir().unwrap();
    let limits = ResourceLimits { memory_bytes: 512 * 1024 * 1024, ..ResourceLimits::default() };
    let sessions = ExecSessions::new();
    for tty in [false, true] {
        let outcome = sessions.exec_command_with_context(
            json!({"cmd":"ulimit -d", "tty":tty, "login":false}),
            dir.path(), dir.path(), &context(limits.clone()),
        ).await;
        assert!(outcome.success, "{}", outcome.model);
        assert!(outcome.model.contains("524288"), "{}", outcome.model);
    }
}

#[test]
fn cgroup_detection_falls_back_without_delegated_controllers() {
    let root = tempdir().unwrap();
    let cgroup = root.path().join("delegated");
    fs::create_dir(&cgroup).unwrap();
    fs::write(cgroup.join("cgroup.controllers"), "cpu\n").unwrap();
    fs::write(cgroup.join("cgroup.procs"), "").unwrap();
    fs::write(cgroup.join("cgroup.subtree_control"), "").unwrap();
    let limiter = CgroupLimiter::detect(root.path(), "0::/delegated\n");
    assert_eq!(limiter.mode(), "rlimit");
}

#[test]
fn cgroup_detection_falls_back_for_regular_filesystem() {
    let root = tempdir().unwrap();
    let cgroup = root.path().join("delegated");
    fs::create_dir(&cgroup).unwrap();
    fs::write(cgroup.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
    fs::write(cgroup.join("cgroup.procs"), "").unwrap();
    fs::write(cgroup.join("cgroup.subtree_control"), "").unwrap();
    let limiter = CgroupLimiter::detect(root.path(), "0::/delegated\n");
    assert_eq!(limiter.mode(), "rlimit");
}

#[test]
fn cgroup_detection_falls_back_when_root_is_not_writable() {
    let root = tempdir().unwrap();
    let cgroup = root.path().join("delegated");
    fs::create_dir(&cgroup).unwrap();
    fs::write(cgroup.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
    fs::write(cgroup.join("cgroup.subtree_control"), "").unwrap();
    fs::set_permissions(&cgroup, fs::Permissions::from_mode(0o555)).unwrap();
    let limiter = CgroupLimiter::detect(root.path(), "0::/delegated\n");
    assert_eq!(limiter.mode(), "rlimit");
}
