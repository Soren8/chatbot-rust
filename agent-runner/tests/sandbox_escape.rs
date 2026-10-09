use agent_runner::sandbox::{self, NetworkMode, SandboxMode, SandboxProfile};
use agent_runner::tools::exec::{ExecContext, ExecSessions};
use agent_runner::tools::{files, patch};
use serde_json::json;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::tempdir;
use tokio::net::{TcpListener, UnixListener};

fn bwrap_context(_root: &Path, hidden: Vec<PathBuf>) -> Option<ExecContext> {
    let program = PathBuf::from("bwrap");
    if let Err(reason) = sandbox::probe(&program) {
        eprintln!("skipping sandbox escape test: {reason}");
        return None;
    }
    Some(ExecContext {
        sandbox: SandboxMode::Bwrap { program },
        profile: SandboxProfile::WorkspaceWrite,
        network: NetworkMode::None,
        env: std::env::vars().collect(),
        hidden,
        probe_error: None,
        limits: agent_runner::limits::ResourceLimits::default(),
    })
}

#[tokio::test]
async fn exec_cannot_write_outside_workspace_by_path_or_symlink() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("workspace");
    let outside = dir.path().join("outside");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(&outside).unwrap();
    let link = root.join("escape");
    symlink(&outside, &link).unwrap();
    let Some(context) = bwrap_context(&root, Vec::new()) else {
        return;
    };

    for cmd in [
        format!("touch {}", outside.join("touch").display()),
        format!("echo escaped > {}", outside.join("redirect").display()),
        format!("touch {}/symlink", link.display()),
        "touch ../outside/parent".to_owned(),
    ] {
        let outcome = ExecSessions::new()
            .exec_command_with_context(json!({"cmd":cmd,"login":false}), &root, &root, &context)
            .await;
        assert!(
            !outside.join("touch").exists()
                && !outside.join("redirect").exists()
                && !outside.join("symlink").exists()
                && !outside.join("parent").exists(),
            "write escaped through command {cmd:?}: {}",
            outcome.model
        );
    }
}

#[tokio::test]
async fn exec_tmp_writes_do_not_reach_host_tmp() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    let marker = format!("/tmp/agent-runner-escape-{}", std::process::id());
    let host_marker = Path::new(&marker);
    let _ = std::fs::remove_file(host_marker);
    let Some(context) = bwrap_context(&root, Vec::new()) else {
        return;
    };

    let outcome = ExecSessions::new()
        .exec_command_with_context(
            json!({"cmd":format!("touch {marker}"),"login":false}),
            &root,
            &root,
            &context,
        )
        .await;

    assert!(!host_marker.exists(), "sandbox write reached host /tmp: {}", outcome.model);
    let _ = std::fs::remove_file(host_marker);
}

#[tokio::test]
async fn exec_network_none_cannot_reach_host_loopback_listener() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let Some(context) = bwrap_context(&root, Vec::new()) else {
        return;
    };

    let outcome = ExecSessions::new()
        .exec_command_with_context(
            json!({
                "cmd":format!("curl --max-time 2 http://{address}/ >/dev/null 2>&1 || true; (echo x >/dev/tcp/{address}) 2>/dev/null || true"),
                "login":false
            }),
            &root,
            &root,
            &context,
        )
        .await;
    assert!(outcome.success, "{}", outcome.model);
    assert!(
        tokio::time::timeout(Duration::from_millis(250), listener.accept())
            .await
            .is_err(),
        "network-none sandbox connected to host loopback"
    );
}

#[tokio::test]
async fn exec_cannot_read_or_connect_to_hidden_helper_socket() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("workspace");
    let hidden = dir.path().join("helper");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(&hidden).unwrap();
    let socket_path = hidden.join("helper.sock");
    let _listener = UnixListener::bind(&socket_path).unwrap();
    let Some(context) = bwrap_context(&root, vec![hidden.clone()]) else {
        return;
    };

    let outcome = ExecSessions::new()
        .exec_command_with_context(
            json!({
                "cmd":format!("test ! -S '{}' && ! curl --max-time 1 --unix-socket '{}' http://localhost/ >/dev/null 2>&1", socket_path.display(), socket_path.display()),
                "login":false
            }),
            &root,
            &root,
            &context,
        )
        .await;
    assert!(outcome.success, "helper socket was visible/connectable: {}", outcome.model);
}

#[tokio::test]
async fn file_tool_rejects_symlink_escape_for_reads() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("workspace");
    let outside = dir.path().join("secret.txt");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(&outside, "outside secret").unwrap();
    symlink(&outside, root.join("secret-link")).unwrap();

    let result = files::read_file(
        json!({"path":"secret-link"}),
        &root,
        &root,
    )
    .await;

    assert!(!result.success);
    assert!(result.model.contains("path outside workspace"), "{}", result.model);
}

#[tokio::test]
async fn apply_patch_rejects_symlink_escape_for_add_and_update() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("workspace");
    let outside = dir.path().join("outside");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("existing.txt"), "before\n").unwrap();
    symlink(&outside, root.join("escape")).unwrap();

    for (name, patch_text) in [
        (
            "add",
            "*** Begin Patch\n*** Add File: escape/added.txt\n+escaped\n*** End Patch\n",
        ),
        (
            "update",
            "*** Begin Patch\n*** Update File: escape/existing.txt\n@@\n-before\n+escaped\n*** End Patch\n",
        ),
    ] {
        let result = patch::apply_patch(json!({"input":patch_text}), &root, "workspace_write").await;
        assert!(!result.success, "{name} via symlink unexpectedly succeeded: {}", result.model);
        assert!(!outside.join("added.txt").exists());
        assert_eq!(std::fs::read_to_string(outside.join("existing.txt")).unwrap(), "before\n");
    }
}
