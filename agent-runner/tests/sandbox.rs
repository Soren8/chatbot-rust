use agent_runner::sandbox::{
    self, Inherit, NetworkMode, SandboxMode, SandboxProfile, ShellEnvironmentPolicy,
};
use agent_runner::tools::exec::{ExecContext, ExecSessions};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use tempfile::tempdir;

#[test]
fn profile_and_network_parsing_fails_closed() {
    assert_eq!(
        SandboxProfile::parse("read_only").unwrap(),
        SandboxProfile::ReadOnly
    );
    assert_eq!(
        SandboxProfile::parse("workspace_write").unwrap(),
        SandboxProfile::WorkspaceWrite
    );
    assert!(SandboxProfile::parse("default").is_err());
    assert_eq!(NetworkMode::parse(&Value::Null).unwrap(), NetworkMode::None);
    assert_eq!(
        NetworkMode::parse(&json!({"mode":"full"})).unwrap(),
        NetworkMode::Full
    );
    assert_eq!(NetworkMode::parse(&json!({"mode":"proxy", "allow":["host", "*.example.com:443"]})).unwrap(), NetworkMode::Proxy { allow: vec!["host".into(), "*.example.com:443".into()] });
    assert!(NetworkMode::parse(&json!({"mode":"proxy", "allow":["https://bad/path"]})).is_err());
    assert!(NetworkMode::parse(&json!({"mode":"proxy"})).is_err());
}

#[test]
fn bwrap_workspace_bindings_and_network_flags() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("worktree");
    std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
    std::fs::write(root.join(".git/config"), "config").unwrap();
    std::fs::create_dir_all(root.join(".agents")).unwrap();
    let hidden = dir.path().join("state");
    std::fs::create_dir(&hidden).unwrap();
    let args = sandbox::bwrap_args(
        SandboxProfile::WorkspaceWrite,
        &NetworkMode::None,
        &root,
        std::slice::from_ref(&root),
        std::slice::from_ref(&hidden),
        None,
    );
    let args: Vec<_> = args
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    for path in [
        root.join(".git/hooks"),
        root.join(".git/config"),
        root.join(".agents"),
        hidden.clone(),
    ] {
        assert!(
            args.windows(3)
                .any(|window| window
                    == ["--ro-bind", path.to_str().unwrap(), path.to_str().unwrap()])
                || args
                    .windows(2)
                    .any(|window| window == ["--tmpfs", path.to_str().unwrap()])
        );
    }
    assert!(args.contains(&"--unshare-net".into()));
    let full = sandbox::bwrap_args(SandboxProfile::ReadOnly, &NetworkMode::Full, &root, &[], &[], None);
    assert!(!full.iter().any(|arg| arg == "--unshare-net"));

    let git_file = dir.path().join("git-file");
    std::fs::create_dir(&git_file).unwrap();
    std::fs::write(git_file.join(".git"), "gitdir: ../repo/.git/worktrees/name").unwrap();
    let args = sandbox::bwrap_args(
        SandboxProfile::WorkspaceWrite,
        &NetworkMode::Full,
        &git_file,
        std::slice::from_ref(&git_file),
        &[],
        None,
    );
    assert!(!args
        .iter()
        .any(|arg| arg.to_string_lossy().contains(".git/config")));

    let proxy_dir = dir.path().join("proxy");
    std::fs::create_dir(&proxy_dir).unwrap();
    let proxy = sandbox::bwrap_args(
        SandboxProfile::ReadOnly,
        &NetworkMode::Proxy { allow: vec!["allowed.example".into()] },
        &root,
        &[],
        &[],
        Some(&proxy_dir),
    );
    let proxy: Vec<_> = proxy.iter().map(|arg| arg.to_string_lossy().into_owned()).collect();
    assert!(proxy.contains(&"--unshare-net".into()));
    assert!(proxy.windows(3).any(|window| window == ["--ro-bind", proxy_dir.to_str().unwrap(), proxy_dir.to_str().unwrap()]));
}

#[test]
fn environment_policy_filters_and_sets_markers() {
    let base = vec![
        ("HOME".into(), "/home/test".into()),
        ("PATH".into(), "/bin".into()),
        ("LC_MESSAGES".into(), "C".into()),
        ("OTHER".into(), "value".into()),
        ("GITHUB_TOKEN".into(), "secret".into()),
        ("AWS_SECRET_ACCESS_KEY".into(), "secret".into()),
        ("api_key".into(), "secret".into()),
        ("KEEP_TOKEN".into(), "kept".into()),
    ];
    let mut policy = ShellEnvironmentPolicy::default();
    let built = sandbox::build_env(
        &policy,
        base.clone().into_iter(),
        "workspace_write",
        "thread",
    );
    assert!(built.contains_key("HOME") && built.contains_key("LC_MESSAGES"));
    assert!(
        !built.contains_key("GITHUB_TOKEN")
            && !built.contains_key("AWS_SECRET_ACCESS_KEY")
            && !built.contains_key("api_key")
    );
    policy.ignore_default_excludes = true;
    policy.inherit = Inherit::All;
    policy.exclude = vec!["OTHER".into()];
    policy.set.insert("OWN".into(), "yes".into());
    policy.include_only = vec![
        "*TOKEN*".into(),
        "OWN".into(),
        "AGENT_*".into(),
        "GIT_*".into(),
    ];
    let built = sandbox::build_env(&policy, base.into_iter(), "read_only", "thread-2");
    assert!(built.contains_key("GITHUB_TOKEN") && !built.contains_key("OTHER"));
    assert_eq!(
        built.get("AGENT_SANDBOX").map(String::as_str),
        Some("read_only")
    );
    assert_eq!(
        built.get("AGENT_THREAD_ID").map(String::as_str),
        Some("thread-2")
    );
    assert_eq!(
        built.get("GIT_TERMINAL_PROMPT").map(String::as_str),
        Some("0")
    );
    policy.inherit = Inherit::None;
}

#[tokio::test]
async fn unavailable_bwrap_never_spawns_command() {
    let dir = tempdir().unwrap();
    let marker = dir.path().join("executed");
    let outcome = ExecSessions::new()
        .exec_command_with_context(
            json!({"cmd": format!("touch {}", marker.display())}),
            dir.path(),
            dir.path(),
            &ExecContext {
                sandbox: SandboxMode::Bwrap {
                    program: PathBuf::from("/nonexistent/bwrap"),
                },
                profile: SandboxProfile::WorkspaceWrite,
                network: NetworkMode::None,
                env: BTreeMap::new(),
                hidden: Vec::new(),
                probe_error: Some("bwrap isn't available".into()),
                limits: agent_runner::limits::ResourceLimits::default(),
            },
        )
        .await;
    assert!(!outcome.success);
    assert!(outcome.model.starts_with("sandbox_unavailable"));
    assert!(!marker.exists());
}

#[tokio::test]
async fn disabled_mode_uses_only_supplied_environment() {
    let dir = tempdir().unwrap();
    let outcome = ExecSessions::new()
        .exec_command_with_context(
            json!({"cmd":"printf '%s|%s' \"$AGENT_SANDBOX\" \"${CHATBOT_TEST_SECRET_TOKEN-unset}\""}),
            dir.path(),
            dir.path(),
            &ExecContext {
                sandbox: SandboxMode::Disabled,
                profile: SandboxProfile::ReadOnly,
                network: NetworkMode::None,
                env: BTreeMap::from([("AGENT_SANDBOX".into(), "read_only".into())]),
                hidden: Vec::new(),
                probe_error: None,
                limits: agent_runner::limits::ResourceLimits::default(),
            },
        )
        .await;
    assert!(outcome.success, "{}", outcome.model);
    assert!(outcome.model.contains("read_only|unset"));
}

#[tokio::test]
async fn proxy_mode_sets_live_proxy_environment_and_blocks_disallowed_hosts() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tempdir().unwrap();
    let sessions = ExecSessions::new();
    let outcome = sessions
        .exec_command_with_context(
            json!({"cmd":"printf '%s|%s|%s|%s|%s|%s' \"$HTTP_PROXY\" \"$HTTPS_PROXY\" \"$http_proxy\" \"$https_proxy\" \"$ALL_PROXY\" \"$NO_PROXY\"", "login":false}),
            dir.path(),
            dir.path(),
            &ExecContext {
                sandbox: SandboxMode::Disabled,
                profile: SandboxProfile::ReadOnly,
                network: NetworkMode::Proxy { allow: vec!["allowed.example".into()] },
                env: BTreeMap::new(),
                hidden: Vec::new(),
                probe_error: None,
                limits: agent_runner::limits::ResourceLimits::default(),
            },
        )
        .await;
    assert!(outcome.success, "{}", outcome.model);
    let output = outcome.model.split("Output:\n").nth(1).unwrap().trim();
    let values: Vec<_> = output.split('|').collect();
    assert_eq!(values.len(), 6, "{output}");
    for value in &values[..5] {
        assert_eq!(*value, values[0]);
    }
    assert_eq!(values[5], "");
    let proxy = values[0].strip_prefix("http://").unwrap();
    let mut stream = tokio::net::TcpStream::connect(proxy).await.unwrap();
    stream.write_all(b"CONNECT forbidden.example:443 HTTP/1.1\r\nHost: forbidden.example:443\r\n\r\n").await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 403 Forbidden"), "{}", String::from_utf8_lossy(&response));
}

#[test]
fn seccomp_program_compiles_for_current_architecture() {
    let program = sandbox::seccomp_program().unwrap();
    assert!(!program.is_empty());
}

#[tokio::test]
async fn bwrap_seccomp_denies_unshare_but_allows_true() {
    let program = PathBuf::from("bwrap");
    if let Err(reason) = sandbox::probe(&program) {
        eprintln!("skipping bwrap seccomp test: {reason}");
        return;
    }
    let dir = tempdir().unwrap();
    let context = ExecContext {
        sandbox: SandboxMode::Bwrap { program },
        profile: SandboxProfile::ReadOnly,
        network: NetworkMode::None,
        env: std::env::vars().collect(),
        hidden: Vec::new(),
        probe_error: None,
        limits: agent_runner::limits::ResourceLimits::default(),
    };
    let allowed = ExecSessions::new()
        .exec_command_with_context(json!({"cmd":"true"}), dir.path(), dir.path(), &context)
        .await;
    assert!(allowed.success, "{}", allowed.model);

    let denied = ExecSessions::new()
        .exec_command_with_context(json!({"cmd":"unshare -U true"}), dir.path(), dir.path(), &context)
        .await;
    assert!(!denied.success, "{}", denied.model);
    assert!(denied.model.contains("Operation not permitted"), "{}", denied.model);
}

#[tokio::test]
async fn bwrap_proxy_network_is_restricted_to_egress_proxy() {
    let program = PathBuf::from("bwrap");
    if let Err(reason) = sandbox::probe(&program) {
        eprintln!("skipping bwrap proxy network test: {reason}");
        return;
    }
    let dir = tempdir().unwrap();
    let sessions = ExecSessions::with_proxy_forwarder(PathBuf::from(env!("CARGO_BIN_EXE_agent-runner")));
    let outcome = sessions.exec_command_with_context(
        json!({"cmd":"set -e; exec 3<>/dev/tcp/127.0.0.1/18765; printf 'CONNECT forbidden.example:443 HTTP/1.1\\r\\nHost: forbidden.example:443\\r\\n\\r\\n' >&3; IFS= read -r response <&3; response=${response%$'\\r'}; test \"$response\" = \"HTTP/1.1 403 Forbidden\"; exec 3>&-; if (exec 4<>/dev/tcp/1.1.1.1/80) 2>/dev/null; then exit 1; fi; echo PROXY_OK", "login":false}),
        dir.path(),
        dir.path(),
        &ExecContext {
            sandbox: SandboxMode::Bwrap { program },
            profile: SandboxProfile::ReadOnly,
            network: NetworkMode::Proxy { allow: vec!["allowed.example".into()] },
            env: std::env::vars().collect(),
            hidden: Vec::new(),
            probe_error: None,
            limits: agent_runner::limits::ResourceLimits::default(),
        },
    ).await;
    assert!(outcome.success, "{}", outcome.model);
    assert!(outcome.model.contains("PROXY_OK"), "command did not run: {}", outcome.model);
}

#[tokio::test]
async fn bwrap_execution_when_probe_available() {
    let program = PathBuf::from("bwrap");
    if let Err(reason) = sandbox::probe(&program) {
        eprintln!("skipping bwrap execution test: {reason}");
        return;
    }
    let dir = tempdir().unwrap();
    let outcome = ExecSessions::new()
        .exec_command_with_context(
            json!({"cmd":"printf sandbox"}),
            dir.path(),
            dir.path(),
            &ExecContext {
                sandbox: SandboxMode::Bwrap { program },
                profile: SandboxProfile::ReadOnly,
                network: NetworkMode::None,
                env: std::env::vars().collect(),
                hidden: Vec::new(),
                probe_error: None,
                limits: agent_runner::limits::ResourceLimits::default(),
            },
        )
        .await;
    assert!(outcome.success, "{}", outcome.model);
    assert!(outcome.model.contains("sandbox"));
}
