use std::{fs, path::Path, process::Command as StdCommand, time::Duration};

use agent_runner::git::{
    changed_paths, clone, credential_config, diff, fetch, prune_snapshots, push, restore, snapshot,
    worktree_add,
};
use tempfile::TempDir;

fn git(repo: &Path, args: &[&str]) -> String {
    let output = StdCommand::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {:?}: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn init_repo() -> TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    git(dir.path(), &["init", "-q"]);
    git(dir.path(), &["config", "user.name", "Test User"]);
    git(dir.path(), &["config", "user.email", "test@example.com"]);
    dir
}

fn commit_all(repo: &Path, message: &str) {
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-q", "-m", message]);
}

#[tokio::test]
async fn snapshot_preserves_user_git_state_and_captures_changes() {
    let repo = init_repo();
    fs::write(repo.path().join("tracked.txt"), "original\n").unwrap();
    commit_all(repo.path(), "initial");
    fs::write(repo.path().join("tracked.txt"), "modified\n").unwrap();
    fs::write(repo.path().join("new.txt"), "new\n").unwrap();
    fs::write(repo.path().join("staged.txt"), "staged\n").unwrap();
    git(repo.path(), &["add", "staged.txt"]);
    let status_before = git(repo.path(), &["status", "--porcelain"]);
    let staged_before = git(repo.path(), &["diff", "--cached", "--name-only"]);
    let head_before = git(repo.path(), &["rev-parse", "HEAD"]);

    let result = snapshot(repo.path(), "refs/agent/snapshots/test", "snapshot")
        .await
        .unwrap();

    assert_eq!(git(repo.path(), &["status", "--porcelain"]), status_before);
    assert_eq!(
        git(repo.path(), &["diff", "--cached", "--name-only"]),
        staged_before
    );
    assert_eq!(git(repo.path(), &["rev-parse", "HEAD"]), head_before);
    assert_eq!(
        git(repo.path(), &["rev-parse", "refs/agent/snapshots/test"]),
        result.commit
    );
    let names = git(
        repo.path(),
        &["ls-tree", "-r", "--name-only", &result.commit],
    );
    assert!(names.lines().any(|name| name == "tracked.txt"));
    assert!(names.lines().any(|name| name == "new.txt"));
    assert!(names.lines().any(|name| name == "staged.txt"));
}

#[tokio::test]
async fn snapshot_ignores_ignored_files_and_excludes_oversized_untracked_files() {
    let repo = init_repo();
    fs::write(repo.path().join(".gitignore"), "ignored.txt\nlarge.bin\n").unwrap();
    fs::write(repo.path().join("tracked.txt"), "tracked\n").unwrap();
    commit_all(repo.path(), "initial");
    fs::write(repo.path().join("ignored.txt"), "ignored\n").unwrap();
    fs::write(repo.path().join("large.bin"), vec![1; 10 * 1024 * 1024 + 1]).unwrap();
    // Temporarily unignore the large path so Git reports it as untracked.
    fs::write(repo.path().join(".gitignore"), "ignored.txt\n").unwrap();

    let result = snapshot(repo.path(), "refs/agent/snapshots/size", "snapshot")
        .await
        .unwrap();

    assert_eq!(result.not_restorable, vec!["large.bin"]);
    let names = git(
        repo.path(),
        &["ls-tree", "-r", "--name-only", &result.commit],
    );
    assert!(!names.lines().any(|name| name == "large.bin"));
    assert!(!names.lines().any(|name| name == "ignored.txt"));
}

#[tokio::test]
async fn restore_reverts_additions_modifications_and_deletions_but_keeps_selected_path() {
    let repo = init_repo();
    fs::write(repo.path().join("modified.txt"), "before\n").unwrap();
    fs::write(repo.path().join("deleted.txt"), "restore me\n").unwrap();
    fs::write(repo.path().join("kept.txt"), "keep before\n").unwrap();
    commit_all(repo.path(), "initial");
    let baseline = snapshot(repo.path(), "refs/agent/snapshots/restore", "snapshot")
        .await
        .unwrap();

    fs::write(repo.path().join("modified.txt"), "after\n").unwrap();
    fs::write(repo.path().join("new.txt"), "new\n").unwrap();
    fs::remove_file(repo.path().join("deleted.txt")).unwrap();
    fs::write(repo.path().join("kept.txt"), "keep after\n").unwrap();
    let head = git(repo.path(), &["rev-parse", "HEAD"]);
    let index = git(repo.path(), &["diff", "--cached", "--name-only"]);

    let report = restore(repo.path(), &baseline.commit, &["kept.txt".into()])
        .await
        .unwrap();

    assert_eq!(
        fs::read_to_string(repo.path().join("modified.txt")).unwrap(),
        "before\n"
    );
    assert_eq!(
        fs::read_to_string(repo.path().join("deleted.txt")).unwrap(),
        "restore me\n"
    );
    assert!(!repo.path().join("new.txt").exists());
    assert_eq!(
        fs::read_to_string(repo.path().join("kept.txt")).unwrap(),
        "keep after\n"
    );
    assert!(report.restored.contains(&"modified.txt".into()));
    assert!(report.restored.contains(&"deleted.txt".into()));
    assert!(report.deleted.contains(&"new.txt".into()));
    assert_eq!(report.skipped, vec!["kept.txt"]);
    assert_eq!(git(repo.path(), &["rev-parse", "HEAD"]), head);
    assert_eq!(
        git(repo.path(), &["diff", "--cached", "--name-only"]),
        index
    );
}

#[tokio::test]
async fn snapshot_supports_repository_without_head() {
    let repo = init_repo();
    fs::write(repo.path().join("first.txt"), "first\n").unwrap();
    let result = snapshot(repo.path(), "refs/agent/snapshots/root", "root snapshot")
        .await
        .unwrap();
    assert_eq!(
        git(repo.path(), &["rev-parse", "refs/agent/snapshots/root"]),
        result.commit
    );
    assert!(git(
        repo.path(),
        &["ls-tree", "-r", "--name-only", &result.commit]
    )
    .contains("first.txt"));
}

#[tokio::test]
async fn diff_changed_paths_and_pruning_work() {
    let repo = init_repo();
    fs::write(repo.path().join("file.txt"), "one\n").unwrap();
    commit_all(repo.path(), "initial");
    let first = snapshot(repo.path(), "refs/agent/snapshots/prune/one", "first")
        .await
        .unwrap();
    fs::write(repo.path().join("file.txt"), "two\n").unwrap();
    let paths = changed_paths(repo.path(), &first.commit).await.unwrap();
    assert_eq!(paths, vec!["file.txt"]);
    let second = snapshot(repo.path(), "refs/agent/snapshots/prune/two", "second")
        .await
        .unwrap();
    assert!(diff(repo.path(), &first.commit, &second.commit)
        .await
        .unwrap()
        .contains("two"));
    let third = snapshot(repo.path(), "refs/agent/snapshots/prune/three", "third")
        .await
        .unwrap();
    let deleted = prune_snapshots(
        repo.path(),
        "refs/agent/snapshots/prune",
        2,
        Duration::from_secs(3600),
    )
    .await
    .unwrap();
    assert_eq!(deleted, vec!["refs/agent/snapshots/prune/one"]);
    assert!(git(
        repo.path(),
        &["rev-parse", "refs/agent/snapshots/prune/two"]
    )
    .contains(&second.commit));
    assert!(git(
        repo.path(),
        &["rev-parse", "refs/agent/snapshots/prune/three"]
    )
    .contains(&third.commit));
}

#[tokio::test]
async fn worktree_add_creates_isolated_branches_from_remote_base() {
    let bare = tempfile::tempdir().unwrap();
    let output = StdCommand::new("git")
        .arg("init")
        .arg("--bare")
        .arg("-q")
        .arg(bare.path())
        .output()
        .unwrap();
    assert!(output.status.success());
    let source = init_repo();
    fs::write(source.path().join("file.txt"), "base\n").unwrap();
    commit_all(source.path(), "base");
    git(source.path(), &["branch", "-M", "main"]);
    git(
        source.path(),
        &["remote", "add", "origin", bare.path().to_str().unwrap()],
    );
    git(source.path(), &["push", "-u", "origin", "main"]);
    let clone_root = tempfile::tempdir().unwrap();
    let repo = clone_root.path().join("clone");
    clone(bare.path().to_str().unwrap(), &repo, Some("main"), "", None)
        .await
        .unwrap();
    let worktrees = clone_root.path().join("worktrees");
    let first = worktrees.join("first");
    let second = worktrees.join("second");

    worktree_add(&repo, &first, "agent/first", "origin/main")
        .await
        .unwrap();
    worktree_add(&repo, &second, "agent/second", "origin/main")
        .await
        .unwrap();

    assert!(first.is_dir());
    assert!(second.is_dir());
    assert_eq!(git(&first, &["branch", "--show-current"]), "agent/first");
    assert_eq!(git(&second, &["branch", "--show-current"]), "agent/second");
    git(&first, &["config", "user.name", "Test User"]);
    git(&first, &["config", "user.email", "test@example.com"]);
    fs::write(first.join("only-first.txt"), "first\n").unwrap();
    commit_all(&first, "first-only");
    assert!(!second.join("only-first.txt").exists());
    assert!(worktree_add(&repo, &worktrees.join("invalid"), "-x", "origin/main")
        .await
        .is_err());
}

#[tokio::test]
async fn ssh_clone_fetch_push_use_per_operation_credentials_and_pinned_host() {
    use std::os::unix::fs::PermissionsExt;
    use agent_runner::git::{clone_with_ssh, fetch_with_ssh, push_with_ssh, SshCredential};

    let bare = tempfile::tempdir().unwrap();
    let output = StdCommand::new("git").args(["init", "--bare", "-q"]).arg(bare.path()).output().unwrap();
    assert!(output.status.success());
    let source = init_repo();
    fs::write(source.path().join("file.txt"), "base\n").unwrap();
    commit_all(source.path(), "base");
    git(source.path(), &["branch", "-M", "main"]);
    git(source.path(), &["remote", "add", "origin", bare.path().to_str().unwrap()]);
    git(source.path(), &["push", "-u", "origin", "main"]);

    let bin = tempfile::tempdir().unwrap();
    let ssh = bin.path().join("ssh");
    fs::write(
        &ssh,
        format!(
            "#!/bin/sh\ncase \"$*\" in *git-receive-pack*) exec git-receive-pack '{}' ;; *) exec git-upload-pack '{}' ;; esac\n",
            bare.path().display(),
            bare.path().display()
        ),
    )
    .unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    let old_path = std::env::var("PATH").unwrap_or_default();
    let _path = format!("{}:{old_path}", bin.path().display());
    let clone_root = tempfile::tempdir().unwrap();
    let dest = clone_root.path().join("clone");
    let credential = SshCredential {
        private_key: "synthetic-key",
        known_hosts: "example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePinnedKey",
    };
    let git_ssh = std::env::var_os("GIT_SSH_COMMAND");
    std::env::set_var("PATH", &_path);
    clone_with_ssh("git@example.test:owner/repo.git", &dest, Some("main"), "", None, Some(credential))
        .await
        .unwrap();
    assert_eq!(fs::read_to_string(dest.join("file.txt")).unwrap(), "base\n");
    let worktree = dest.clone();
    fs::write(worktree.join("file.txt"), "pushed\n").unwrap();
    git(&worktree, &["config", "user.name", "Test User"]);
    git(&worktree, &["config", "user.email", "test@example.com"]);
    commit_all(&worktree, "pushed");
    fetch_with_ssh(&worktree, None, Some(credential)).await.unwrap();
    push_with_ssh(&worktree, "agent/ssh", false, None, Some(credential)).await.unwrap();
    assert_eq!(git(bare.path(), &["rev-parse", "refs/heads/agent/ssh"]), git(&worktree, &["rev-parse", "HEAD"]));
    if let Some(value) = git_ssh {
        std::env::set_var("GIT_SSH_COMMAND", value);
    } else {
        std::env::remove_var("GIT_SSH_COMMAND");
    }
    std::env::set_var("PATH", old_path);
}

#[tokio::test]
async fn ssh_host_mismatch_fails_before_git_creates_destination() {
    use agent_runner::git::{clone_with_ssh, SshCredential};
    let root = tempfile::tempdir().unwrap();
    let dest = root.path().join("clone");
    let credential = SshCredential {
        private_key: "synthetic-key",
        known_hosts: "other.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePinnedKey",
    };
    assert!(clone_with_ssh("git@example.test:owner/repo.git", &dest, None, "", None, Some(credential)).await.is_err());
    assert!(!dest.exists());
}

#[tokio::test]
async fn clone_fetch_and_push_work_with_local_bare_remote() {
    let bare = tempfile::tempdir().unwrap();
    let output = StdCommand::new("git")
        .arg("init")
        .arg("--bare")
        .arg("-q")
        .arg(bare.path())
        .output()
        .unwrap();
    assert!(output.status.success());
    let source = init_repo();
    fs::write(source.path().join("file.txt"), "base\n").unwrap();
    commit_all(source.path(), "base");
    git(
        source.path(),
        &["remote", "add", "origin", bare.path().to_str().unwrap()],
    );
    git(source.path(), &["push", "-u", "origin", "HEAD"]);
    let clone_dir = tempfile::tempdir().unwrap();
    let dest = clone_dir.path().join("clone");
    clone(bare.path().to_str().unwrap(), &dest, None, "", None)
        .await
        .unwrap();
    fetch(&dest, None).await.unwrap();
    fs::write(dest.join("file.txt"), "pushed\n").unwrap();
    git(&dest, &["config", "user.name", "Test User"]);
    git(&dest, &["config", "user.email", "test@example.com"]);
    commit_all(&dest, "pushed");
    push(&dest, "agent/test", false, None).await.unwrap();
    assert_eq!(
        git(bare.path(), &["rev-parse", "refs/heads/agent/test"]),
        git(&dest, &["rev-parse", "HEAD"])
    );
}

#[test]
fn credential_config_scopes_helper_and_keeps_token_out_of_args() {
    let (args, envs) = credential_config("https://github.com/org/repo.git", Some("secret-token"));
    assert!(!args.join(" ").contains("secret-token"));
    assert!(args
        .iter()
        .any(|arg| arg.contains("credential.https://github.com.helper")));
    assert_eq!(
        envs,
        vec![("AGENT_GIT_TOKEN".into(), "secret-token".into())]
    );
    assert_eq!(
        credential_config("https://github.com/org/repo.git", None),
        (vec![], vec![])
    );
}

#[tokio::test]
async fn push_rejects_invalid_branch_name() {
    let repo = init_repo();
    assert!(push(repo.path(), "--upload-pack=x", false, None)
        .await
        .is_err());
}
