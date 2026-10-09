use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use thiserror::Error;
use tokio::process::Command;

const MAX_STDERR: usize = 8 * 1024;
const MAX_UNTRACKED_BYTES: u64 = 10 * 1024 * 1024;
static TEMP_INDEX_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum GitError {
    #[error("git I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("git command failed ({args}, status {status:?}): {stderr}")]
    Command {
        args: String,
        status: Option<i32>,
        stderr: String,
    },
    #[error("invalid git output: {0}")]
    InvalidOutput(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub commit: String,
    pub not_restorable: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    pub restored: Vec<String>,
    pub deleted: Vec<String>,
    pub skipped: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SshCredential<'a> {
    pub private_key: &'a str,
    pub known_hosts: &'a str,
}

struct SshTempDir(PathBuf);

impl Drop for SshTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct SshConfig {
    command: String,
    _temp: SshTempDir,
}

fn ssh_url_host_port(url: &str) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = url.strip_prefix("ssh://") {
        let authority = rest.split(['/', '?', '#']).next()?;
        let authority = authority.rsplit('@').next()?;
        let (host, port) = authority.rsplit_once(':').unwrap_or((authority, "22"));
        (host, port.parse::<u16>().ok()?)
    } else {
        if url.contains("://") {
            return None;
        }
        let (authority, _) = url.split_once(':')?;
        (authority.rsplit('@').next()?, 22)
    };
    if port == 0 || host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

fn ssh_url_host(url: &str) -> Option<String> {
    ssh_url_host_port(url).map(|(host, _)| host)
}

fn ssh_config(url: &str, private_key: &str, known_hosts: &str) -> Result<SshConfig, GitError> {
    let (host, port) = ssh_url_host_port(url)
        .ok_or_else(|| GitError::InvalidOutput("invalid or unsupported SSH remote".into()))?;
    let pinned = known_hosts.lines().any(|line| {
        let mut fields = line.split_whitespace();
        let Some(hosts) = fields.next() else { return false };
        let Some(key_type) = fields.next() else { return false };
        let Some(key) = fields.next() else { return false };
        !key_type.is_empty()
            && !key.is_empty()
            && hosts.split(',').any(|entry| {
                if port == 22 {
                    entry.eq_ignore_ascii_case(&host)
                        || entry.eq_ignore_ascii_case(&format!("[{host}]:22"))
                } else {
                    entry.eq_ignore_ascii_case(&format!("[{host}]:{port}"))
                }
            })
    });
    if !pinned || private_key.trim().is_empty() {
        return Err(GitError::InvalidOutput(
            "SSH credential does not pin the remote host".into(),
        ));
    }
    let mut temp_path = std::env::temp_dir();
    let id = TEMP_INDEX_ID.fetch_add(1, Ordering::Relaxed);
    temp_path.push(format!("agent-git-ssh-{}-{id}", std::process::id()));
    let mut temp_builder = fs::DirBuilder::new();
    temp_builder.mode(0o700);
    temp_builder.create(&temp_path)?;
    let temp = SshTempDir(temp_path);
    let key_path = temp.0.join("id_key");
    let known_hosts_path = temp.0.join("known_hosts");
    let mut key_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key_path)?;
    use std::io::Write;
    key_file.write_all(private_key.as_bytes())?;
    key_file.write_all(b"\n")?;
    fs::write(&known_hosts_path, known_hosts)?;
    let command = format!(
        "ssh -i '{}' -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile='{}'",
        key_path.display().to_string().replace('\'', "'\\''"),
        known_hosts_path.display().to_string().replace('\'', "'\\''"),
    );
    Ok(SshConfig {
        command,
        _temp: temp,
    })
}

fn ssh_env(url: &str, credential: Option<SshCredential<'_>>) -> Result<(Vec<(String, String)>, Option<SshConfig>), GitError> {
    let Some(credential) = credential else {
        if ssh_url_host(url).is_some() {
            return Err(GitError::InvalidOutput("SSH remote requires a pinned credential".into()));
        }
        return Ok((Vec::new(), None));
    };
    let config = ssh_config(url, credential.private_key, credential.known_hosts)?;
    Ok((vec![("GIT_SSH_COMMAND".into(), config.command.clone())], Some(config)))
}

pub fn credential_config(url: &str, token: Option<&str>) -> (Vec<String>, Vec<(String, String)>) {
    let Some(token) = token else {
        return (Vec::new(), Vec::new());
    };
    let Some(host) = url_host(url) else {
        return (Vec::new(), Vec::new());
    };
    (
        vec![
            "-c".into(),
            "credential.helper=".into(),
            "-c".into(),
            format!(
                "credential.https://{host}.helper=!f() {{ echo username=x-access-token; echo \"password=$AGENT_GIT_TOKEN\"; }}; f"
            ),
        ],
        vec![("AGENT_GIT_TOKEN".into(), token.into())],
    )
}

fn url_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    let host = authority.split(':').next()?.to_ascii_lowercase();
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(host)
}

fn command(worktree: &Path, args: &[String], index: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(worktree).args(args);
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(std::process::Stdio::null());
    if let Some(index) = index {
        cmd.env("GIT_INDEX_FILE", index);
    }
    cmd
}

fn safe_arg(arg: &str) -> String {
    if let Some((scheme, rest)) = arg.split_once("://") {
        if let Some((authority, suffix)) = rest.split_once('@') {
            if authority.contains(':') {
                return format!("{scheme}://[redacted]@{suffix}");
            }
        }
    }
    arg.to_owned()
}

fn display_args(args: &[String]) -> String {
    args.iter()
        .map(|arg| safe_arg(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn stderr_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_STDERR)]).into_owned()
}

async fn finish(
    worktree: &Path,
    args: &[String],
    index: Option<&Path>,
    envs: &[(String, String)],
) -> Result<std::process::Output, GitError> {
    let mut cmd = command(worktree, args, index);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let output = cmd.output().await?;
    if !output.status.success() {
        return Err(GitError::Command {
            args: display_args(args),
            status: output.status.code(),
            stderr: stderr_text(&output.stderr),
        });
    }
    Ok(output)
}

async fn run(worktree: &Path, args: &[String], index: Option<&Path>) -> Result<Vec<u8>, GitError> {
    let output = finish(worktree, args, index, &[]).await?;
    Ok(output.stdout)
}

async fn run_with_env(
    worktree: &Path,
    args: &[String],
    index: Option<&Path>,
    envs: &[(String, String)],
) -> Result<Vec<u8>, GitError> {
    let output = finish(worktree, args, index, envs).await?;
    Ok(output.stdout)
}

async fn run_git_configured(
    worktree: &Path,
    args: &[String],
    creds: &[String],
    envs: &[(String, String)],
) -> Result<Vec<u8>, GitError> {
    let mut full_args = creds.to_vec();
    full_args.extend_from_slice(args);
    run_with_env(worktree, &full_args, None, envs).await
}

async fn git_dir(worktree: &Path) -> Result<PathBuf, GitError> {
    let out = run(worktree, &["rev-parse".into(), "--git-dir".into()], None).await?;
    let path = PathBuf::from(String::from_utf8_lossy(&out).trim());
    Ok(if path.is_absolute() {
        path
    } else {
        worktree.join(path)
    })
}

fn temp_index_path(git_dir: &Path) -> PathBuf {
    let id = TEMP_INDEX_ID.fetch_add(1, Ordering::Relaxed);
    git_dir.join(format!("agent-tmp-index-{}-{id}", std::process::id()))
}

async fn has_head(worktree: &Path) -> bool {
    run(
        worktree,
        &["rev-parse".into(), "--verify".into(), "HEAD".into()],
        None,
    )
    .await
    .is_ok()
}

async fn working_tree_tree(worktree: &Path) -> Result<(String, Vec<String>), GitError> {
    let index = temp_index_path(&git_dir(worktree).await?);
    let result = async {
        if has_head(worktree).await {
            run(worktree, &["read-tree".into(), "HEAD".into()], Some(&index)).await?;
        }
        run(worktree, &["add".into(), "-A".into()], Some(&index)).await?;

        let untracked = run(
            worktree,
            &[
                "ls-files".into(),
                "--others".into(),
                "--exclude-standard".into(),
                "-z".into(),
            ],
            None,
        )
        .await?;
        let mut not_restorable = Vec::new();
        for raw_path in untracked
            .split(|byte| *byte == 0)
            .filter(|path| !path.is_empty())
        {
            let path = String::from_utf8_lossy(raw_path).into_owned();
            let metadata = match fs::metadata(worktree.join(&path)) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(GitError::Io(error)),
            };
            if metadata.len() > MAX_UNTRACKED_BYTES {
                run(
                    worktree,
                    &[
                        "rm".into(),
                        "--cached".into(),
                        "--ignore-unmatch".into(),
                        "--".into(),
                        path.clone(),
                    ],
                    Some(&index),
                )
                .await?;
                not_restorable.push(path);
            }
        }
        not_restorable.sort();
        let tree = run(worktree, &["write-tree".into()], Some(&index)).await?;
        let tree = String::from_utf8_lossy(&tree).trim().to_owned();
        Ok((tree, not_restorable))
    }
    .await;
    let _ = fs::remove_file(&index);
    result
}

pub async fn snapshot(
    worktree: &Path,
    ref_name: &str,
    message: &str,
) -> Result<Snapshot, GitError> {
    let (tree, not_restorable) = working_tree_tree(worktree).await?;
    let head_exists = has_head(worktree).await;
    let mut args = vec![
        "-c".into(),
        "user.name=agent".into(),
        "-c".into(),
        "user.email=agent@localhost".into(),
        "commit-tree".into(),
        tree,
    ];
    if head_exists {
        args.push("-p".into());
        args.push("HEAD".into());
    }
    args.push("-m".into());
    args.push(message.into());
    let commit = String::from_utf8_lossy(&run(worktree, &args, None).await?)
        .trim()
        .to_owned();
    run(
        worktree,
        &["update-ref".into(), ref_name.into(), commit.clone()],
        None,
    )
    .await?;
    Ok(Snapshot {
        commit,
        not_restorable,
    })
}

async fn tree_paths(
    worktree: &Path,
    commit: &str,
) -> Result<std::collections::HashMap<String, (String, String)>, GitError> {
    let output = run(
        worktree,
        &[
            "ls-tree".into(),
            "-r".into(),
            "-z".into(),
            "--full-tree".into(),
            commit.into(),
        ],
        None,
    )
    .await?;
    let mut entries = std::collections::HashMap::new();
    for entry in output
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let Some(tab) = entry.iter().position(|byte| *byte == b'\t') else {
            return Err(GitError::InvalidOutput("malformed ls-tree entry".into()));
        };
        let metadata = String::from_utf8_lossy(&entry[..tab]);
        let fields: Vec<_> = metadata.split_whitespace().collect();
        if fields.len() != 3 {
            return Err(GitError::InvalidOutput("malformed ls-tree metadata".into()));
        }
        entries.insert(
            String::from_utf8_lossy(&entry[tab + 1..]).into_owned(),
            (fields[0].to_owned(), fields[2].to_owned()),
        );
    }
    Ok(entries)
}

async fn changed_paths_and_not_restorable(
    worktree: &Path,
    snapshot_commit: &str,
) -> Result<(Vec<String>, Vec<String>), GitError> {
    let snapshot_tree = String::from_utf8_lossy(
        &run(
            worktree,
            &["rev-parse".into(), format!("{snapshot_commit}^{{tree}}")],
            None,
        )
        .await?,
    )
    .trim()
    .to_owned();
    let (current_tree, not_restorable) = working_tree_tree(worktree).await?;
    let output = run(
        worktree,
        &[
            "diff".into(),
            "--name-only".into(),
            "-z".into(),
            snapshot_tree,
            current_tree,
        ],
        None,
    )
    .await?;
    let mut paths: Vec<String> = output
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .map(|path| String::from_utf8_lossy(path).into_owned())
        .collect();
    paths.extend(not_restorable.iter().cloned());
    paths.sort();
    paths.dedup();
    Ok((paths, not_restorable))
}

pub async fn changed_paths(
    worktree: &Path,
    snapshot_commit: &str,
) -> Result<Vec<String>, GitError> {
    changed_paths_and_not_restorable(worktree, snapshot_commit)
        .await
        .map(|(paths, _)| paths)
}

pub async fn restore(
    worktree: &Path,
    snapshot_commit: &str,
    keep: &[String],
) -> Result<RestoreReport, GitError> {
    let (changed, current_not_restorable) =
        changed_paths_and_not_restorable(worktree, snapshot_commit).await?;
    let entries = tree_paths(worktree, snapshot_commit).await?;
    let mut report = RestoreReport {
        restored: Vec::new(),
        deleted: Vec::new(),
        skipped: Vec::new(),
    };
    for path in changed {
        let oversized_new_file = !entries.contains_key(&path)
            && fs::metadata(worktree.join(&path))
                .is_ok_and(|metadata| metadata.len() > MAX_UNTRACKED_BYTES);
        if keep.iter().any(|candidate| candidate == &path)
            || current_not_restorable.iter().any(|candidate| candidate == &path)
            || oversized_new_file
        {
            report.skipped.push(path);
            continue;
        }
        if let Some((mode, blob)) = entries.get(&path) {
            let bytes = run(
                worktree,
                &["cat-file".into(), "blob".into(), blob.clone()],
                None,
            )
            .await?;
            let destination = worktree.join(&path);
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&destination, bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = fs::metadata(&destination)?.permissions();
                let bits = if mode == "100755" { 0o755 } else { 0o644 };
                permissions.set_mode((permissions.mode() & !0o777) | bits);
                fs::set_permissions(&destination, permissions)?;
            }
            report.restored.push(path);
        } else {
            let destination = worktree.join(&path);
            match fs::remove_file(&destination) {
                Ok(()) => report.deleted.push(path),
                Err(error) if error.kind() == io::ErrorKind::NotFound => report.deleted.push(path),
                Err(error) => return Err(GitError::Io(error)),
            }
        }
    }
    Ok(report)
}

pub async fn diff_paths(
    worktree: &Path,
    from_commit: &str,
    to_commit: &str,
) -> Result<Vec<String>, GitError> {
    let output = run(
        worktree,
        &[
            "diff".into(),
            "--name-only".into(),
            "-z".into(),
            from_commit.into(),
            to_commit.into(),
        ],
        None,
    )
    .await?;
    let mut paths: Vec<String> = output
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .map(|path| String::from_utf8_lossy(path).into_owned())
        .collect();
    paths.sort();
    Ok(paths)
}

pub async fn diff(worktree: &Path, from_commit: &str, to_commit: &str) -> Result<String, GitError> {
    let output = run(
        worktree,
        &[
            "diff".into(),
            "--binary".into(),
            from_commit.into(),
            to_commit.into(),
        ],
        None,
    )
    .await?;
    Ok(String::from_utf8_lossy(&output).into_owned())
}

pub async fn prune_snapshots(
    worktree: &Path,
    prefix: &str,
    keep_latest: usize,
    max_age: Duration,
) -> Result<Vec<String>, GitError> {
    let output = run(
        worktree,
        &[
            "for-each-ref".into(),
            "--format=%(refname) %(committerdate:unix)".into(),
            "--sort=-refname".into(),
            "--sort=-committerdate".into(),
            prefix.into(),
        ],
        None,
    )
    .await?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let age_limit = max_age.as_secs();
    let mut deleted = Vec::new();
    for (index, line) in String::from_utf8_lossy(&output).lines().enumerate() {
        let mut fields = line.split_whitespace();
        let Some(reference) = fields.next() else {
            continue;
        };
        let timestamp = fields
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        if index >= keep_latest || now.saturating_sub(timestamp) > age_limit {
            run(
                worktree,
                &["update-ref".into(), "-d".into(), reference.into()],
                None,
            )
            .await?;
            deleted.push(reference.to_owned());
        }
    }
    Ok(deleted)
}

pub async fn clone(
    url: &str,
    dest: &Path,
    branch: Option<&str>,
    filter: &str,
    token: Option<&str>,
) -> Result<(), GitError> {
    clone_with_ssh(url, dest, branch, filter, token, None).await
}

pub async fn clone_with_ssh(
    url: &str,
    dest: &Path,
    branch: Option<&str>,
    filter: &str,
    token: Option<&str>,
    ssh: Option<SshCredential<'_>>,
) -> Result<(), GitError> {
    let (creds, mut envs) = credential_config(url, token);
    let (mut ssh_envs, _ssh_files) = ssh_env(url, ssh)?;
    envs.append(&mut ssh_envs);
    let mut args = vec!["clone".into()];
    if !filter.is_empty() {
        args.push(format!("--filter={filter}"));
    }
    if let Some(branch) = branch {
        args.push("--branch".into());
        args.push(branch.into());
    }
    args.push(url.into());
    args.push(dest.to_string_lossy().into_owned());
    run_git_configured(Path::new("."), &args, &creds, &envs).await?;
    Ok(())
}

async fn remote_url(repo: &Path) -> Result<String, GitError> {
    let output = run(
        repo,
        &["remote".into(), "get-url".into(), "origin".into()],
        None,
    )
    .await?;
    Ok(String::from_utf8_lossy(&output).trim().to_owned())
}

pub async fn worktree_add(
    repo: &Path,
    dest: &Path,
    branch: &str,
    base: &str,
) -> Result<(), GitError> {
    if branch.starts_with('-') || branch.contains("..") || base.starts_with('-') {
        return Err(GitError::InvalidOutput("invalid worktree branch or base".into()));
    }
    run(
        repo,
        &[
            "check-ref-format".into(),
            "--branch".into(),
            branch.into(),
        ],
        None,
    )
    .await
    .map_err(|_| GitError::InvalidOutput("invalid worktree branch".into()))?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    run(
        repo,
        &[
            "worktree".into(),
            "add".into(),
            "-b".into(),
            branch.into(),
            dest.to_string_lossy().into_owned(),
            base.into(),
        ],
        None,
    )
    .await?;
    Ok(())
}

pub async fn fetch(repo: &Path, token: Option<&str>) -> Result<(), GitError> {
    fetch_with_ssh(repo, token, None).await
}

pub async fn fetch_with_ssh(
    repo: &Path,
    token: Option<&str>,
    ssh: Option<SshCredential<'_>>,
) -> Result<(), GitError> {
    let url = remote_url(repo).await?;
    let (creds, mut envs) = credential_config(&url, token);
    let (mut ssh_envs, _ssh_files) = ssh_env(&url, ssh)?;
    envs.append(&mut ssh_envs);
    run_git_configured(repo, &["fetch".into(), "origin".into()], &creds, &envs).await?;
    Ok(())
}

pub async fn push(
    worktree: &Path,
    remote_branch: &str,
    force: bool,
    token: Option<&str>,
) -> Result<(), GitError> {
    push_with_ssh(worktree, remote_branch, force, token, None).await
}

pub async fn push_with_ssh(
    worktree: &Path,
    remote_branch: &str,
    force: bool,
    token: Option<&str>,
    ssh: Option<SshCredential<'_>>,
) -> Result<(), GitError> {
    if remote_branch.starts_with('-') || remote_branch.contains("..") {
        return Err(GitError::InvalidOutput("invalid remote branch name".into()));
    }
    run(
        worktree,
        &[
            "check-ref-format".into(),
            "--branch".into(),
            remote_branch.into(),
        ],
        None,
    )
    .await
    .map_err(|_| GitError::InvalidOutput("invalid remote branch name".into()))?;
    let url = remote_url(worktree).await?;
    let (creds, mut envs) = credential_config(&url, token);
    let (mut ssh_envs, _ssh_files) = ssh_env(&url, ssh)?;
    envs.append(&mut ssh_envs);
    let mut args = vec!["push".into()];
    if force {
        args.push("--force-with-lease".into());
    }
    args.push("origin".into());
    args.push(format!("HEAD:refs/heads/{remote_branch}"));
    run_git_configured(worktree, &args, &creds, &envs).await?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub branch: Option<String>,
    /// Commits on `HEAD` but not on the base, and on the base but not `HEAD`.
    pub divergence: Option<(u32, u32)>,
    pub changed: u32,
}

#[cfg(test)]
mod ssh_tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use super::{ssh_config, ssh_url_host, SshCredential, ssh_env};

    #[test]
    fn builds_strict_ssh_command_for_pinned_host() {
        let config = ssh_config(
            "git@example.test:owner/repo.git",
            "PRIVATE KEY",
            "example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePinnedKey",
        )
        .expect("matching pinned host should be accepted");
        assert!(config.command.contains("StrictHostKeyChecking=yes"));
        assert!(config.command.contains("IdentitiesOnly=yes"));
        assert!(config.command.contains("UserKnownHostsFile="));
        let key_path = config._temp.0.join("id_key");
        let hosts_path = config._temp.0.join("known_hosts");
        assert_eq!(fs::metadata(key_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(fs::read_to_string(hosts_path).unwrap().contains("example.test ssh-ed25519"));
    }

    #[test]
    fn refuses_unpinned_host_missing_pin_and_non_ssh_url() {
        let pinned = "example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePinnedKey";
        assert!(ssh_config("git@other.test:owner/repo.git", "KEY", pinned).is_err());
        assert!(ssh_config("git@example.test:owner/repo.git", "KEY", "").is_err());
        assert!(ssh_config("https://example.test/owner/repo.git", "KEY", pinned).is_err());
        assert!(ssh_env("git@example.test:owner/repo.git", None).is_err());
    }

    #[test]
    fn parses_supported_ssh_remote_hosts() {
        assert_eq!(ssh_url_host("git@example.test:owner/repo.git").as_deref(), Some("example.test"));
        assert_eq!(ssh_url_host("ssh://git@example.test/owner/repo.git").as_deref(), Some("example.test"));
        assert!(ssh_url_host("https://example.test/owner/repo.git").is_none());
    }

    #[test]
    fn ssh_credentials_are_not_returned_as_arguments_or_environment_values() {
        let credential = SshCredential {
            private_key: "secret private key",
            known_hosts: "example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePinnedKey",
        };
        let (envs, files) = ssh_env("git@example.test:owner/repo.git", Some(credential)).unwrap();
        assert!(envs[0].1.contains("StrictHostKeyChecking=yes"));
        assert!(!envs[0].1.contains("secret private key"));
        assert!(files.is_some());
    }
}

pub async fn status(worktree: &Path, base: Option<&str>) -> Result<Status, GitError> {
    let branch = run(
        worktree,
        &[
            "symbolic-ref".into(),
            "--quiet".into(),
            "--short".into(),
            "HEAD".into(),
        ],
        None,
    )
    .await
    .ok()
    .map(|out| String::from_utf8_lossy(&out).trim().to_owned());
    let porcelain = run(
        worktree,
        &["status".into(), "--porcelain=v1".into(), "-z".into()],
        None,
    )
    .await?;
    let mut changed = 0;
    let mut entries = porcelain
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty());
    while let Some(entry) = entries.next() {
        changed += 1;
        if matches!(entry.first(), Some(b'R' | b'C')) {
            entries.next();
        }
    }
    let divergence = match base.filter(|base| !base.starts_with('-')) {
        Some(base) => run(
            worktree,
            &[
                "rev-list".into(),
                "--left-right".into(),
                "--count".into(),
                format!("HEAD...{base}"),
                "--".into(),
            ],
            None,
        )
        .await
        .ok()
        .and_then(|out| {
            let out = String::from_utf8_lossy(&out);
            let mut counts = out.split_whitespace().map(str::parse::<u32>);
            Some((counts.next()?.ok()?, counts.next()?.ok()?))
        }),
        None => None,
    };
    Ok(Status {
        branch,
        divergence,
        changed,
    })
}
