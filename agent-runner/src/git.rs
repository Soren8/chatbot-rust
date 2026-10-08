use std::{
    fs, io,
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

pub async fn changed_paths(
    worktree: &Path,
    snapshot_commit: &str,
) -> Result<Vec<String>, GitError> {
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
    let (current_tree, _) = working_tree_tree(worktree).await?;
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
    paths.sort();
    Ok(paths)
}

pub async fn restore(
    worktree: &Path,
    snapshot_commit: &str,
    keep: &[String],
) -> Result<RestoreReport, GitError> {
    let changed = changed_paths(worktree, snapshot_commit).await?;
    let entries = tree_paths(worktree, snapshot_commit).await?;
    let mut report = RestoreReport {
        restored: Vec::new(),
        deleted: Vec::new(),
        skipped: Vec::new(),
    };
    for path in changed {
        if keep.iter().any(|candidate| candidate == &path) {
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
    let (creds, envs) = credential_config(url, token);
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
    let url = remote_url(repo).await?;
    let (creds, envs) = credential_config(&url, token);
    run_git_configured(repo, &["fetch".into(), "origin".into()], &creds, &envs).await?;
    Ok(())
}

pub async fn push(
    worktree: &Path,
    remote_branch: &str,
    force: bool,
    token: Option<&str>,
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
    let (creds, envs) = credential_config(&url, token);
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
