use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxMode {
    Bwrap { program: PathBuf },
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxProfile {
    ReadOnly,
    WorkspaceWrite,
    DangerFullAccess,
}

impl SandboxProfile {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "read_only" => Ok(Self::ReadOnly),
            "workspace_write" => Ok(Self::WorkspaceWrite),
            "danger_full_access" => Ok(Self::DangerFullAccess),
            _ => Err(format!("unknown sandbox profile: {value}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkMode {
    None,
    Full,
}

impl NetworkMode {
    pub fn parse(value: &Value) -> Result<Self, String> {
        match value {
            Value::Null => Ok(Self::None),
            Value::Object(object) if object.is_empty() => Ok(Self::None),
            Value::Object(object) => match object.get("mode").and_then(Value::as_str) {
                Some("none") => Ok(Self::None),
                Some("full") => Ok(Self::Full),
                Some(mode) => Err(format!("unsupported network mode: {mode}")),
                None => Err("network mode must be a string".into()),
            },
            _ => Err("network policy must be an object".into()),
        }
    }
}

pub fn bwrap_args(
    profile: SandboxProfile,
    network: NetworkMode,
    cwd: &Path,
    writable_roots: &[PathBuf],
    hidden: &[PathBuf],
) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "--new-session",
        "--die-with-parent",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    if network == NetworkMode::None {
        args.push("--unshare-net".into());
    }
    args.extend(["--ro-bind".into(), "/".into(), "/".into()]);
    args.extend(["--dev".into(), "/dev".into()]);
    args.extend(["--proc".into(), "/proc".into()]);
    if profile == SandboxProfile::WorkspaceWrite {
        for root in writable_roots {
            args.extend([
                "--bind".into(),
                root.as_os_str().into(),
                root.as_os_str().into(),
            ]);
        }
        for root in writable_roots {
            let git = root.join(".git");
            if git.is_dir() {
                for path in [git.join("hooks"), git.join("config")] {
                    if path.exists() {
                        args.extend([
                            "--ro-bind".into(),
                            path.as_os_str().into(),
                            path.as_os_str().into(),
                        ]);
                    }
                }
            }
            let agents = root.join(".agents");
            if agents.exists() {
                args.extend([
                    "--ro-bind".into(),
                    agents.as_os_str().into(),
                    agents.as_os_str().into(),
                ]);
            }
        }
        args.extend(["--tmpfs".into(), "/tmp".into()]);
    }
    for path in hidden {
        if path.exists() {
            args.extend(["--tmpfs".into(), path.as_os_str().into()]);
        }
    }
    args.extend(["--chdir".into(), cwd.as_os_str().into()]);
    args
}

pub fn probe(program: &Path) -> Result<(), String> {
    let mut child = Command::new(program)
        .args(["--unshare-user", "--ro-bind", "/", "/", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| error.to_string())?;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait().map_err(|error| error.to_string())? {
            Some(status) if status.success() => return Ok(()),
            Some(status) => {
                let _ = child.wait();
                return Err(format!("bwrap probe exited with {status}"));
            }
            None if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("bwrap probe timed out".into());
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Inherit {
    #[default]
    Core,
    All,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellEnvironmentPolicy {
    pub inherit: Inherit,
    pub ignore_default_excludes: bool,
    pub exclude: Vec<String>,
    pub set: BTreeMap<String, String>,
    pub include_only: Vec<String>,
}

impl Default for ShellEnvironmentPolicy {
    fn default() -> Self {
        Self {
            inherit: Inherit::Core,
            ignore_default_excludes: false,
            exclude: Vec::new(),
            set: BTreeMap::new(),
            include_only: Vec::new(),
        }
    }
}

pub fn build_env(
    policy: &ShellEnvironmentPolicy,
    base: impl Iterator<Item = (String, String)>,
    profile_name: &str,
    thread_id: &str,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (key, value) in base {
        let inherited = match policy.inherit {
            Inherit::All => true,
            Inherit::None => false,
            Inherit::Core => {
                matches!(
                    key.as_str(),
                    "HOME" | "PATH" | "SHELL" | "USER" | "LANG" | "TERM" | "TMPDIR"
                ) || key.starts_with("LC_")
            }
        };
        if inherited && (policy.ignore_default_excludes || !default_excluded(&key)) {
            env.insert(key, value);
        }
    }
    env.retain(|key, _| !policy.exclude.iter().any(|glob| glob_matches(glob, key)));
    env.extend(policy.set.iter().map(|(k, v)| (k.clone(), v.clone())));
    if !policy.include_only.is_empty() {
        env.retain(|key, _| {
            policy
                .include_only
                .iter()
                .any(|glob| glob_matches(glob, key))
        });
    }
    env.insert("AGENT_SANDBOX".into(), profile_name.into());
    env.insert("AGENT_THREAD_ID".into(), thread_id.into());
    env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    env
}

fn default_excluded(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    ["KEY", "SECRET", "TOKEN"]
        .iter()
        .any(|part| upper.contains(part))
}

fn glob_matches(pattern: &str, value: &str) -> bool {
    let parts: Vec<_> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == value;
    }
    let mut rest = value;
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        let Some(position) = rest.find(part) else {
            return false;
        };
        if index == 0 && !pattern.starts_with('*') && position != 0 {
            return false;
        }
        rest = &rest[position + part.len()..];
    }
    pattern.ends_with('*')
        || parts
            .last()
            .is_some_and(|last| rest.is_empty() && value.ends_with(last))
}
