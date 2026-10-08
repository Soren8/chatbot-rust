use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

static NEXT_CGROUP: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct ResourceLimits {
    pub memory_bytes: u64,
    pub pids: u64,
    pub cpu_weight: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self { memory_bytes: 4 * 1024 * 1024 * 1024, pids: 512, cpu_weight: 100 }
    }
}

#[derive(Clone)]
pub struct CgroupLimiter {
    cmds: Option<PathBuf>,
}

impl CgroupLimiter {
    pub fn detect(root: &Path, proc_self_cgroup: &str) -> Self {
        let Some(relative) = proc_self_cgroup.lines().find_map(|line| line.strip_prefix("0::")) else {
            return Self { cmds: None };
        };
        let mut own = root.join(relative.trim_start_matches('/'));
        // Once delegated, the runner lives in its child cgroup. Keep using the
        // original delegated parent so repeated detection does not nest cgroups.
        if own.file_name().is_some_and(|name| name == "runner") {
            if let Some(parent) = own.parent() {
                if parent.join("runner").is_dir() && parent.join("cmds").is_dir() {
                    own = parent.to_path_buf();
                }
            }
        }
        if !prepare_delegation(&own) {
            return Self { cmds: None };
        }
        Self { cmds: Some(own.join("cmds")) }
    }

    pub fn current() -> Self {
        static CURRENT: OnceLock<CgroupLimiter> = OnceLock::new();
        CURRENT.get_or_init(|| {
            let proc = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
            Self::detect(Path::new("/sys/fs/cgroup"), &proc)
        }).clone()
    }

    pub fn mode(&self) -> &'static str {
        if self.cmds.is_some() { "cgroup" } else { "rlimit" }
    }

    pub fn create_command(&self, limits: &ResourceLimits) -> io::Result<CommandLimit> {
        let Some(cmds) = &self.cmds else {
            return Ok(CommandLimit::Rlimit(limits.clone()));
        };
        let path = cmds.join(format!("agent-cmd-{}", NEXT_CGROUP.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&path)?;
        let write_result = (|| {
            fs::write(path.join("memory.max"), limits.memory_bytes.to_string())?;
            fs::write(path.join("pids.max"), limits.pids.to_string())?;
            fs::write(path.join("cpu.weight"), limits.cpu_weight.to_string())?;
            let procs = OpenOptions::new().write(true).open(path.join("cgroup.procs"))?;
            Ok::<_, io::Error>(procs)
        })();
        match write_result {
            Ok(procs) => Ok(CommandLimit::Cgroup { path, procs }),
            Err(error) => {
                let _ = fs::remove_dir(&path);
                Err(error)
            }
        }
    }
}

fn prepare_delegation(own: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(path) = std::ffi::CString::new(own.as_os_str().as_bytes()) else {
            return false;
        };
        let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::statfs(path.as_ptr(), filesystem.as_mut_ptr()) } != 0 {
            return false;
        }
        let filesystem = unsafe { filesystem.assume_init() };
        if filesystem.f_type as u64 != 0x6367_7270 {
            return false;
        }
    }
    let controllers = match fs::read_to_string(own.join("cgroup.controllers")) {
        Ok(value) => value,
        Err(_) => return false,
    };
    if !own.join("cgroup.procs").exists()
        || !own.join("cgroup.subtree_control").exists()
        || !controllers.split_whitespace().any(|item| item == "cpu")
        || !controllers.split_whitespace().any(|item| item == "memory")
        || !controllers.split_whitespace().any(|item| item == "pids")
    {
        return false;
    }

    let runner = own.join("runner");
    let cmds = own.join("cmds");
    if fs::create_dir_all(&runner).is_err() {
        return false;
    }
    // Move the runner out of the parent before enabling controllers for children.
    if fs::write(runner.join("cgroup.procs"), std::process::id().to_string()).is_err() {
        return false;
    }
    let subtree = own.join("cgroup.subtree_control");
    let current = fs::read_to_string(&subtree).unwrap_or_default();
    for controller in ["cpu", "memory", "pids"] {
        if !current.split_whitespace().any(|item| item == controller)
            && OpenOptions::new()
                .write(true)
                .open(&subtree)
                .and_then(|mut file| file.write_all(format!("+{controller}").as_bytes()))
                .is_err()
        {
            return false;
        }
    }
    if fs::create_dir_all(&cmds).is_err() {
        return false;
    }
    true
}

pub enum CommandLimit {
    Cgroup { path: PathBuf, procs: File },
    Rlimit(ResourceLimits),
}

impl CommandLimit {
    pub fn path(&self) -> &Path {
        match self {
            Self::Cgroup { path, .. } => path,
            Self::Rlimit(_) => Path::new(""),
        }
    }

    pub fn configure_pipe(&self, command: &mut std::process::Command) {
        use std::os::unix::process::CommandExt;
        match self {
            Self::Cgroup { path, procs } => {
                let procs = procs.try_clone().ok();
                unsafe {
                    command.pre_exec(move || {
                        let file = procs.as_ref().ok_or_else(|| {
                            io::Error::new(io::ErrorKind::Other, "failed to retain cgroup.procs")
                        })?;
                        let result = libc::write(file.as_raw_fd(), b"0".as_ptr().cast(), 1);
                        if result == 1 { Ok(()) } else { Err(io::Error::last_os_error()) }
                    });
                }
                command.env("AGENT_COMMAND_CGROUP", path);
            }
            Self::Rlimit(limits) => {
                let limits = limits.clone();
                unsafe {
                    command.pre_exec(move || set_rlimits(&limits));
                }
            },
        }
    }

    pub fn apply_pty(&self, pid: u32) -> io::Result<()> {
        match self {
            Self::Cgroup { path, .. } => fs::write(path.join("cgroup.procs"), pid.to_string()),
            Self::Rlimit(limits) => unsafe { set_pid_rlimits(pid as libc::pid_t, limits) },
        }
    }
}

impl Drop for CommandLimit {
    fn drop(&mut self) {
        if let Self::Cgroup { path, .. } = self {
            let _ = fs::remove_dir(path);
        }
    }
}

unsafe fn set_rlimits(limits: &ResourceLimits) -> io::Result<()> {
    let memory = libc::rlimit { rlim_cur: limits.memory_bytes as libc::rlim_t, rlim_max: limits.memory_bytes as libc::rlim_t };
    let core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if libc::setrlimit(libc::RLIMIT_DATA, &memory) != 0 || libc::setrlimit(libc::RLIMIT_CORE, &core) != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

unsafe fn set_pid_rlimits(pid: libc::pid_t, limits: &ResourceLimits) -> io::Result<()> {
    let memory = libc::rlimit { rlim_cur: limits.memory_bytes as libc::rlim_t, rlim_max: limits.memory_bytes as libc::rlim_t };
    let core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if libc::prlimit(pid, libc::RLIMIT_DATA, &memory, std::ptr::null_mut()) != 0
        || libc::prlimit(pid, libc::RLIMIT_CORE, &core, std::ptr::null_mut()) != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
