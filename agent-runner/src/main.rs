use std::env;
use std::process::ExitCode;

use agent_runner::sandbox::SandboxMode;
use agent_runner::server::{serve, RunnerConfig};
use agent_runner::{PtyLimits, PtyManager};
use tokio::net::UnixListener;

const DEFAULT_SOCKET: &str = "/run/agent-runner/runner.sock";

#[tokio::main]
async fn main() -> ExitCode {
    let Ok(credential) = env::var("AGENT_RUNNER_CREDENTIAL") else {
        eprintln!("AGENT_RUNNER_CREDENTIAL is required");
        return ExitCode::from(2);
    };
    let sandbox = match env::var("AGENT_RUNNER_SANDBOX").as_deref() {
        Ok("bwrap") | Err(_) => SandboxMode::Bwrap {
            program: env::var_os("AGENT_RUNNER_BWRAP").map(Into::into).unwrap_or_else(|| "bwrap".into()),
        },
        Ok("disabled") => SandboxMode::Disabled,
        Ok(value) => {
            eprintln!("invalid AGENT_RUNNER_SANDBOX value: {value}");
            return ExitCode::from(2);
        }
    };
    let journal = match env::var_os("AGENT_RUNNER_JOURNAL") {
        Some(path) => match agent_runner::journal::CallJournal::open(path) {
            Ok((journal, orphaned)) => Some((journal, orphaned)),
            Err(error) => {
                eprintln!("cannot open AGENT_RUNNER_JOURNAL: {error}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    let socket = env::var("AGENT_RUNNER_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET.to_owned());
    let _ = std::fs::remove_file(&socket);
    let listener = match UnixListener::bind(&socket) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("cannot bind {socket}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let ptys = PtyManager::new(PtyLimits::default());
    let (journal, orphaned_calls) = match journal {
        Some((journal, orphaned)) => (Some(journal), orphaned),
        None => (None, Vec::new()),
    };
    let orphaned_calls = std::sync::Arc::new(std::sync::Mutex::new(orphaned_calls));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                eprintln!("accept failed: {error}");
                continue;
            }
        };
        let mut config = RunnerConfig::new(credential.clone());
        config.sandbox = sandbox.clone();
        config.journal = journal.clone();
        config.orphaned_calls = orphaned_calls.clone();
        let ptys = ptys.clone();
        tokio::spawn(async move {
            if let Err(error) = serve(stream, config, ptys).await {
                eprintln!("runner connection ended: {error}");
            }
        });
    }
}
