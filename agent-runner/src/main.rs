use std::env;
use std::process::ExitCode;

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
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                eprintln!("accept failed: {error}");
                continue;
            }
        };
        let config = RunnerConfig::new(credential.clone());
        let ptys = ptys.clone();
        tokio::spawn(async move {
            if let Err(error) = serve(stream, config, ptys).await {
                eprintln!("runner connection ended: {error}");
            }
        });
    }
}
