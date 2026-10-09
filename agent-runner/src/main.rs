use std::env;
use std::process::ExitCode;

use agent_runner::sandbox::SandboxMode;
use agent_runner::server::{serve, RunnerConfig};
use agent_runner::{PtyLimits, PtyManager};
use tokio::net::UnixListener;

async fn proxy_forward(args: Vec<std::ffi::OsString>) -> ExitCode {
    use tokio::io::copy_bidirectional;
    use tokio::net::{TcpListener, UnixStream};
    use tokio::process::Command;

    if args.len() < 4 || args[2] != "--" {
        eprintln!("usage: agent-runner proxy-forward <unix-socket> <port> -- <command...>");
        return ExitCode::from(2);
    }
    let socket = args[0].clone();
    let port = match args[1].to_string_lossy().parse::<u16>() {
        Ok(port) => port,
        Err(_) => return ExitCode::from(2),
    };
    let listener = match TcpListener::bind(("127.0.0.1", port)).await {
        Ok(listener) => listener,
        Err(error) => { eprintln!("proxy forward bind failed: {error}"); return ExitCode::FAILURE; }
    };
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let socket = socket.clone();
            tokio::spawn(async move {
                if let Ok(mut upstream) = UnixStream::connect(socket).await {
                    let _ = copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });
    let mut command = Command::new(&args[3]);
    command.args(&args[4..]);
    command.env("HTTP_PROXY", format!("http://127.0.0.1:{port}"));
    command.env("HTTPS_PROXY", format!("http://127.0.0.1:{port}"));
    command.env("http_proxy", format!("http://127.0.0.1:{port}"));
    command.env("https_proxy", format!("http://127.0.0.1:{port}"));
    command.env("ALL_PROXY", format!("http://127.0.0.1:{port}"));
    command.env("NO_PROXY", "");
    command.env("no_proxy", "");
    let status = match command.status().await {
        Ok(status) => status,
        Err(error) => { eprintln!("proxy forward command failed: {error}"); return ExitCode::FAILURE; }
    };
    ExitCode::from(status.code().unwrap_or(1).clamp(0, 255) as u8)
}

const DEFAULT_SOCKET: &str = "/run/agent-runner/runner.sock";

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = env::args_os();
    let _ = args.next();
    if args.next().as_deref() == Some(std::ffi::OsStr::new("proxy-forward")) {
        return proxy_forward(args.collect()).await;
    }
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
        config.harnesses.acp = env::var("AGENT_RUNNER_ACP_COMMAND")
            .unwrap_or_else(|_| "gemini --acp".to_owned());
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
