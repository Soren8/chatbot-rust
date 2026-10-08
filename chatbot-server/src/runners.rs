use std::{future::Future, path::PathBuf, pin::Pin, sync::Arc};

use agent_runner_client::{ClientError, ClientOptions, RunnerClient};
use chatbot_core::agent_log::ThreadId;

pub type ConnectFuture = Pin<Box<dyn Future<Output = Result<RunnerClient, ClientError>> + Send>>;

pub trait RunnerConnector: Send + Sync {
    fn connect(&self) -> ConnectFuture;
}

pub struct UnixConnector {
    pub path: PathBuf,
    pub credential: String,
}

impl RunnerConnector for UnixConnector {
    fn connect(&self) -> ConnectFuture {
        let path = self.path.clone();
        let credential = self.credential.clone();
        let runner_id = path.display().to_string();
        Box::pin(async move {
            RunnerClient::connect_unix(&path, &credential, ClientOptions::default())
                .await.map(|(client, info)| {
                    if !info.orphaned_calls.is_empty() {
                        tracing::warn!(runner_id = %runner_id, orphaned_calls = ?info.orphaned_calls, "runner restarted with orphaned tool calls");
                    }
                    client
                })
        })
    }
}

pub struct RunnerRegistry {
    connector: Arc<dyn RunnerConnector>,
    pub workspace_root: PathBuf,
    allowed_users: Vec<String>,
    client: tokio::sync::Mutex<Option<RunnerClient>>,
    pub terminals: super::threads::terminals::TerminalTable,
}

impl RunnerRegistry {
    pub fn new(connector: Arc<dyn RunnerConnector>, workspace_root: PathBuf, allowed_users: Vec<String>) -> Self {
        Self { connector, workspace_root, allowed_users, client: tokio::sync::Mutex::new(None), terminals: Default::default() }
    }

    pub fn allows(&self, user: &str) -> bool {
        self.allowed_users.iter().any(|allowed| allowed == user)
    }

    pub async fn client(&self) -> Result<RunnerClient, ClientError> {
        let mut client = self.client.lock().await;
        if client.as_ref().is_none_or(|client| !client.is_connected()) {
            *client = Some(self.connector.connect().await?);
        }
        Ok(client.as_ref().expect("runner client connected").clone())
    }

    pub fn workspace(&self, user: &str, thread: ThreadId) -> PathBuf {
        self.workspace_root.join(user).join(thread.to_string())
    }

    pub fn workspace_dir(&self, user: &str, id: uuid::Uuid) -> PathBuf {
        self.workspace_root.join(user).join("workspaces").join(id.to_string())
    }
}
