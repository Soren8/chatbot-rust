use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
};

use chatbot_agent::{
    approval::ApprovalMemory,
    exec_policy::{parse_command, Commands},
};
use chatbot_core::{
    agent_log::RequestId,
    agent_thread::{ApprovalKind, ApprovalRequest, EventBody, ReviewDecision},
};

/// Exec approvals that cover later commands on a thread (tools.md §6.3):
/// `ApprovedForSession` covers the same command in the same cwd and sandbox,
/// `ApprovedExecpolicyAmendment` adds an allow prefix. Both are rebuilt from
/// the thread's approval events when the thread loads.
#[derive(Default)]
pub struct ExecGrants {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    session: HashSet<(Vec<String>, String, String)>,
    prefixes: Vec<Vec<String>>,
    pending: HashMap<RequestId, ApprovalRequest>,
}

impl ExecGrants {
    pub fn covers(&self, argv: &[String], cwd: &str, sandbox: &str) -> bool {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state
            .session
            .contains(&(argv.to_vec(), cwd.to_owned(), sandbox.to_owned()))
        {
            return true;
        }
        match parse_command(argv) {
            Commands::Parsed(commands) => {
                !commands.is_empty()
                    && commands.iter().all(|command| {
                        state
                            .prefixes
                            .iter()
                            .any(|prefix| command.starts_with(prefix))
                    })
            }
            Commands::Opaque(_) => false,
        }
    }

    /// Replays a logged event.
    pub fn observe(&self, event: &EventBody) {
        match event {
            EventBody::ApprovalRequested { request } => {
                self.state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .pending
                    .insert(request.id, request.clone());
            }
            EventBody::ApprovalResolved {
                request_id,
                decision,
            } => {
                let request = self
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .pending
                    .remove(request_id);
                if let Some(request) = request {
                    self.remember(&request, decision);
                }
            }
            _ => {}
        }
    }
}

impl ApprovalMemory for ExecGrants {
    fn covers(&self, request: &ApprovalRequest) -> bool {
        match &request.kind {
            ApprovalKind::Exec { argv, cwd, .. } => {
                ExecGrants::covers(self, argv, cwd, &request.sandbox_profile)
            }
            _ => false,
        }
    }

    fn remember(&self, request: &ApprovalRequest, decision: &ReviewDecision) {
        let ApprovalKind::Exec { argv, cwd, .. } = &request.kind else {
            return;
        };
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        match decision {
            ReviewDecision::ApprovedForSession => {
                state
                    .session
                    .insert((argv.clone(), cwd.clone(), request.sandbox_profile.clone()));
            }
            ReviewDecision::ApprovedExecpolicyAmendment { prefix }
                if !prefix.is_empty() && !state.prefixes.contains(prefix) =>
            {
                state.prefixes.push(prefix.clone());
            }
            _ => {}
        }
    }
}
