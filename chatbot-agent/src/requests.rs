use std::{future::Future, pin::Pin};

use chatbot_core::{
    agent_log::{RequestId, TurnId},
    agent_thread::{Answer, Question},
};

pub type Answers = Vec<Answer>;
pub type RequestFuture = Pin<Box<dyn Future<Output = Result<Answers, RequestError>> + Send>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestError {
    TimedOut,
    Cancelled,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserInputRequest {
    pub request_id: RequestId,
    pub questions: Vec<Question>,
}

pub trait UserInputBroker: Send + Sync {
    fn ask(&self, turn_id: TurnId, request: UserInputRequest) -> RequestFuture;
}
