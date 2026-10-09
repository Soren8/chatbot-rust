use std::sync::Arc;

use chatbot_agent::requests::{UserInputBroker, UserInputRequest};
use chatbot_core::{
    agent_log::{AgentLog, NewThread, RequestId, RuntimeKind, TurnId},
    agent_thread::{Answer, Question},
    config::PrivacyLevel,
    enc_key::EncryptionKey,
};
use chatbot_server::threads::requests::ServerRequestBroker;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_persists_answers_and_cancels_turns() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(AgentLog::open(dir.path()).unwrap());
    let key = EncryptionKey::from_header_value("user-input-test-key").unwrap();
    let (thread, _) = log.create_thread(NewThread {
        owner: "alice".into(),
        conversation_id: None,
        runtime: RuntimeKind::Native,
        privacy: PrivacyLevel::Private,
        custody: chatbot_core::agent_log::CustodyMode::Attended,
        parent_thread_id: None,
        agent_path: None,
    }, &key, 1).unwrap();
    let broker = Arc::new(ServerRequestBroker::new("alice".into(), thread.id, log.clone()));
    let request_id = RequestId::new();
    let future = broker.ask(TurnId::new(), UserInputRequest {
        request_id,
        questions: vec![Question {
            id: "choice".into(), header: None, question: "Pick one".into(), options: vec![],
            multi_select: false, allow_free_text: None,
        }],
    });
    assert_eq!(broker.pending().unwrap().len(), 1);
    let answers = vec![Answer { question_id: "choice".into(), selected: vec!["yes".into()], text: None }];
    assert!(broker.answer(request_id, answers.clone()).unwrap());
    assert_eq!(future.await.unwrap(), answers);
    assert!(broker.pending().unwrap().is_empty());

    let turn_id = TurnId::new();
    let request_id = RequestId::new();
    let future = broker.ask(turn_id, UserInputRequest { request_id, questions: vec![] });
    broker.cancel_turn(turn_id);
    assert!(future.await.is_err());
    assert!(broker.pending().unwrap().is_empty());
    assert!(!broker.answer(RequestId::new(), vec![]).unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_requests_are_scoped_to_owner() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(AgentLog::open(dir.path()).unwrap());
    let key = EncryptionKey::from_header_value("pending-owner-test-key").unwrap();
    let (thread, _) = log.create_thread(NewThread {
        owner: "alice".into(), conversation_id: None, runtime: RuntimeKind::Native,
        privacy: PrivacyLevel::Private, custody: chatbot_core::agent_log::CustodyMode::Attended,
        parent_thread_id: None, agent_path: None,
    }, &key, 1).unwrap();
    let broker = ServerRequestBroker::new("alice".into(), thread.id, log.clone());
    let request_id = RequestId::new();
    let _future = broker.ask(TurnId::new(), UserInputRequest { request_id, questions: vec![] });
    assert_eq!(log.pending("bob").unwrap().len(), 0);
    assert_eq!(broker.pending().unwrap()[0].thread_id, thread.id);
}
