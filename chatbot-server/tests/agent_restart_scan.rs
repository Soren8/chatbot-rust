use std::sync::{Arc, Mutex, OnceLock};

use chatbot_core::{
    agent_log::{AgentLog, CustodyMode, NewThread, RuntimeKind, ThreadStatus, TurnId},
    agent_thread::{EventBody, EventOrigin, ThreadSettings, TurnStatus, TurnSummary},
    config::PrivacyLevel,
    enc_key::EncryptionKey,
};
use chatbot_server::{
    identity::RequestIdentity,
    services::AppServices,
    threads::hub::ThreadHub,
};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpListener, time::{timeout, Duration}};

mod common;

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
}

async fn model_server() -> (u16, Arc<Mutex<usize>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let calls = Arc::new(Mutex::new(0));
    let observed = calls.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = Vec::new();
            let mut buffer = [0u8; 8192];
            let header_end = loop {
                let count = socket.read(&mut buffer).await.unwrap_or(0);
                if count == 0 { break None; }
                request.extend_from_slice(&buffer[..count]);
                if let Some(index) = request.windows(4).position(|part| part == b"\r\n\r\n") { break Some(index + 4); }
            };
            let Some(header_end) = header_end else { continue; };
            let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
            let length = headers.lines().find_map(|line| line.strip_prefix("content-length:")?.trim().parse::<usize>().ok()).unwrap_or(0);
            while request.len() < header_end + length {
                let count = socket.read(&mut buffer).await.unwrap_or(0);
                if count == 0 { break; }
                request.extend_from_slice(&buffer[..count]);
            }
            *observed.lock().unwrap() += 1;
            let body = "data: {\"choices\":[{\"delta\":{\"content\":\"continued\"},\"finish_reason\":null}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
            let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });
    (port, calls)
}

#[tokio::test]
async fn startup_scan_recovers_server_managed_and_attended_threads() {
    let _guard = serial();
    let (port, model_calls) = model_server().await;
    let workspace = common::TestWorkspace::with_config(&format!(
        r#"
llms:
  - provider_name: local
    type: openai
    model_name: gpt-test
    base_url: http://127.0.0.1:{port}/v1
    api_key: "${{OPENAI_API_KEY}}"
    privacy_level: private
"#
    ));
    let log = Arc::new(AgentLog::open(workspace.path()).unwrap());
    let master_key = EncryptionKey::from_header_value("restart-scan-master-key").unwrap();
    let data_key = EncryptionKey::from_header_value("restart-scan-data-key").unwrap();

    let mut threads = Vec::new();
    for (owner, custody) in [
        ("server_owner", CustodyMode::ServerManaged),
        ("attended_owner", CustodyMode::Attended),
    ] {
        let (index, _) = log
            .create_thread_with_master_key(
                NewThread {
                    owner: owner.into(),
                    conversation_id: None,
                    runtime: RuntimeKind::Native,
                    privacy: PrivacyLevel::Private,
                    custody,
                    parent_thread_id: None,
                    agent_path: None,
                },
                &data_key,
                Some(&master_key),
                1,
            )
            .unwrap();
        let old_hub = ThreadHub::with_server_master_key(log.clone(), Some(master_key.clone()));
        let loaded = old_hub.load(owner, index.id, &data_key).await.unwrap();
        loaded
            .emit(
                log.clone(),
                None,
                EventOrigin::Control,
                EventBody::ThreadStarted {
                    thread: chatbot_core::agent_thread::ThreadSummary {
                        id: index.id,
                        runtime: RuntimeKind::Native,
                        privacy: "private".into(),
                        custody,
                        parent_thread_id: None,
                        agent_path: None,
                        settings: ThreadSettings {
                            model: "local".into(),
                            reasoning_effort: None,
                            collaboration_mode: None,
                            permission_profile: None,
                            model_profile: None,
                        },
                        status: ThreadStatus::Running,
                        created_at_ms: 1,
                        updated_at_ms: 1,
                    },
                },
                1,
            )
            .await
            .unwrap();
        let turn_id = TurnId::new();
        loaded
            .emit(
                log.clone(),
                Some(turn_id),
                EventOrigin::Native,
                EventBody::TurnStarted {
                    turn: TurnSummary {
                        id: turn_id,
                        ordinal: 0,
                        status: TurnStatus::InProgress,
                        started_at_ms: 2,
                        completed_at_ms: None,
                        usage: Default::default(),
                        model: "local".into(),
                    },
                },
                2,
            )
            .await
            .unwrap();
        threads.push((owner.to_owned(), index.id, turn_id, custody, data_key.clone()));
        let updated = log
            .update_thread(owner, index.id, index.version, 3, |thread| {
                thread.status = ThreadStatus::Running;
            })
            .unwrap();
        log.put_turn(
            owner,
            index.id,
            &chatbot_core::agent_log::TurnIndex {
                turn_id,
                ordinal: 0,
                status: "in_progress".into(),
                first_seq: 2,
                last_seq: None,
            },
        )
        .unwrap();
        assert_eq!(updated.status, ThreadStatus::Running);
    }

    let restarted = Arc::new(ThreadHub::with_server_master_key(log.clone(), Some(master_key.clone())));
    let accounts = chatbot_core::account_service::AccountService::with_root_and_secret(
        workspace.path().join("accounts"),
        "restart-scan-account-secret",
    );
    let services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(
        std::sync::Arc::new(chatbot_core::session_identity::HttpSessionStore::new(3600)),
        true,
    ))
    .with_account_service(accounts);
    restarted
        .startup_scan(&services)
        .await
        .unwrap();

    timeout(Duration::from_secs(10), async {
        loop {
            let events = log.read(
                "server_owner",
                threads[0].1,
                &log.unlock_server_managed("server_owner", threads[0].1, &master_key).unwrap(),
                0,
                usize::MAX,
            ).unwrap();
            let decoded: Vec<_> = events.iter().map(|record| chatbot_core::agent_thread::decode(threads[0].1, record).unwrap()).collect();
            if decoded.iter().any(|event| matches!(
                &event.body,
                EventBody::TurnCompleted { turn } if turn.status == TurnStatus::Completed
            )) { break; }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }).await.expect("automatic continuation turn completes");
    assert_eq!(*model_calls.lock().unwrap(), 1);

    for (owner, id, turn_id, custody, thread_key) in threads {
        let index = log.get_thread(&owner, id).unwrap().unwrap();
        if custody == CustodyMode::ServerManaged {
            assert_eq!(index.status, ThreadStatus::Running);
            let run_key = log.unlock(&owner, id, &thread_key).unwrap();
            let events: Vec<_> = log.read(&owner, id, &run_key, 0, usize::MAX).unwrap()
                .iter().map(|record| chatbot_core::agent_thread::decode(id, record).unwrap()).collect();
            assert!(events.iter().any(|event| matches!(
                &event.body,
                EventBody::TurnCompleted { turn } if turn.id == turn_id && turn.status == TurnStatus::Interrupted
            )));
            assert!(events.iter().any(|event| matches!(
                &event.body,
                EventBody::TurnStarted { turn } if turn.id != turn_id
            )), "startup scan starts a continuation without a client key");
        } else {
            assert_eq!(index.status, ThreadStatus::AwaitingKey);
            let run_key = log.unlock(&owner, id, &thread_key).unwrap();
            let events: Vec<_> = log.read(&owner, id, &run_key, 0, usize::MAX).unwrap()
                .iter().map(|record| chatbot_core::agent_thread::decode(id, record).unwrap()).collect();
            assert!(!events.iter().any(|event| matches!(
                &event.body,
                EventBody::TurnStarted { turn } if turn.id != turn_id
            )), "attended thread is not resumed");
        }
    }
}
