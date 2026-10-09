use redb::{ReadableDatabase, ReadableTable};
use tempfile::tempdir;

use crate::config::PrivacyLevel;
use crate::enc_key::EncryptionKey;

use super::*;

fn data_key(s: &str) -> EncryptionKey {
    EncryptionKey::from_header_value(s).unwrap()
}
fn new_thread(owner: &str) -> NewThread {
    NewThread {
        owner: owner.into(),
        conversation_id: None,
        runtime: RuntimeKind::Native,
        privacy: PrivacyLevel::Private,
        custody: CustodyMode::Attended,
        parent_thread_id: None,
        agent_path: None,
    }
}
fn log() -> (tempfile::TempDir, AgentLog) {
    let dir = tempdir().unwrap();
    let log = AgentLog::open(dir.path()).unwrap();
    (dir, log)
}

#[test]
fn thread_ranges_isolate_interleaved_events_and_max_after_seq_is_empty() {
    let (_dir, log) = log();
    let (thread_a, key_a) = log
        .create_thread(new_thread("alice"), &data_key("a"), 1)
        .unwrap();
    let (thread_b, key_b) = log
        .create_thread(new_thread("alice"), &data_key("b"), 1)
        .unwrap();
    log.append(
        "alice",
        thread_a.id,
        &key_a,
        &[NewRecord {
            kind: 1,
            plaintext: b"a1".to_vec(),
        }],
        Durability::Immediate,
        2,
    )
    .unwrap();
    log.append(
        "alice",
        thread_b.id,
        &key_b,
        &[NewRecord {
            kind: 1,
            plaintext: b"b1".to_vec(),
        }],
        Durability::Immediate,
        3,
    )
    .unwrap();
    log.append(
        "alice",
        thread_a.id,
        &key_a,
        &[NewRecord {
            kind: 2,
            plaintext: b"a2".to_vec(),
        }],
        Durability::Immediate,
        4,
    )
    .unwrap();

    let records = log.read("alice", thread_a.id, &key_a, 0, 10).unwrap();
    assert_eq!(
        records
            .iter()
            .map(|record| record.plaintext.as_slice())
            .collect::<Vec<_>>(),
        vec![b"a1".as_slice(), b"a2".as_slice()]
    );
    assert!(log
        .read("alice", thread_a.id, &key_a, u64::MAX, 10)
        .unwrap()
        .is_empty());
}

#[test]
fn append_and_read_records() {
    let (_dir, log) = log();
    let (thread, key) = log
        .create_thread(new_thread("alice"), &data_key("key"), 1)
        .unwrap();
    let records = vec![
        NewRecord {
            kind: 1,
            plaintext: b"one".to_vec(),
        },
        NewRecord {
            kind: 2,
            plaintext: b"two".to_vec(),
        },
        NewRecord {
            kind: 3,
            plaintext: b"three".to_vec(),
        },
    ];
    assert_eq!(
        log.append("alice", thread.id, &key, &records, Durability::Immediate, 2)
            .unwrap(),
        3
    );
    let read = log.read("alice", thread.id, &key, 0, 10).unwrap();
    assert_eq!(
        read.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(read[1].kind, 2);
    assert_eq!(read[2].plaintext, b"three");
    assert_eq!(log.read("alice", thread.id, &key, 2, 10).unwrap()[0].seq, 3);
}

#[test]
fn read_detects_deleted_tail_records() {
    let (_dir, log) = log();
    let (thread, key) = log
        .create_thread(new_thread("alice"), &data_key("key"), 1)
        .unwrap();
    log.append(
        "alice",
        thread.id,
        &key,
        &[
            NewRecord {
                kind: 1,
                plaintext: b"one".to_vec(),
            },
            NewRecord {
                kind: 2,
                plaintext: b"two".to_vec(),
            },
            NewRecord {
                kind: 3,
                plaintext: b"three".to_vec(),
            },
        ],
        Durability::Immediate,
        2,
    )
    .unwrap();
    {
        let tx = log.db.begin_write().unwrap();
        let mut events = tx.open_table(tables::EVENTS).unwrap();
        events
            .remove(tables::event_key(thread.id, 2).as_slice())
            .unwrap();
        events
            .remove(tables::event_key(thread.id, 3).as_slice())
            .unwrap();
        drop(events);
        tx.commit().unwrap();
    }
    assert_eq!(
        log.read("alice", thread.id, &key, 0, 10).unwrap_err(),
        LogError::Corrupt
    );
}

#[test]
fn read_rejects_wrong_run_key() {
    let (_dir, log) = log();
    let (thread, key) = log
        .create_thread(new_thread("alice"), &data_key("key"), 1)
        .unwrap();
    log.append(
        "alice",
        thread.id,
        &key,
        &[NewRecord {
            kind: 1,
            plaintext: b"one".to_vec(),
        }],
        Durability::Immediate,
        2,
    )
    .unwrap();
    assert_eq!(
        log.read("alice", thread.id, &RunKey::generate(), 0, 10)
            .unwrap_err(),
        LogError::Corrupt
    );
}

#[test]
fn unlock_checks_data_key() {
    let (_dir, log) = log();
    let (thread, key) = log
        .create_thread(new_thread("alice"), &data_key("right"), 1)
        .unwrap();
    log.append(
        "alice",
        thread.id,
        &key,
        &[NewRecord {
            kind: 4,
            plaintext: b"x".to_vec(),
        }],
        Durability::Immediate,
        2,
    )
    .unwrap();
    let unlocked = log.unlock("alice", thread.id, &data_key("right")).unwrap();
    assert_eq!(
        log.read("alice", thread.id, &unlocked, 0, 2).unwrap().len(),
        1
    );
    assert_eq!(
        log.unlock("alice", thread.id, &data_key("wrong"))
            .unwrap_err(),
        LogError::KeyRejected
    );
}

#[test]
fn aead_binds_thread_and_sequence() {
    let (_dir, log) = log();
    let (a, ka) = log
        .create_thread(new_thread("alice"), &data_key("k"), 1)
        .unwrap();
    let (b, kb) = log
        .create_thread(new_thread("alice"), &data_key("k"), 1)
        .unwrap();
    log.append(
        "alice",
        a.id,
        &ka,
        &[NewRecord {
            kind: 1,
            plaintext: b"data".to_vec(),
        }],
        Durability::Immediate,
        2,
    )
    .unwrap();
    let raw = {
        let tx = log.db.begin_read().unwrap();
        let t = tx.open_table(tables::EVENTS).unwrap();
        t.get(tables::event_key(a.id, 1).as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec()
    };
    {
        let tx = log.db.begin_write().unwrap();
        tx.open_table(tables::EVENTS)
            .unwrap()
            .insert(tables::event_key(b.id, 1).as_slice(), raw.as_slice())
            .unwrap();
        tx.commit().unwrap();
    }
    assert_eq!(
        log.read("alice", b.id, &kb, 0, 1).unwrap_err(),
        LogError::Corrupt
    );
    let moved = {
        let tx = log.db.begin_read().unwrap();
        let t = tx.open_table(tables::EVENTS).unwrap();
        t.get(tables::event_key(a.id, 1).as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec()
    };
    {
        let tx = log.db.begin_write().unwrap();
        tx.open_table(tables::EVENTS)
            .unwrap()
            .insert(tables::event_key(a.id, 2).as_slice(), moved.as_slice())
            .unwrap();
        tx.commit().unwrap();
    }
    assert_eq!(
        log.read("alice", a.id, &ka, 0, 3).unwrap_err(),
        LogError::Corrupt
    );
}

#[test]
fn list_owners_returns_distinct_thread_owners() {
    let (_dir, log) = log();
    log.create_thread(new_thread("alice"), &data_key("k"), 1)
        .unwrap();
    log.create_thread(new_thread("bob"), &data_key("k"), 1)
        .unwrap();
    log.create_thread(new_thread("alice"), &data_key("k"), 1)
        .unwrap();

    assert_eq!(log.list_owners().unwrap(), vec!["alice", "bob"]);
}

#[test]
fn owner_scope_and_prefix() {
    let (_dir, log) = log();
    let (thread, _) = log
        .create_thread(new_thread("alice"), &data_key("k"), 1)
        .unwrap();
    assert_eq!(log.get_thread("bob", thread.id).unwrap(), None);
    assert_eq!(
        log.read("bob", thread.id, &RunKey::generate(), 0, 1)
            .unwrap_err(),
        LogError::NotFound
    );
    assert_eq!(
        log.append(
            "bob",
            thread.id,
            &RunKey::generate(),
            &[NewRecord {
                kind: 0,
                plaintext: vec![]
            }],
            Durability::Immediate,
            2
        )
        .unwrap_err(),
        LogError::NotFound
    );
    log.create_thread(new_thread("abc"), &data_key("k"), 1)
        .unwrap();
    assert!(log.list_threads("ab").unwrap().is_empty());
}

#[test]
fn metadata_cas_preserves_log_fields() {
    let (_dir, log) = log();
    let (thread, key) = log
        .create_thread(new_thread("alice"), &data_key("k"), 1)
        .unwrap();
    log.append(
        "alice",
        thread.id,
        &key,
        &[NewRecord {
            kind: 1,
            plaintext: vec![1],
        }],
        Durability::Immediate,
        2,
    )
    .unwrap();
    assert_eq!(
        log.update_thread("alice", thread.id, 0, 3, |_| {})
            .unwrap_err(),
        LogError::VersionConflict { current: 1 }
    );
    let updated = log
        .update_thread("alice", thread.id, 1, 4, |i| {
            i.head_seq = 999;
            i.status = ThreadStatus::Running;
        })
        .unwrap();
    assert_eq!(updated.version, 2);
    assert_eq!(updated.head_seq, 1);
    assert_eq!(updated.status, ThreadStatus::Running);
}

#[test]
fn delete_shreds_thread_data() {
    let (_dir, log) = log();
    let (thread, key) = log
        .create_thread(new_thread("alice"), &data_key("k"), 1)
        .unwrap();
    log.append(
        "alice",
        thread.id,
        &key,
        &[NewRecord {
            kind: 1,
            plaintext: vec![1],
        }],
        Durability::Immediate,
        2,
    )
    .unwrap();
    log.put_turn(
        "alice",
        thread.id,
        &TurnIndex {
            turn_id: TurnId::new(),
            ordinal: 0,
            status: "running".into(),
            first_seq: 1,
            last_seq: None,
        },
    )
    .unwrap();
    log.put_pending(
        "alice",
        &PendingRequest {
            request_id: RequestId::new(),
            thread_id: thread.id,
            kind: "approval".into(),
            created_at_ms: 2,
        },
    )
    .unwrap();
    assert!(log.delete_thread("alice", thread.id).unwrap());
    assert_eq!(log.get_thread("alice", thread.id).unwrap(), None);
    assert!(log.unlock("alice", thread.id, &data_key("k")).is_err());
    let tx = log.db.begin_read().unwrap();
    assert_eq!(
        tx.open_table(tables::THREAD_KEYS)
            .unwrap()
            .iter()
            .unwrap()
            .count(),
        0
    );
    assert_eq!(
        tx.open_table(tables::EVENTS)
            .unwrap()
            .iter()
            .unwrap()
            .count(),
        0
    );
    assert_eq!(
        tx.open_table(tables::TURNS)
            .unwrap()
            .iter()
            .unwrap()
            .count(),
        0
    );
    assert_eq!(
        tx.open_table(tables::PENDING_REQUESTS)
            .unwrap()
            .iter()
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn titles_are_sealed_and_thread_bound() {
    let (_dir, log) = log();
    let (a, ka) = log
        .create_thread(new_thread("alice"), &data_key("k"), 1)
        .unwrap();
    let (b, _) = log
        .create_thread(new_thread("alice"), &data_key("k"), 1)
        .unwrap();
    log.set_title("alice", a.id, &ka, "A title").unwrap();
    assert_eq!(
        log.title("alice", a.id, &ka).unwrap().as_deref(),
        Some("A title")
    );
    let other = log.unlock("alice", b.id, &data_key("k")).unwrap();
    assert_eq!(
        log.title("alice", a.id, &other).unwrap_err(),
        LogError::Corrupt
    );
}

#[test]
fn reopen_persists_and_new_schema_is_rejected() {
    let dir = tempdir().unwrap();
    let log = AgentLog::open(dir.path()).unwrap();
    let (thread, key) = log
        .create_thread(new_thread("alice"), &data_key("k"), 1)
        .unwrap();
    log.append(
        "alice",
        thread.id,
        &key,
        &[NewRecord {
            kind: 1,
            plaintext: b"persist".to_vec(),
        }],
        Durability::Immediate,
        2,
    )
    .unwrap();
    drop(log);
    let log = AgentLog::open(dir.path()).unwrap();
    assert!(log.get_thread("alice", thread.id).unwrap().is_some());
    assert_eq!(
        log.read("alice", thread.id, &key, 0, 1).unwrap()[0].plaintext,
        b"persist"
    );
    drop(log);
    let db = redb::Database::create(dir.path().join("agent/redb")).unwrap();
    let tx = db.begin_write().unwrap();
    tx.open_table(tables::META)
        .unwrap()
        .insert("schema", 2)
        .unwrap();
    tx.commit().unwrap();
    drop(db);
    assert_eq!(
        AgentLog::open(dir.path()).unwrap_err(),
        LogError::UnsupportedSchema
    );
}

#[test]
fn server_managed_reopens_without_data_key_after_run_key_is_dropped() {
    let dir = tempdir().unwrap();
    let master_key = EncryptionKey::from_header_value("server-master").unwrap();
    let log = AgentLog::open(dir.path()).unwrap();
    let mut new = new_thread("alice");
    new.custody = CustodyMode::ServerManaged;
    let (thread, run_key) = log
        .create_thread_with_master_key(new, &data_key("user-data"), Some(&master_key), 1)
        .unwrap();
    log.append(
        "alice",
        thread.id,
        &run_key,
        &[NewRecord {
            kind: 1,
            plaintext: b"persisted server-managed event".to_vec(),
        }],
        Durability::Immediate,
        2,
    )
    .unwrap();
    drop(run_key);
    drop(log);

    let reopened = AgentLog::open(dir.path()).unwrap();
    let unlocked = reopened
        .unlock_server_managed("alice", thread.id, &master_key)
        .unwrap();
    let records = reopened.read("alice", thread.id, &unlocked, 0, 1).unwrap();
    assert_eq!(records[0].plaintext, b"persisted server-managed event");
}

#[test]
fn server_managed_is_rejected_without_master_key() {
    let (_dir, log) = log();
    let mut new = new_thread("alice");
    new.custody = CustodyMode::ServerManaged;
    assert_eq!(
        log.create_thread_with_master_key(new, &data_key("k"), None, 1).unwrap_err(),
        LogError::Unsupported
    );
}

#[test]
fn delete_by_other_owner_leaves_thread_intact() {
    let (_dir, log) = log();
    let (thread, key) = log
        .create_thread(new_thread("alice"), &data_key("k"), 1)
        .unwrap();
    log.set_title("alice", thread.id, &key, "secret").unwrap();
    log.append(
        "alice",
        thread.id,
        &key,
        &[NewRecord {
            kind: 1,
            plaintext: vec![7],
        }],
        Durability::Immediate,
        2,
    )
    .unwrap();
    assert!(!log.delete_thread("bob", thread.id).unwrap());
    assert_eq!(log.read("alice", thread.id, &key, 0, 10).unwrap().len(), 1);
    assert_eq!(
        log.title("alice", thread.id, &key).unwrap().as_deref(),
        Some("secret")
    );
}
