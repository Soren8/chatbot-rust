//! Key, salt and nonce material comes from its inputs or the RNG: sealed data
//! opens only under the key that sealed it, the same plaintext never seals to
//! the same bytes twice, and every account gets its own persistent salt.

use chatbot_core::enc_key::EncryptionKey;
use chatbot_core::history::HistoryService;
use chatbot_core::operation_receipt::{OperationId, OperationRequest, Receipt, ReceiptOutcome};
use chatbot_core::user_store::UserStore;
use serde_json::json;

fn key(value: &str) -> EncryptionKey {
    EncryptionKey::from_header_value(value).expect("valid test key")
}

#[test]
fn history_sets_open_only_under_the_key_that_sealed_them() {
    let root = tempfile::tempdir().unwrap();
    let history =
        HistoryService::open_with_data_dir(root.path().join("history.redb"), root.path(), "prompt")
            .unwrap();
    let owner = key("history-owner-key");
    history.create_set("alice", "Private plans", &owner).unwrap();

    let names: Vec<_> = history
        .list_sets("alice", &owner)
        .unwrap()
        .into_iter()
        .map(|set| set.display_name)
        .collect();
    assert!(names.iter().any(|name| name == "Private plans"), "{names:?}");

    if let Ok(sets) = history.list_sets("alice", &key("history-other-key")) {
        assert!(
            sets.iter().all(|set| set.display_name != "Private plans"),
            "another key must not decrypt the set name"
        );
    }
}

#[test]
fn receipts_use_fresh_nonces_and_open_only_under_their_key() {
    let id = OperationId::parse("receipt-operation-0001").unwrap();
    let request = OperationRequest::new(id.clone(), "/create_set", &json!({"set_name": "x"}));
    let receipt = Receipt::new(&request, ReceiptOutcome::Applied, 200, b"{\"ok\":1}".to_vec(), 7);
    let owner = key("receipt-owner-key");

    let first = receipt.seal("user:alice", &owner).unwrap();
    let second = receipt.seal("user:alice", &owner).unwrap();
    assert_ne!(first, second, "the same receipt must seal to different bytes");
    assert_ne!(first[..12], second[..12], "each seal needs a fresh nonce");

    for blob in [&first, &second] {
        let opened = Receipt::open("user:alice", &id, blob, &owner).unwrap();
        assert_eq!(opened.body, b"{\"ok\":1}");
        assert!(opened.matches(&request));
    }
    assert!(Receipt::open("user:alice", &id, &first, &key("receipt-other-key")).is_err());
    assert!(Receipt::open("user:bob", &id, &first, &owner).is_err());
}

#[test]
fn each_account_gets_its_own_persistent_salt() {
    let root = tempfile::tempdir().unwrap();
    let store = UserStore::open(root.path()).unwrap();
    let alice = store.derive_encryption_key("alice", "same password").unwrap();
    let bob = store.derive_encryption_key("bob", "same password").unwrap();
    assert_ne!(alice, bob, "the same password must derive different keys per account");

    let reopened = UserStore::open(root.path()).unwrap();
    assert_eq!(
        reopened.derive_encryption_key("alice", "same password").unwrap(),
        alice,
        "a salt is created once and reused"
    );
    assert_ne!(
        reopened.derive_encryption_key("alice", "other password").unwrap(),
        alice
    );
}
