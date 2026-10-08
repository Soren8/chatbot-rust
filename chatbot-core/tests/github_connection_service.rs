use chatbot_core::account_service::AccountService;
use chatbot_core::enc_key::EncryptionKey;
use chatbot_core::github_connections::{
    GithubConnectionError, GithubConnectionInput, GithubConnectionKind, GithubConnectionPatch,
    GithubConnectionService, GithubCredential,
};
use redb::{Database, ReadableTable, TableDefinition};

fn setup() -> (tempfile::TempDir, EncryptionKey, GithubConnectionService) {
    let tmp = tempfile::tempdir().unwrap();
    let accounts =
        AccountService::with_root_and_secret(tmp.path().join("accounts"), "test-hmac-secret");
    let key = EncryptionKey::from_header_value("dGVzdC1rZXktbWF0ZXJpYWwtMTIzNDU2Nzg5MDEyMzQ1Ng==")
        .unwrap();
    let users = accounts.users().unwrap();
    for name in ["alice", "bob"] {
        users.ensure_key_verifier(name, key.as_bytes()).unwrap();
    }
    let service = GithubConnectionService::open(tmp.path(), accounts).unwrap();
    (tmp, key, service)
}

fn app_input() -> GithubConnectionInput {
    GithubConnectionInput {
        name: "Personal installation".into(),
        account_login: "alice-dev".into(),
        kind: GithubConnectionKind::App {
            installation_id: 42,
        },
        token: String::new(),
    }
}

fn token_input(token: &str) -> GithubConnectionInput {
    GithubConnectionInput {
        name: "Personal token".into(),
        account_login: "alice-dev".into(),
        kind: GithubConnectionKind::Token,
        token: token.into(),
    }
}

#[test]
fn create_list_and_credentials_keep_token_private() {
    let (_tmp, key, service) = setup();
    let app = service.create("alice", &key, app_input()).unwrap();
    let token_value = "ghp-private-token-value";
    let token = service
        .create("alice", &key, token_input(token_value))
        .unwrap();
    assert!(!app.has_token);
    assert!(token.has_token);
    let list = service.list("alice", &key).unwrap();
    assert_eq!(list.len(), 2);
    assert!(!format!("{list:?}").contains(token_value));
    let (_, credential) = service.credential("alice", &key, token.id).unwrap();
    assert!(!format!("{credential:?}").contains(token_value));
    match credential {
        GithubCredential::Token(value) => assert_eq!(&*value, token_value),
        _ => panic!("expected token"),
    }
    let (_, credential) = service.credential("alice", &key, app.id).unwrap();
    assert!(matches!(credential, GithubCredential::Installation(42)));
}

#[test]
fn owner_and_key_are_enforced() {
    let (_tmp, key, service) = setup();
    let created = service
        .create("alice", &key, token_input("secret"))
        .unwrap();
    assert!(service.list("bob", &key).unwrap().is_empty());
    assert_eq!(
        service.credential("bob", &key, created.id).err(),
        Some(GithubConnectionError::NotFound)
    );
    assert_eq!(
        service
            .update("bob", &key, created.id, 1, GithubConnectionPatch::default())
            .err(),
        Some(GithubConnectionError::NotFound)
    );
    assert_eq!(
        service.delete("bob", &key, created.id, 1),
        Err(GithubConnectionError::NotFound)
    );
    let wrong_key = EncryptionKey::from_header_value("other-key").unwrap();
    assert_eq!(
        service.list("alice", &wrong_key).err(),
        Some(GithubConnectionError::InvalidKey)
    );
    assert_eq!(
        service.credential("alice", &wrong_key, created.id).err(),
        Some(GithubConnectionError::InvalidKey)
    );
}

#[test]
fn revisions_and_patch_kind_are_enforced() {
    let (_tmp, key, service) = setup();
    let created = service.create("alice", &key, app_input()).unwrap();
    assert_eq!(
        service
            .update(
                "alice",
                &key,
                created.id,
                0,
                GithubConnectionPatch::default()
            )
            .err(),
        Some(GithubConnectionError::Conflict {
            current_revision: 1
        })
    );
    assert_eq!(
        service.delete("alice", &key, created.id, 0),
        Err(GithubConnectionError::Conflict {
            current_revision: 1
        })
    );
    assert_eq!(
        service
            .update(
                "alice",
                &key,
                created.id,
                1,
                GithubConnectionPatch {
                    token: Some("not-allowed".into()),
                    ..Default::default()
                }
            )
            .err(),
        Some(GithubConnectionError::InvalidInput)
    );
    let updated = service
        .update(
            "alice",
            &key,
            created.id,
            1,
            GithubConnectionPatch {
                name: Some("Renamed".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(updated.revision, 2);
    assert_eq!(updated.name, "Renamed");
}

#[test]
fn validates_logins_and_kind_credentials() {
    let (_tmp, key, service) = setup();
    for login in ["-abc", "a b", &"a".repeat(40)] {
        let mut input = token_input("valid-token");
        input.account_login = login.into();
        assert_eq!(
            service.create("alice", &key, input).err(),
            Some(GithubConnectionError::InvalidInput)
        );
    }
    let mut app = app_input();
    app.token = "unexpected".into();
    assert_eq!(
        service.create("alice", &key, app).err(),
        Some(GithubConnectionError::InvalidInput)
    );
    assert_eq!(
        service
            .create("alice", &key, token_input("has whitespace"))
            .err(),
        Some(GithubConnectionError::InvalidInput)
    );
}

#[test]
fn ciphertext_byte_flip_is_rejected() {
    let (tmp, key, service) = setup();
    let created = service
        .create("alice", &key, token_input("tamper-target-token"))
        .unwrap();
    drop(service);
    let db = Database::create(tmp.path().join("github_connections/redb")).unwrap();
    let records: TableDefinition<&[u8], &[u8]> = TableDefinition::new("github_connections");
    let tx = db.begin_write().unwrap();
    {
        let mut table = tx.open_table(records).unwrap();
        let mut value = table
            .get(created.id.as_bytes().as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        let owner_len = u16::from_le_bytes([value[0], value[1]]) as usize;
        let ciphertext_start = 2 + owner_len + 8 + 12;
        value[ciphertext_start] ^= 1;
        table
            .insert(created.id.as_bytes().as_slice(), value.as_slice())
            .unwrap();
    }
    tx.commit().unwrap();
    drop(db);
    let accounts =
        AccountService::with_root_and_secret(tmp.path().join("accounts"), "test-hmac-secret");
    let reopened = GithubConnectionService::open(tmp.path(), accounts).unwrap();
    assert_eq!(
        reopened.credential("alice", &key, created.id).err(),
        Some(GithubConnectionError::Corrupt)
    );
}

#[test]
fn per_user_limit_and_check_cache_invalidation() {
    let (_tmp, key, service) = setup();
    let created = service
        .create("alice", &key, token_input("first-token"))
        .unwrap();
    let check = service
        .record_check(
            "alice",
            &key,
            created.id,
            1,
            "reachable".into(),
            Some("alice-dev".into()),
        )
        .unwrap();
    assert_eq!(
        service.last_check("alice", &key, created.id).unwrap(),
        Some(check)
    );
    let updated = service
        .update(
            "alice",
            &key,
            created.id,
            1,
            GithubConnectionPatch {
                name: Some("Renamed".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(
        service
            .last_check("alice", &key, created.id)
            .unwrap()
            .is_none()
    );
    for _ in 1..16 {
        service
            .create("alice", &key, token_input("another-token"))
            .unwrap();
    }
    assert_eq!(
        service
            .create("alice", &key, token_input("seventeenth-token"))
            .err(),
        Some(GithubConnectionError::LimitReached)
    );
    assert_eq!(updated.revision, 2);
}
