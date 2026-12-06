//! Encrypted receipts in the connection database's mutation transaction.
use redb::{ReadTransaction, WriteTransaction, ReadableTable, TableDefinition};
use crate::{agent_connections::ConnectionError, enc_key::EncryptionKey, operation_receipt::{OperationId, Receipt}};

const RECEIPTS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("connection_receipts");
fn scope(owner: &str, id: &OperationId) -> String { format!("{owner}\0{}", id.as_str()) }

pub fn read(tx: &ReadTransaction, owner: &str, id: &OperationId, key: &EncryptionKey, now: u64) -> Result<Option<Receipt>, ConnectionError> {
    let table = match tx.open_table(RECEIPTS) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(_) => return Err(ConnectionError::Storage),
    };
    let value = table.get(scope(owner, id).as_str()).map_err(|_| ConnectionError::Storage)?;
    value.map(|value| Receipt::open(owner, id, value.value(), key).map_err(|_| ConnectionError::Corrupt))
        .transpose().map(|receipt| receipt.filter(|receipt| !receipt.expired(now)))
}

pub fn write(tx: &WriteTransaction, owner: &str, receipt: &Receipt, key: &EncryptionKey, now: u64) -> Result<(), ConnectionError> {
    let mut table = tx.open_table(RECEIPTS).map_err(|_| ConnectionError::Storage)?;
    let prefix = format!("{owner}\0");
    // `&str` keys order bytewise, so `{owner}\x01` is the first key past every `{owner}\0…` key.
    let end = format!("{owner}\x01");
    let mut expired = Vec::new();
    for row in table.range(prefix.as_str()..end.as_str()).map_err(|_| ConnectionError::Storage)? {
        let (name, blob) = row.map_err(|_| ConnectionError::Storage)?;
        if let Some(id) = name.value().strip_prefix(&prefix) {
            let id = OperationId::parse(id).map_err(|_| ConnectionError::Corrupt)?;
            if Receipt::open(owner, &id, blob.value(), key).map_err(|_| ConnectionError::Corrupt)?.expired(now) {
                expired.push(name.value().to_owned());
            }
        }
    }
    for name in expired { table.remove(name.as_str()).map_err(|_| ConnectionError::Storage)?; }
    let blob = receipt.seal(owner, key).map_err(|_| ConnectionError::Corrupt)?;
    table.insert(scope(owner, &receipt.operation_id).as_str(), blob.as_slice()).map_err(|_| ConnectionError::Storage)?;
    Ok(())
}

#[cfg(test)]
mod audit_r2_receipts_tests {
    use redb::{Database, ReadableDatabase};

    use super::*;
    use crate::operation_receipt::{OperationRequest, ReceiptOutcome, RECEIPT_TTL_SECS};

    const T0: u64 = 1_000_000;
    const ID: &str = "op-shared-0000000001";
    // "an" < "ann" < "ann-x" < "anna" < "bob" as keys: "ann\0" < "ann-" < "anna".
    const OWNERS: [&str; 5] = ["an", "ann", "ann-x", "anna", "bob"];

    fn open_db() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::create(dir.path().join("receipts.redb")).unwrap();
        (dir, db)
    }
    fn key(owner: &str) -> EncryptionKey { EncryptionKey::from_header_value(&format!("key-of-{owner}")).unwrap() }
    fn id(value: &str) -> OperationId { OperationId::parse(value).unwrap() }
    fn receipt(op: &str, owner: &str, created_at: u64) -> Receipt {
        let request = OperationRequest::new(id(op), "/route", &serde_json::json!({ "owner": owner }));
        Receipt::new(&request, ReceiptOutcome::Applied, 200, owner.as_bytes().to_vec(), created_at)
    }
    fn put(db: &Database, owner: &str, receipt: &Receipt, now: u64) -> Result<(), ConnectionError> {
        let tx = db.begin_write().unwrap();
        let result = write(&tx, owner, receipt, &key(owner), now);
        tx.commit().unwrap();
        result
    }
    fn get(db: &Database, owner: &str, op: &str, now: u64) -> Option<Receipt> {
        let tx = db.begin_read().unwrap();
        read(&tx, owner, &id(op), &key(owner), now).unwrap()
    }
    fn raw_insert(db: &Database, name: &str, blob: &[u8]) {
        let tx = db.begin_write().unwrap();
        tx.open_table(RECEIPTS).unwrap().insert(name, blob).unwrap();
        tx.commit().unwrap();
    }
    fn raw_keys(db: &Database) -> Vec<String> {
        let tx = db.begin_read().unwrap();
        let table = tx.open_table(RECEIPTS).unwrap();
        let keys = table.iter().unwrap().map(|row| row.unwrap().0.value().to_owned()).collect();
        keys
    }

    #[test]
    fn audit_r2_receipts_each_owner_sees_only_its_own_receipts() {
        let (_dir, db) = open_db();
        for owner in OWNERS { put(&db, owner, &receipt(ID, owner, T0), T0).unwrap(); }
        for owner in OWNERS {
            let found = get(&db, owner, ID, T0).unwrap();
            assert_eq!(found.body, owner.as_bytes());
            assert_eq!(found.operation_id, id(ID));
        }
        let only_anna = "op-only-anna-000001";
        put(&db, "anna", &receipt(only_anna, "anna", T0), T0).unwrap();
        for owner in ["an", "ann", "ann-x", "bob"] { assert!(get(&db, owner, only_anna, T0).is_none()); }
        assert!(get(&db, "anna", only_anna, T0).is_some());
    }

    #[test]
    fn audit_r2_receipts_expiry_is_scoped_to_the_writing_owner() {
        let (_dir, db) = open_db();
        let old = "op-old-00000000001";
        let new = "op-new-00000000001";
        for owner in OWNERS { put(&db, owner, &receipt(old, owner, T0), T0).unwrap(); }
        let later = T0 + RECEIPT_TTL_SECS;
        put(&db, "ann", &receipt(new, "ann", later), later).unwrap();
        let keys = raw_keys(&db);
        assert!(!keys.contains(&format!("ann\0{old}")));
        assert!(keys.contains(&format!("ann\0{new}")));
        for owner in ["an", "ann-x", "anna", "bob"] {
            assert!(keys.contains(&format!("{owner}\0{old}")), "{owner} receipt was swept");
            assert!(get(&db, owner, old, T0).is_some());
        }
        assert!(get(&db, "ann", new, later).is_some());
    }

    #[test]
    fn audit_r2_receipts_unexpired_receipts_of_the_writer_are_kept() {
        let (_dir, db) = open_db();
        let first = "op-first-000000001";
        put(&db, "ann", &receipt(first, "ann", T0), T0).unwrap();
        let almost = T0 + RECEIPT_TTL_SECS - 1;
        put(&db, "ann", &receipt("op-second-00000001", "ann", almost), almost).unwrap();
        assert!(get(&db, "ann", first, almost).is_some());
        assert!(get(&db, "ann", first, T0 + RECEIPT_TTL_SECS).is_none());
    }

    #[test]
    fn audit_r2_receipts_other_owners_rows_are_not_decrypted() {
        let (_dir, db) = open_db();
        put(&db, "ann", &receipt(ID, "ann", T0), T0).unwrap();
        for owner in ["an", "ann-x", "anna", "bob"] {
            raw_insert(&db, &format!("{owner}\0{ID}"), b"not a sealed receipt for anyone at all");
            raw_insert(&db, &format!("{owner}\0bad id"), b"x");
        }
        raw_insert(&db, "ann-", b"x");
        raw_insert(&db, "ann", b"x");
        put(&db, "ann", &receipt("op-next-0000000001", "ann", T0), T0 + RECEIPT_TTL_SECS).unwrap();
        assert!(get(&db, "ann", "op-next-0000000001", T0).is_some());
        assert!(!raw_keys(&db).contains(&format!("ann\0{ID}")));
        assert_eq!(raw_keys(&db).len(), 11);
    }

    #[test]
    fn audit_r2_receipts_writer_corrupt_rows_still_fail() {
        let (_dir, db) = open_db();
        raw_insert(&db, &format!("ann\0{ID}"), b"not a sealed receipt for anyone at all");
        assert_eq!(put(&db, "ann", &receipt("op-next-0000000001", "ann", T0), T0), Err(ConnectionError::Corrupt));
        let (_dir, db) = open_db();
        raw_insert(&db, "ann\0bad id", b"x");
        assert_eq!(put(&db, "ann", &receipt("op-next-0000000001", "ann", T0), T0), Err(ConnectionError::Corrupt));
        let (_dir, db) = open_db();
        put(&db, "anna", &receipt(ID, "anna", T0), T0).unwrap();
        let tx = db.begin_write().unwrap();
        assert_eq!(write(&tx, "ann", &receipt(ID, "ann", T0), &key("anna"), T0), Ok(()));
        drop(tx);
        put(&db, "ann", &receipt(ID, "ann", T0), T0).unwrap();
        let tx = db.begin_write().unwrap();
        assert_eq!(write(&tx, "ann", &receipt("op-next-0000000001", "ann", T0), &key("anna"), T0), Err(ConnectionError::Corrupt));
    }
}
