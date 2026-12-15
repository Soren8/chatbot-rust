//! Cached-login slot metadata (`static/credential-metadata.js`) and the
//! `EncKey` store in `static/enc-key.js` wired to it and to the crypto unit.

use std::path::Path;
use std::process::Command;

fn run_fixture(fixture: &str, modules: &[&str]) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut command = Command::new("node");
    command.arg(root.join("chatbot-server/tests/fixtures").join(fixture));
    for module in modules {
        command.arg(root.join("static").join(module));
    }
    let run = command.output().expect("test image must provide Node");
    assert!(
        run.status.success(),
        "{fixture} failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn credential_metadata_behavior() {
    run_fixture("credential_metadata_test.js", &["credential-metadata.js"]);
}

/// One cached IndexedDB connection with read-only clean loads, scrubbed
/// legacy key material (PRF slots preserved), password unlock derived
/// through the crypto unit, and slot records that never hold the data key.
#[test]
fn enc_key_store_behavior() {
    run_fixture(
        "enc_key_idb_test.js",
        &["enc-key.js", "credential-metadata.js", "credential-crypto.js"],
    );
}
