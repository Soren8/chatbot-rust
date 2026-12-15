//! Contract for `static/credential-crypto.js`: PBKDF2 derivation, AES-GCM
//! wrap-key generation/probe, data-key wrap/unwrap, PRF import/eval bytes and
//! base64 transforms, run against Node WebCrypto with an independent
//! pbkdf2Sync oracle and inside a realm with no ambient browser globals.

use std::path::Path;
use std::process::Command;

#[test]
fn credential_crypto_behavior() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/credential_crypto_test.js"))
        .arg(root.join("static/credential-crypto.js"))
        .output()
        .expect("test image must provide the JS behavior-test runtime");
    assert!(
        run.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
