//! Account and privacy actions as the page runs them: `static/login.js`
//! whole in a fake page, logout and privacy changes through the real
//! `static/chat-privacy.js` unit.
use std::path::Path;
use std::process::Command;

fn run_case(case: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let run = Command::new("node")
        .arg(root.join("chatbot-server/tests/fixtures/account_privacy_ui_test.js"))
        .arg(case)
        .arg(root.join("static/login.js"))
        .arg(root.join("static/chat-privacy.js"))
        .output()
        .expect("test image must provide Node for browser behavior tests");
    assert!(run.status.success(), "{case}: {}", String::from_utf8_lossy(&run.stderr));
}

#[test]
fn fallback_after_prior_derived_login_does_not_submit_stale_storage_key() {
    run_case("login");
}

#[test]
fn forget_failure_preserves_cached_account_and_does_not_claim_removed() {
    run_case("forget");
}

#[test]
fn logout_this_computer_forgets_the_account_only_after_the_revoke_succeeds() {
    run_case("logout");
}

#[test]
fn privacy_changes_confirm_wider_access_and_apply_only_the_saved_level() {
    run_case("privacy");
}
