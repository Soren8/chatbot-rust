use chatbot_core::session::{self, SessionPurgeStats};
use std::env;

use crate::common;

#[tokio::test]
async fn purge_expired_sessions_keeps_active_chat_sessions() {
    let _guard = common::test_lock();
    env::set_var("SECRET_KEY", "integration_test_secret");

    let config = r#"
llms:
  - provider_name: "default"
    type: "openai"
    model_name: "gpt-test"
    base_url: "https://api.openai.com/v1"
    api_key: "${OPENAI_API_KEY}"
    context_size: 4096
"#;

    let _workspace = common::TestWorkspace::with_config(config);

    let bootstrap = session::prepare_home_context(None).expect("bootstrap session");
    let active_history = vec![("active user".to_string(), "active assistant".to_string())];
    session::update_session_history(&bootstrap.session_id, &active_history);
    assert_eq!(
        session::session_history(&bootstrap.session_id),
        active_history,
        "seeded active chat history must exist before purge"
    );

    let stats = session::purge_expired_sessions();
    assert_eq!(
        stats.chat_sessions_removed, 0,
        "active chat session should not be purged: {stats:?}"
    );
    assert_eq!(
        session::session_history(&bootstrap.session_id),
        active_history,
        "active chat history must remain unchanged after purge"
    );
}

#[test]
fn session_purge_stats_total_removed_sums_components() {
    let _guard = common::test_lock();
    let stats = SessionPurgeStats {
        http_sessions_removed: 2,
        chat_sessions_removed: 3,
    };
    assert_eq!(stats.total_removed(), 5);
}
