//! Shared test binary for `chatbot-server` tests that change process-global
//! state: `TestWorkspace` (cwd, `HOST_DATA_DIR`, `OPENAI_API_KEY`, config and
//! rate-limiter resets), provider env vars, the global error counter and
//! log capture. Run one module with `--test stateful --filter <module>::`.
//!
//! Every test takes `common::test_lock()` for its whole body. The lock
//! restores the baseline environment and clears the error counter, so tests
//! do not see each other's leftovers.
//!
//! Files that assert first initialisation of a process-global store need a
//! fresh process and stay top-level targets:
//! - `router_identity_composition`: the global HTTP session store freezes its
//!   timeout at first use.
//! - `router_chat_service_isolation`: the global chat session store freezes
//!   its default prompt at first use.

#[path = "../common/mod.rs"]
mod common;

mod agent_connection_receipts;
mod agent_connections;
mod audit_http;
mod audit_sets;
mod audit_generation;
mod audit_ratelimit;
mod audit_followup;
mod audit_r2_server;
mod audit_r3_enc_key;
mod audit_tests_rate_paths;
mod auth_hash_offload;
mod auth_rejections;
mod busy_generation_reconnect;
mod chat;
mod chat_route_rejections;
mod client_derivation;
mod client_logs;
mod client_logs_session_sweep;
mod csp;
mod csrf_bypass;
mod data_request_context_boundary;
mod delete_message;
mod edit_message;
mod enc_key_auth;
mod enc_key_cookies_boundary;
mod enc_key_validation_boundary;
mod expired_session;
mod expired_session_save;
mod fork_set;
mod generation_dispatch;
mod generation_error_ownership;
mod generation_lease_boundary;
mod history_read_cost;
mod history_robustness;
mod home;
mod http_session_store_growth;
mod llm_client_reuse;
mod load_set_history;
mod login;
mod logout;
mod memory;
mod memory_limit;
mod mutation_mirror_boundary;
mod operation_receipt_transport;
mod preferences;
mod prepare_history_boundary;
mod prepare_policy_boundary;
mod prepare_validation_boundary;
mod privacy_policy;
mod provider_config_isolation;
mod provider_log_privacy;
mod provider_messages;
mod provider_sse_utf8;
mod rate_limit;
mod regenerate;
mod remember_login;
mod request_config_isolation;
mod request_context_boundary;
mod reset_chat;
mod router_account_service_isolation;
mod router_identity_isolation;
mod router_resource_isolation;
mod search;
mod search_truncation;
mod server_owned_generations;
mod session_identity_boundary;
mod session_operation_error_boundary;
mod session_purge;
mod set_privacy;
mod set_rejections;
mod sets;
mod sets_auth;
mod signup;
mod stt;
mod tts;
mod tts_backend_boundary;
mod tts_rate_policy_isolation;
mod tts_stream_rate_budget;
mod voice_privacy;
mod workspace_isolation;
