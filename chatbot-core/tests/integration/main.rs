//! Shared integration-test binary for `chatbot-core`. Run one former test file
//! with `--test integration --filter <module>::`.
//!
//! Every module here leaves process-global state alone: no environment or
//! current-directory changes, no `config::reset`, and no assertions on global
//! counters or first initialisation. Tests that change global state live in
//! the `stateful` binary; `http_identity_lazy_init` stays a top-level target
//! because it asserts first initialisation of the global session store.

mod agent_connection_service;
mod agent_egress;
mod chat_service_isolation;
mod chat_service_lazy_history;
mod chat_session_isolation;
mod crypto_key_material;
mod finalize_outcome_boundary;
mod generation_lease_ownership;
mod history_cache_key;
mod history_snapshot_boundary;
mod http_identity_isolation;
mod live_helper_contracts;
mod model_image_bounds;
mod mutation_mirror_boundary;
mod privacy_policy;
mod prompt_input_boundary;
mod remember_family_authorization;
mod session_operation_errors;
mod user_store_concurrency;
mod user_store_first_enrollment;
