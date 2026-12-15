//! Shared integration-test binary for `chatbot-server`. Run one former test
//! file with `--test integration --filter <module>::`.
//!
//! Every module here leaves process-global state alone: no `TestWorkspace`,
//! no environment or current-directory changes, no `config`/`rate_limit`
//! resets, and no assertions on the global error counter or captured logs.
//!
//! Tests that change process-global state live in the `stateful` binary,
//! serialised by `common::test_lock()`; tests that need a fresh process stay
//! top-level `tests/<file>.rs` targets (see `stateful/main.rs`).

#[path = "../common/mod.rs"]
mod common;

mod account_privacy_ui;
mod activity_sync;
mod audit_tests_generations;
mod audit_tests_idor;
mod browser_glue;
mod chat_renderer_boundary;
mod client_log_reporting;
mod conversation_mutation_feedback;
mod conversation_request_application;
mod conversation_request_binding;
mod conversation_state;
mod credential_crypto;
mod credential_metadata;
mod csrf_route_table;
mod desktop_playback_cancellation;
mod distribution;
mod dns_sidecar_unit;
mod docker_build;
mod finalize_stream_boundary;
mod fork_operation_boundaries;
mod fork_receipt_parity;
mod generate_connection_recovery;
mod health;
mod history_mutation_resend;
mod http_errors;
mod image_safety;
mod ip_extraction;
mod js_syntax;
mod native_audio_wav;
mod native_vad_speech_like;
mod operation_receipts;
mod page_chat;
mod phase3_client_characterization;
mod playback_source_boundary;
mod remote_control;
mod provider_timeouts;
mod server_settings_entry;
mod session_client;
mod settle_guard;
mod static_assets;
mod stream_decoder;
mod tts_download_queue;
mod tts_sentence_boundaries;
mod voice_capture_boundary;
mod voice_events;
mod voice_http_real_path;
mod voice_lifecycle;
mod voice_mode_reliability;
mod voice_service_lifecycle;
mod voice_text_boundary;
mod voice_text_sanitize_html;
