use std::convert::Infallible;

use anyhow::Result;
use async_stream::stream;
use axum::{
    body,
    body::Body,
    http::{header, Request, Response, StatusCode},
};
use bytes::Bytes;
use chatbot_core::{
    chat,
    session::RegenerateRequestData,
};
use futures_util::StreamExt;
use serde::Deserialize;
use tracing::{debug, error};

use crate::chat_utils::{
    error_as_saved_chat_turn_with_service, map_prepare_error, render_finalize_outcome,
    StreamCompletionGuard,
};
use crate::chat::{forward_provider_stream, saved_provider_error_response};
use crate::http_error::{
    api_error, api_error_json, map_body_read_err, map_json_parse_err, map_response_build_err,
    map_session_err, HttpError,
};
use crate::providers::generation::{
    build_provider_with_generation, map_core_messages,
};
use crate::services::AppServices;

#[derive(Deserialize)]
struct RegenerateRequest {
    message: String,
    #[serde(default)]
    system_prompt: Option<String>,
    #[serde(default)]
    set_name: Option<String>,
    #[serde(default)]
    set_id: Option<String>,
    #[serde(default)]
    model_name: Option<String>,
    #[serde(default)]
    encrypted: Option<bool>,
    #[serde(default)]
    pair_index: Option<i32>,
    #[serde(default)]
    web_search: Option<bool>,
    #[serde(default)]
    save_thoughts: Option<bool>,
    #[serde(default)]
    send_thoughts: Option<bool>,
    #[serde(default)]
    repeat_system_prompt: Option<bool>,
}

pub async fn handle_regenerate(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    if request.headers().get("X-Generation-Mode").is_some_and(|v| v == "durable") {
        return crate::generations::admit(request, "regenerate").await;
    }
    handle_regenerate_legacy(request).await
}

pub(crate) async fn handle_regenerate_legacy(
    request: Request<Body>,
) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let feedback = parts.extensions.get::<crate::generations::GenerationFeedback>().cloned();
    let identity = services.identity().clone();
    let chat = services.chat().clone();
    let generation = services.generation_deps();
    let headers = parts.headers;

    let body_bytes = body::to_bytes(body, 5 * 1024 * 1024)
        .await
        .map_err(|err| map_body_read_err(err, "regenerate::post"))?;

    let payload: RegenerateRequest = serde_json::from_slice(&body_bytes)
        .map_err(|err| map_json_parse_err(err, "regenerate::post"))?;

    let cookie_header = crate::request_context::extract_cookie(&headers);
    let csrf_token = crate::request_context::extract_csrf(&headers);

    let csrf_valid = identity
        .validate_csrf_token(cookie_header.as_deref(), csrf_token)
        .map_err(|err| map_session_err(err, "regenerate::post::csrf"))?;

    if !csrf_valid {
        return Err(api_error(StatusCode::UNAUTHORIZED, "Invalid or missing CSRF token"));
    }

    if chatbot_core::chat_images::contains_svg_attachment(&payload.message) {
        return Err(api_error(StatusCode::BAD_REQUEST, "SVG images are not supported"));
    }

    let data_context = crate::request_context::DataRequestContext::resolve(
        &identity,
        &headers,
        cookie_header.as_deref(),
        "regenerate::post::session",
    )?;
    // Still unverified: core prepare owns key validation.
    let (session_context, encryption_key) = data_context.into_unverified_parts();

    let mut selected_model = payload.model_name.clone().unwrap_or_default();

    let provider_config = match generation.get_provider_config(if selected_model.is_empty() {
        None
    } else {
        Some(selected_model.as_str())
    }) {
        Some(config) => config,
        None => {
            let model = if selected_model.is_empty() {
                "<default>"
            } else {
                selected_model.as_str()
            };
            error!(model = %model, "requested model not found");
            if feedback.is_some() {
                return Err(api_error(StatusCode::BAD_REQUEST, "requested model not found"));
            }
            if !payload.message.trim().is_empty() {
                return error_as_saved_chat_turn_with_service(&chat,
                    &session_context,
                    payload.set_name.as_deref(),
                    &payload.message,
                    "requested model not found",
                    encryption_key.as_ref(),
                    None,
                );
            }
            return Err(api_error(StatusCode::BAD_REQUEST, "requested model not found"));
        }
    };

    if selected_model.is_empty() {
        selected_model = provider_config.provider_name.clone();
    }

    let provider_type = provider_config.provider_type.to_lowercase();
    if provider_type != "openai" && provider_type != "xai" {
        error!(
            model = %selected_model,
            provider_type = %provider_type,
            "unsupported provider type for regenerate"
        );
        if feedback.is_some() { return Err(api_error(StatusCode::BAD_REQUEST, "unsupported provider type")); }
        if !payload.message.trim().is_empty() {
            return error_as_saved_chat_turn_with_service(&chat,
                &session_context,
                payload.set_name.as_deref(),
                &payload.message,
                "unsupported provider type",
                encryption_key.as_ref(),
                None,
            );
        }
        return Err(api_error(StatusCode::BAD_REQUEST, "unsupported provider type"));
    }

    let privacy_binding = if let Some(user) = session_context.username.as_deref() {
        chat.validate_encryption_key_for_user(user, encryption_key.as_ref())
            .map_err(crate::http_error::map_encryption_key_validation_err)?;
        let key = encryption_key.as_ref().expect("validated encryption key");
        let history = chat.history().map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "history unavailable"))?;
        // A missing set must follow the same saved-turn contract as other
        // prepare failures: with a nonempty message the error is returned as
        // a 200 assistant turn instead of a raw 400.
        let set_id = match crate::set_privacy_coordinator::resolve_content_set(&history, user, payload.set_id.as_deref(), payload.set_name.as_deref(), key) {
            Ok(id) => id,
            Err(chatbot_core::history::HistoryError::NotFound) if feedback.is_none() && !payload.message.trim().is_empty() => {
                return error_as_saved_chat_turn_with_service(&chat,
                    &session_context,
                    payload.set_name.as_deref(),
                    &payload.message,
                    "invalid set name",
                    encryption_key.as_ref(),
                    None,
                );
            }
            Err(err) => return Err(crate::set_privacy_coordinator::map_resolution_error(err)),
        };
        let permit = services.set_privacy().content(user, set_id).await;
        let level = history.privacy_level(user, set_id, key).map_err(crate::set_privacy_coordinator::map_resolution_error)?;
        Some((permit, set_id, level))
    } else { None };

    let (default_save_thoughts, default_send_thoughts) = generation.thoughts_defaults();
    let save_thoughts = payload.save_thoughts.unwrap_or(default_save_thoughts);
    let send_thoughts = payload.send_thoughts.unwrap_or(default_send_thoughts);

    let mut allow_native_search_fallback = true;
    if let Some((_, _, level)) = privacy_binding.as_ref() {
        allow_native_search_fallback = crate::set_privacy_coordinator::check_destination_eligibility(
            *level,
            services.config_source().destination_policy().as_deref(),
            &selected_model,
            provider_type.as_str(),
            provider_config.xai_search,
            payload.web_search.unwrap_or(false),
        )?;
    }

    if !crate::search_access::check_search_tier(
        &services,
        session_context.username.as_deref(),
        provider_type.as_str(),
        provider_config.xai_search,
        payload.web_search.unwrap_or(false),
    )? {
        allow_native_search_fallback = false;
    }

    if feedback.is_none()
        && payload.web_search.unwrap_or(false)
        && provider_type == "xai"
        && !provider_config.xai_search
        && !allow_native_search_fallback
        && generation.brave_client().is_none()
    {
        return Err(api_error_json(
            StatusCode::FORBIDDEN,
            serde_json::json!({"error":"privacy_restricted","destination":"native_search"}),
        ));
    }

    let request_data = RegenerateRequestData {
        message: payload.message.as_str(),
        system_prompt: payload.system_prompt.as_deref(),
        set_name: payload.set_name.as_deref(),
        set_id: payload.set_id.as_deref(),
        model_name: Some(selected_model.as_str()),
        encrypted: payload.encrypted.unwrap_or(false),
        pair_index: payload.pair_index,
        send_thoughts,
        repeat_system_prompt: payload.repeat_system_prompt.unwrap_or(false),
    };

    if session_context.username.is_none() {
        if let Some(feedback) = &feedback {
            // Guest durable admissions have no history snapshot for core to
            // compare; perform their zero-version check before session RAM
            // can accept an inline prompt.
            feedback.capture(None)?;
        }
    }

    let prepare = chat.regenerate_prepare_leased_with_expected_version(
        &session_context,
        &request_data,
        &provider_config,
        encryption_key.as_ref(),
        feedback.as_ref().map(|f| f.expected_version),
    );

    if let Some((_, set_id, captured_level)) = &privacy_binding {
        if prepare.context.as_ref().and_then(|ctx| ctx.prepare_capture.as_ref())
            .is_some_and(|capture| capture.set_id != *set_id || capture.privacy_level != *captured_level)
        {
            return Err(api_error_json(StatusCode::CONFLICT, serde_json::json!({"error":"version_conflict"})));
        }
    }

    if let Some(err) = prepare.error {
        if feedback.is_some() {
            if let (
                Some((_, set_id, _)),
                chatbot_core::session::PrepareError::History(
                    chatbot_core::session::PrepareHistoryError::Conflict { current_version },
                ),
            ) = (privacy_binding.as_ref(), &err)
            {
                return Err(api_error_json(
                    StatusCode::CONFLICT,
                    chatbot_core::history::HistoryService::version_conflict_body(
                        *set_id,
                        *current_version,
                    ),
                ));
            }
            return Err(crate::chat_utils::prepare_rejection(err));
        }
        return map_prepare_error(
            err,
            &chat,
            &session_context,
            payload.set_name.as_deref(),
            &payload.message,
            encryption_key.as_ref(),
        );
    }

    let context = prepare.context.ok_or_else(|| {
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "missing chat context")
    })?;
    if privacy_binding.is_some() && context.prepare_capture.is_none() {
        return Err(api_error(StatusCode::INTERNAL_SERVER_ERROR, "missing set privacy capture"));
    }
    if let Some(feedback) = &feedback {
        feedback.capture_prevalidated(context.prepare_capture.as_ref())?;
    }
    let privacy_permit = privacy_binding.map(|(permit, _, _)| permit);

    let insertion_index = prepare.insertion_index;

    // The lease settles this generation.
    let lease = prepare.lease.ok_or_else(|| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "missing generation lease",
        )
    })?;

    let provider = match build_provider_with_generation(
        provider_type.as_str(),
        &context.provider,
        &generation,
    ) {
        Ok(provider) => provider,
        Err(err) => {
            return saved_provider_error_response(&err, payload.message.chars().count(), insertion_index, "regenerate::setup_error", |assistant| {
                crate::chat::persist_setup_error(feedback.as_ref(), || lease.complete_regenerate_outcome(
                    context.set_name.as_str(), payload.message.as_str(), assistant,
                    insertion_index, encryption_key.as_ref(), context.prepare_capture.clone(),
                ));
            });
        }
    };

    // Prefer the capture's coalesced user text so a UI thumbnail is not
    // persisted (or sent to the model) in place of the stored full image.
    let user_message = context
        .prepare_capture
        .as_ref()
        .and_then(|c| c.replace_user_message.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| payload.message.clone());

    // Image decode/resize and stored-image decryption are blocking work.
    let ((context, user_message, prepared), opens) = tokio::task::spawn_blocking(move || {
        chatbot_core::history::cost::carry(|| {
            let prepared = chat::prepare_chat_messages(&context, user_message.as_str());
            (context, user_message, prepared)
        })
    })
    .await
    .map_err(|err| {
        error!(?err, "regenerate prompt preparation task failed");
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "prompt preparation failed")
    })?;
    chatbot_core::history::cost::absorb(opens);

    if prepared.was_truncated() {
        debug!(
            original_history_tokens = prepared.original_history_tokens,
            truncated_history_tokens = prepared.truncated_history_tokens,
            "regenerate history token metrics"
        );
    }

    let messages = map_core_messages(&prepared.messages);

    let provider_stream = match crate::chat::generation_stream(
        provider,
        context.provider.clone(),
        messages,
        payload.web_search.unwrap_or(false),
        allow_native_search_fallback,
        generation,
        feedback.is_some(),
    )
    .await
    {
        Ok(stream) => stream,
        Err(err) => {
            if err.downcast_ref::<crate::providers::generation::PrivacyRestrictedFallback>().is_some() {
                return Err(api_error_json(StatusCode::FORBIDDEN, serde_json::json!({"error":"privacy_restricted","destination":"native_search"})));
            }
            error!(?err, "provider stream setup failed");
            return saved_provider_error_response(&err, user_message.chars().count(), insertion_index, "regenerate::setup_error", |assistant| {
                crate::chat::persist_setup_error(feedback.as_ref(), || lease.complete_regenerate_outcome(
                    context.set_name.as_str(), user_message.as_str(), assistant,
                    insertion_index, encryption_key.as_ref(), context.prepare_capture.clone(),
                ));
            });
        }
    };

    let set_name_for_guard = context.set_name.clone();
    let user_message_for_guard = user_message.clone();
    let enc_for_guard = encryption_key.clone();
    let capture_for_guard = context.prepare_capture.clone();

    let feedback_for_guard = feedback.clone();
    let persist = move |final_response: &str| -> Result<Vec<String>, ()> {
        let outcome = lease.complete_regenerate_outcome(
            &set_name_for_guard, &user_message_for_guard, final_response, insertion_index,
            enc_for_guard.as_ref(), capture_for_guard.clone(),
        );
        if let Some(feedback) = &feedback_for_guard { feedback.finalized(&outcome); }
        Ok(render_finalize_outcome(&outcome))
    };
    let mut persist = Some(persist);
    let owned_guard = feedback.as_ref().map(|_| StreamCompletionGuard::new(save_thoughts, persist.take().expect("persist")));
    let stream = stream! {
        let _privacy_permit = privacy_permit;
        let guard = owned_guard.unwrap_or_else(|| StreamCompletionGuard::new(save_thoughts, persist.take().expect("persist")));

        let forwarded = forward_provider_stream(provider_stream, guard, true, feedback);
        futures_util::pin_mut!(forwarded);
        while let Some(chunk) = forwarded.next().await {
            yield chunk;
        }
    };

    let body_stream = stream.map(|bytes| Ok::<Bytes, Infallible>(bytes));

    let response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("X-Accel-Buffering", "no")
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONNECTION, "keep-alive")
        .body(Body::from_stream(body_stream))
        // The lease moved into the stream; dropping the body releases it
        // without persisting.
        .map_err(|err| map_response_build_err(err, "regenerate::post::response"))?;

    debug!("/regenerate request handled via Rust path");
    Ok(response)
}
