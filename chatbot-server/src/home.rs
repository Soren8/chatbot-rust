use axum::{
    body::Body,
    http::{header, HeaderValue, Request, Response, StatusCode},
};
use chatbot_core::{account_service::AccountService, config::{PrivacyLevel, TtsAccess}, remember_store, session};
use minijinja::{context, AutoEscape, Environment};
use serde::Serialize;
use std::sync::OnceLock;
use tracing::warn;

use crate::http_error::{
    log_and_api_error, map_response_build_err, map_session_err, HttpError,
};
use crate::identity::RequestIdentity;
use crate::services::AppServices;

pub const SECURITY_CSP: &str = "default-src 'self'; base-uri 'self'; frame-ancestors 'none'; connect-src 'self'; img-src 'self' data: blob:; font-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' blob: 'wasm-unsafe-eval'; require-trusted-types-for 'script'; trusted-types chatbot default; media-src 'self' blob: data:";
const FREE_TIER: &str = "free";

#[derive(Serialize)]
struct FrontendModel {
    provider_name: String,
    tier: String,
    search: bool,
    privacy_level: PrivacyLevel,
    search_privacy_level: PrivacyLevel,
}

#[derive(Serialize)]
struct VoiceCapability {
    privacy_level: PrivacyLevel,
}

#[derive(Serialize)]
struct VoiceCapabilities {
    stt: VoiceCapability,
    tts: VoiceCapability,
    tts_access: &'static str,
}

struct RestoredSession {
    /// Cookie pair ("session=...") of the freshly minted session.
    session_cookie: String,
    /// Full Set-Cookie value for the rotated last-used remember token.
    remember_set_cookie: String,
    /// Full Set-Cookie value for the rotated per-account remember token.
    account_set_cookie: String,
}

/// Silent resume of a remembered session on app entry (`GET /`). After a
/// server restart the in-memory session store is empty; a valid remember
/// cookie restores the authenticated session so the user lands logged in.
/// Only runs for guest sessions — an authenticated visit never rotates the
/// token. `/login` deliberately does NOT auto-restore: that page is the
/// account-selection surface.
fn try_auto_restore(
    identity: &RequestIdentity,
    accounts: &AccountService,
    config: &chatbot_core::config_source::ConfigSource,
    cookie_header: Option<&str>,
    ip: &str,
) -> Option<RestoredSession> {
    let token = remember_store::extract_token(cookie_header)?;
    if identity
        .session_context(cookie_header)
        .ok()
        .and_then(|ctx| ctx.username)
        .is_some()
    {
        return None;
    }

    let store = accounts.remember().ok()?;
    match store.resume(Some(&token)) {
        Ok(remember_store::ResumeOutcome::Authenticated {
            username,
            replacement_token,
        }) => {
            let finalize = identity.finalize_login(cookie_header, &username).ok()?;
            let session_cookie = finalize
                .set_cookie
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_owned();
            if session_cookie.is_empty() {
                return None;
            }
            tracing::info!(username = %username, ip = %ip, "Session restored via remember token on app entry");
            // Each emitted cookie resolves CSRF at its own site.
            Some(RestoredSession {
                session_cookie,
                remember_set_cookie: remember_store::build_set_cookie_with_csrf(
                    &replacement_token,
                    config.csrf(),
                ),
                account_set_cookie: remember_store::build_account_set_cookie_with_csrf(
                    &username,
                    &replacement_token,
                    config.csrf(),
                ),
            })
        }
        Ok(remember_store::ResumeOutcome::Invalid) => {
            tracing::info!(
                "remember token presented but not valid (expired, revoked, or replayed)"
            );
            None
        }
        Err(err) => {
            warn!(?err, "remember token auto-restore failed");
            None
        }
    }
}

pub async fn handle_home(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let identity = services.identity().clone();
    let accounts = services.accounts().clone();
    let headers = request.headers();
    let ip = crate::request_context::get_ip(headers, request.extensions());
    let cookie_header = crate::request_context::extract_cookie(headers);

    let request_cookies = cookie_header.clone();
    let mut restored_cookies: Vec<String> = Vec::new();
    let mut cookie_header = cookie_header;
    if let Some(restored) = try_auto_restore(
        &identity,
        &accounts,
        &services.config_source(),
        cookie_header.as_deref(),
        &ip,
    ) {
        cookie_header = Some(restored.session_cookie);
        restored_cookies.push(restored.remember_set_cookie);
        restored_cookies.push(restored.account_set_cookie);
    }

    let bootstrap = identity
        .prepare_home_context(cookie_header.as_deref())
        .map_err(|err| map_session_err(err, "home::get"))?;

    if let Some(username) = bootstrap.username.as_deref() {
        restored_cookies.extend(
            crate::chat_utils::promote_enc_key_cookies_with_accounts_and_config(
                request_cookies.as_deref(),
                username,
                &accounts,
                &services.config_source(),
            ),
        );
    }

    let logged_in = bootstrap.username.is_some();
    let user_details = resolve_user_details(&accounts, bootstrap.username.as_deref());

    // One coherent capture at most: fully owned routers read no global
    // config, while any global dimension blends from a single live capture.
    let settings = services.home_settings(&user_details.tier);
    let default_prompt = settings.default_prompt;
    let save_thoughts = settings.save_thoughts;
    let send_thoughts = settings.send_thoughts;

    tracing::debug!(
        save_thoughts,
        send_thoughts,
        "rendering home template with config"
    );

    let policy = services.config_source().destination_policy();
    let available_models = build_available_models_from_summaries(settings.models, &services, policy.as_deref());
    let tts_access = match services.tts_policy().access() {
        TtsAccess::Anyone => "anyone",
        TtsAccess::Authenticated => "authenticated",
        TtsAccess::Premium => "premium",
    };
    let voice_capabilities = VoiceCapabilities {
        stt: VoiceCapability { privacy_level: policy.as_ref().map_or(PrivacyLevel::default_destination(), |p| p.stt) },
        tts: VoiceCapability { privacy_level: policy.as_ref().map_or(PrivacyLevel::default_destination(), |p| p.tts) },
        tts_access,
    };

    let agent_connections_enabled = bootstrap.username.as_deref().is_some_and(|username| {
        if services.connections().is_none() { return false; }
        let policy = chatbot_core::config::app_config().external_connections.clone();
        policy.enabled && policy.allowed_users.iter().any(|user| user == username)
            && accounts.users().and_then(|users| users.has_key_verifier(username)).unwrap_or(false)
    });
    let agent_runner_enabled = bootstrap.username.as_deref().is_some_and(|username| {
        services
            .runner_registry()
            .is_some_and(|registry| registry.allows(username))
    });
    let html = render_template(
        logged_in,
        &user_details,
        &available_models,
        &default_prompt,
        &bootstrap.csrf_token,
        save_thoughts,
        send_thoughts,
        &voice_capabilities,
        agent_connections_enabled,
        agent_runner_enabled,
    )
    .map_err(|err| {
        log_and_api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "template error",
            "home::get::render",
            err,
        )
    })?;

    build_response(html, bootstrap, restored_cookies)
}

struct UserDetails {
    username: Option<String>,
    tier: String,
    last_set: Option<String>,
    last_model: Option<String>,
    render_markdown: bool,
    autoplay_tts: bool,
    web_search: bool,
    voice_mode: bool,
}

fn resolve_user_details(accounts: &AccountService, username: Option<&str>) -> UserDetails {
    match username {
        Some(name) => {
            let store = match accounts.users() {
                Ok(store) => store,
                Err(err) => {
                    warn!(?err, "failed to open user store when resolving details");
                    return UserDetails {
                        username: Some(name.to_string()),
                        tier: FREE_TIER.to_string(),
                        last_set: None,
                        last_model: None,
                        render_markdown: true,
                        autoplay_tts: false,
                        web_search: false,
                        voice_mode: false,
                    };
                }
            };

            let tier = store.user_tier(name).unwrap_or_else(|err| {
                warn!(?err, "failed to load user tier; defaulting to free");
                FREE_TIER.to_string()
            });

            let (last_set, last_model, render_markdown, autoplay_tts, web_search, voice_mode) = store.user_preferences(name).unwrap_or_else(|err| {
                 warn!(?err, "failed to load user preferences");
                 (None, None, true, false, false, false)
            });

            UserDetails {
                username: Some(name.to_string()),
                tier,
                last_set,
                last_model,
                render_markdown,
                autoplay_tts,
                web_search,
                voice_mode,
            }
        }
        None => UserDetails {
            username: None,
            tier: FREE_TIER.to_string(),
            last_set: None,
            last_model: None,
            render_markdown: true,
            autoplay_tts: false,
            web_search: false,
            voice_mode: false,
        },
    }
}

fn build_available_models_from_summaries(
    summaries: Vec<crate::generation_deps::ProviderSummary>,
    services: &AppServices,
    policy: Option<&chatbot_core::config_source::DestinationPolicy>,
) -> Vec<FrontendModel> {
    summaries
        .into_iter()
        .map(|summary| {
            let classification = policy.and_then(|p| p.provider(&summary.provider_name));
            let native_search = services.generation_deps()
                .get_provider_config(Some(&summary.provider_name))
                .is_some_and(|provider| provider.provider_type == "xai" && provider.xai_search);
            FrontendModel {
                provider_name: summary.provider_name,
                tier: summary.tier,
                search: summary.search,
                privacy_level: classification.unwrap_or(PrivacyLevel::default_destination()),
                search_privacy_level: if native_search {
                    policy.map_or(PrivacyLevel::default_destination(), |p| p.xai_native_search)
                } else {
                    policy.map_or(PrivacyLevel::default_destination(), |p| p.brave_search)
                },
            }
        })
        .collect()
}

fn render_template(
    logged_in: bool,
    user_details: &UserDetails,
    available_models: &[FrontendModel],
    default_prompt: &str,
    csrf_token: &str,
    save_thoughts: bool,
    send_thoughts: bool,
    voice_capabilities: &VoiceCapabilities,
    agent_connections_enabled: bool,
    agent_runner_enabled: bool,
) -> Result<String, minijinja::Error> {
    let env = template_env();
    let template = env.get_template("chat.html")?;
    let rendered = template.render(context! {
        logged_in => logged_in,
        agent_connections_enabled => agent_connections_enabled,
        agent_runner_enabled => agent_runner_enabled,
        username => user_details.username,
        user_tier => user_details.tier,
        last_set => user_details.last_set,
        last_model => user_details.last_model,
        render_markdown => user_details.render_markdown,
        autoplay_tts => user_details.autoplay_tts,
        web_search => user_details.web_search,
        voice_mode => user_details.voice_mode,
        available_llms => available_models,
        default_system_prompt => default_prompt,
        csrf_token => csrf_token,
        save_thoughts => save_thoughts,
        send_thoughts => send_thoughts,
    })?;
    // The existing template owns APP_DATA. Extend its JSON without exposing
    // backend URLs or keys and without changing the shared asset in this stage.
    let voice_json = serde_json::to_string(voice_capabilities).expect("voice capabilities serialize");
    Ok(rendered.replacen(
        "\"lastModel\":",
        &format!("\"voiceCapabilities\": {voice_json}, \"lastModel\":"),
        1,
    ))
}

fn template_env() -> &'static Environment<'static> {
    static ENV: OnceLock<Environment<'static>> = OnceLock::new();
    ENV.get_or_init(|| {
        let mut env = Environment::new();
        env.set_auto_escape_callback(|name| {
            if name.ends_with(".html") {
                AutoEscape::Html
            } else {
                AutoEscape::None
            }
        });
        env.add_template(
            "chat.html",
            include_str!("../../static/templates/chat.html"),
        )
        .expect("chat.html template");
        env
    })
}

fn build_response(
    body: String,
    bootstrap: session::HomeBootstrap,
    restored_cookies: Vec<String>,
) -> Result<Response<Body>, HttpError> {
    // The rendered page carries the username and a per-session CSRF token
    // and must reflect the live session state (the Capacitor WebView runs
    // with LOAD_DEFAULT and would otherwise serve a stale guest page after
    // a server restart, skipping session auto-restore entirely).
    let builder = page_response_builder(&bootstrap.set_cookie, &restored_cookies, |_| {
        warn!("discarding invalid Set-Cookie header from session manager");
    });

    builder
        .body(Body::from(body))
        .map_err(|err| map_response_build_err(err, "home::get::response"))
}

pub(crate) fn page_response_builder(
    set_cookie: &str,
    restored_cookies: &[String],
    on_invalid_session_cookie: impl FnOnce(axum::http::header::InvalidHeaderValue),
) -> axum::http::response::Builder {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )
        .header("Content-Security-Policy", SECURITY_CSP)
        .header(header::CACHE_CONTROL, "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .header("Referrer-Policy", "no-referrer")
        .header("X-Frame-Options", "DENY");

    for restored_cookie in restored_cookies {
        if let Ok(value) = HeaderValue::from_str(restored_cookie) {
            builder = builder.header(header::SET_COOKIE, value);
        } else {
            warn!("discarding invalid remember Set-Cookie header");
        }
    }

    match HeaderValue::from_str(set_cookie) {
        Ok(value) => builder = builder.header(header::SET_COOKIE, value),
        Err(err) => on_invalid_session_cookie(err),
    }

    builder
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_template_with_config() {
        let logged_in = true;
        let user_details = UserDetails {
            username: Some("tester".to_string()),
            tier: "free".to_string(),
            last_set: None,
            last_model: None,
            render_markdown: true,
            autoplay_tts: false,
            web_search: false,
            voice_mode: false,
        };
        let available_models = vec![FrontendModel {
            provider_name: "test-model".to_string(),
            tier: "free".to_string(),
            search: false,
            privacy_level: PrivacyLevel::Private,
            search_privacy_level: PrivacyLevel::NonPrivate,
        }];
        let default_prompt = "system prompt";
        let csrf_token = "csrf";
        let save_thoughts = true;
        let send_thoughts = true;

        let rendered = render_template(
            logged_in,
            &user_details,
            &available_models,
            default_prompt,
            csrf_token,
            save_thoughts,
            send_thoughts,
            &VoiceCapabilities {
                stt: VoiceCapability { privacy_level: PrivacyLevel::Private },
                tts: VoiceCapability { privacy_level: PrivacyLevel::NonPrivate },
                tts_access: "anyone",
            },
            false,
            false,
        )
        .expect("render template");

        assert!(rendered.contains(r#""saveThoughts": true"#));
        assert!(rendered.contains(r#""sendThoughts": true"#));
        assert!(!rendered.contains(r#"<option value="codex">"#));
        assert!(!rendered.contains(r#"<option value="acp">"#));
        assert!(!rendered.contains(r#"id="agent-repository""#));

        let rendered = render_template(
            logged_in,
            &user_details,
            &available_models,
            default_prompt,
            csrf_token,
            save_thoughts,
            send_thoughts,
            &VoiceCapabilities {
                stt: VoiceCapability { privacy_level: PrivacyLevel::Private },
                tts: VoiceCapability { privacy_level: PrivacyLevel::NonPrivate },
                tts_access: "anyone",
            },
            false,
            true,
        )
        .expect("render template");

        assert!(rendered.contains(r#"<option value="codex">"#));
        assert!(rendered.contains(r#"<option value="acp">"#));
        assert!(rendered.contains(r#"id="agent-repository""#));
    }
}
