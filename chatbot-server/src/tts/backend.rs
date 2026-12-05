//! TTS provider synthesis returning owned audio.
//!
//! Given sanitized text, providers return raw mono 16-bit PCM plus its
//! sample rate. Token lifetime, access policy, codec conversion and HTTP
//! rendering stay in the parent module.

use std::ops::RangeInclusive;
use std::time::Duration;

use axum::http::{HeaderValue, StatusCode};
use once_cell::sync::Lazy;
use reqwest::Client;
use serde::Serialize;
use serde_json::Value;
use tracing::{debug, error, warn};

use crate::http_error::{api_error, HttpError};
use crate::policy::TtsPolicy;

const SAMPLE_RATE_HZ: u32 = 24_000;
/// Backend-reported rates outside this range are ignored: they would make
/// resampling allocate unbounded output or overflow WAV header math.
const ACCEPTED_SAMPLE_RATES_HZ: RangeInclusive<u32> = 8_000..=48_000;
/// Hard cap on one backend PCM body (about 5.8 minutes at 48 kHz).
const MAX_BACKEND_BODY_BYTES: usize = 32 * 1024 * 1024;

static HTTP_CLIENT: Lazy<Client> = Lazy::new(|| {
    Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("http client")
});

/// ~0.1 s of raw PCM silence. Served for payloads that sanitize to
/// nothing (e.g. a trailing `---` rule, marker-only chunks, raw HTML): a 500
/// there is deterministic, so the client retry storm cannot fix it — the
/// sentence must become a brief silence instead of a failure.
static SILENT_PCM: Lazy<Vec<u8>> = Lazy::new(|| {
    let silent_samples = (SAMPLE_RATE_HZ as usize) / 10;
    vec![0_u8; silent_samples * 2]
});

/// Raw synthesis output: mono 16-bit PCM bytes at `sample_rate` Hz.
pub(super) struct SynthesizedPcm {
    pub(super) pcm: Vec<u8>,
    pub(super) sample_rate: u32,
}

#[derive(Debug, Serialize)]
struct SpeechRequest {
    model: String,
    input: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    voice: Option<String>,
    response_format: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<ProviderRouting>,
}

/// OpenRouter provider routing: route only to the listed upstream providers.
#[derive(Debug, Serialize)]
struct ProviderRouting {
    only: Vec<String>,
}

/// Synthesize through an OpenAI-compatible `POST {base_url}/audio/speech`
/// with `response_format: "pcm"`. The rate comes from `X-Sample-Rate` when
/// the provider sends it, else the configured `sample_rate`.
pub(super) async fn synthesize_pcm(
    cleaned: String,
    policy: &TtsPolicy,
) -> Result<SynthesizedPcm, HttpError> {
    if cleaned.is_empty() {
        return Ok(SynthesizedPcm {
            pcm: SILENT_PCM.clone(),
            sample_rate: SAMPLE_RATE_HZ,
        });
    }
    let synthesis = policy.synthesis();
    let url = format!("{}/audio/speech", synthesis.base_url.trim_end_matches('/'));
    debug!(url = %url, model = %synthesis.model, "sending TTS request");

    let request = SpeechRequest {
        model: synthesis.model,
        input: cleaned,
        voice: synthesis.voice,
        response_format: "pcm",
        provider: (!synthesis.allowed_providers.is_empty()).then(|| ProviderRouting {
            only: synthesis.allowed_providers,
        }),
    };
    let mut builder = HTTP_CLIENT.post(&url).json(&request);
    if let Some(key) = synthesis.api_key.as_deref() {
        builder = builder.bearer_auth(key);
    }
    let response = builder.send().await.map_err(|err| {
        error!(?err, "failed to reach TTS backend");
        api_error(StatusCode::BAD_GATEWAY, "TTS backend provider unreachable")
    })?;

    let sample_rate = backend_sample_rate(
        response.headers().get("X-Sample-Rate"),
        synthesis.sample_rate,
    );

    let status = response.status();
    let mut bytes = read_backend_body(response, MAX_BACKEND_BODY_BYTES).await?;

    if !status.is_success() {
        let message = extract_backend_error(status, &bytes);
        error!(?status, error_len = message.len(), "TTS backend returned error");
        return Err(api_error(StatusCode::BAD_GATEWAY, "TTS backend provider error"));
    }

    apply_pcm_fade(&mut bytes, sample_rate);
    Ok(SynthesizedPcm {
        pcm: bytes,
        sample_rate,
    })
}

/// The provider's `X-Sample-Rate` when present and within
/// [`ACCEPTED_SAMPLE_RATES_HZ`], else the configured rate.
fn backend_sample_rate(header: Option<&HeaderValue>, configured: u32) -> u32 {
    let Some(header) = header else {
        return configured;
    };
    match header.to_str().ok().and_then(|v| v.parse::<u32>().ok()) {
        Some(rate) if ACCEPTED_SAMPLE_RATES_HZ.contains(&rate) => rate,
        _ => {
            warn!(
                header_len = header.len(),
                configured, "ignoring out-of-range TTS backend X-Sample-Rate"
            );
            configured
        }
    }
}

/// Read the backend body chunk by chunk, failing once it exceeds `limit`.
async fn read_backend_body(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    loop {
        let chunk = response.chunk().await.map_err(|err| {
            error!(?err, "failed to read TTS response body");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "response read error")
        })?;
        let Some(chunk) = chunk else {
            return Ok(body);
        };
        if body.len() + chunk.len() > limit {
            error!(limit, "TTS backend response body exceeds limit");
            return Err(api_error(StatusCode::BAD_GATEWAY, "TTS backend provider error"));
        }
        body.extend_from_slice(&chunk);
    }
}

fn apply_pcm_fade(pcm: &mut [u8], sample_rate: u32) {
    let fade_ms = 5;
    let fade_samples = (sample_rate as f32 * (fade_ms as f32 / 1000.0)) as usize;
    let num_samples = pcm.len() / 2;
    if num_samples < fade_samples * 2 {
        return;
    }

    for i in 0..fade_samples {
        // Fade In
        let start_bytes = [pcm[i * 2], pcm[i * 2 + 1]];
        let mut sample = i16::from_le_bytes(start_bytes);
        sample = (sample as f32 * (i as f32 / fade_samples as f32)) as i16;
        let out_bytes = sample.to_le_bytes();
        pcm[i * 2] = out_bytes[0];
        pcm[i * 2 + 1] = out_bytes[1];

        // Fade Out
        let end_idx = num_samples - 1 - i;
        let end_bytes = [pcm[end_idx * 2], pcm[end_idx * 2 + 1]];
        let mut sample = i16::from_le_bytes(end_bytes);
        sample = (sample as f32 * (i as f32 / fade_samples as f32)) as i16;
        let out_bytes = sample.to_le_bytes();
        pcm[end_idx * 2] = out_bytes[0];
        pcm[end_idx * 2 + 1] = out_bytes[1];
    }
}

fn extract_backend_error(status: reqwest::StatusCode, body: &[u8]) -> String {
    if let Ok(value) = serde_json::from_slice::<Value>(body) {
        if let Some(detail) = value.get("detail").and_then(|v| v.as_str()) {
            if !detail.trim().is_empty() {
                return detail.trim().to_string();
            }
        }
        if let Some(error) = value.get("error").and_then(|v| v.as_str()) {
            if !error.trim().is_empty() {
                return error.trim().to_string();
            }
        }
    }

    if let Ok(text) = std::str::from_utf8(body) {
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    status
        .canonical_reason()
        .unwrap_or("TTS backend provider error")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_voice_sample_rate_header_outside_range_falls_back_to_configured() {
        let configured = 16_000;
        for (value, expected) in [
            ("8000", 8_000),
            ("24000", 24_000),
            ("48000", 48_000),
            ("7999", configured),
            ("1", configured),
            ("0", configured),
            ("48001", configured),
            ("4294967295", configured),
            ("fast", configured),
        ] {
            let header = HeaderValue::from_static(value);
            assert_eq!(backend_sample_rate(Some(&header), configured), expected, "{value}");
        }
        assert_eq!(backend_sample_rate(None, configured), configured);
    }

    fn chunked_response(chunks: Vec<Vec<u8>>) -> reqwest::Response {
        let stream = futures_util::stream::iter(
            chunks.into_iter().map(Ok::<_, std::io::Error>),
        );
        reqwest::Response::from(
            axum::http::Response::builder()
                .body(reqwest::Body::wrap_stream(stream))
                .unwrap(),
        )
    }

    #[tokio::test]
    async fn audit_voice_backend_body_over_limit_is_rejected() {
        let response = chunked_response(vec![vec![0; 6], vec![0; 6]]);
        let err = read_backend_body(response, 10).await.err().expect("over limit");
        assert_eq!(err.0, StatusCode::BAD_GATEWAY);

        let response = chunked_response(vec![vec![1; 5], vec![2; 5]]);
        let body = read_backend_body(response, 10).await.expect("at limit");
        assert_eq!(body.len(), 10);
    }

    #[test]
    fn provider_detail_is_used_for_error_logs() {
        let body = br#"{"detail":"pcm required"}"#;
        assert_eq!(
            extract_backend_error(reqwest::StatusCode::BAD_REQUEST, body),
            "pcm required"
        );
    }
}
