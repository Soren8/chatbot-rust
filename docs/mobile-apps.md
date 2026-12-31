# Frontend Diversification Plan

## Problem Statement

The web frontend is the only interface. This creates three issues:

1. **Mobile browsers on Android**: Firefox Focus and Brave Mobile block `getUserMedia`, `MediaRecorder`, and WebAudio APIs, breaking voice mode entirely.
2. **Background tabs on desktop**: Browsers suspend `AudioContext` and revoke microphone permissions when tabs are backgrounded, breaking voice mode.
3. **Android Auto integration**: Browser-based apps cannot integrate with Android Auto head unit projection.

## Constraints

- Voice mode uses Silero VAD barge-in on desktop/browser and handheld Capacitor: browser inference runs in the browser; native inference runs on CPU through ONNX Runtime and reports frame probabilities to the WebView. Android Auto `VoiceScreen` remains RMS-only.
- Android Auto requires a native `CarAppService` — no framework bypasses this.
- iOS support is low priority but desired as a side effect.
- Existing web UI (`static/chat.js`, Bootstrap/jQuery) must be reused with minimal changes.
- **Server-pull model**: The app loads web content from the running `chatbot-server` instead of bundling static assets. Web UI updates do not require rebuilding the APK, but they **do** require the operator to rebuild the `webserver` Docker image on the host (`docker compose up --build -d webserver`) because `static/` is baked into the image.

## Recommendation: Capacitor Android + Native Android Auto Module

Capacitor wraps the existing web UI in a native Android shell. The WebView loads from the server (not bundled), so the app always shows the latest web UI. Voice mode uses a native Kotlin plugin that captures audio and streams to `/stt`, bypassing browser restrictions. Android Auto is a separate native `CarAppService` implementing a voice-only interface (listen → transcribe → chat → TTS → speak, with an exit button).

The Android launcher icon source is `android/icon.png`; density-specific launcher, round, and adaptive foreground assets live in `android/app/src/main/res/mipmap-*`. Icon changes require a new APK.

## Architecture

### TTS buffering on slow links

TTS uses mono Ogg-Opus with a 16 kbps encoder target, matching the STT Opus
target (container and HTTP overhead are additional). The decoded TTS sample
rate remains 24 kHz. Desktop and Android retain the same `POST /tts` →
`GET /tts_stream/{token}` flow and buffer complete sentences before playback,
so a truncated transfer cannot cut off or repeat a partially played sentence.

Each `POST /tts` is one paid, non-streaming upstream synthesis, so both
platforms batch sentences (`static/tts-playback.js`). The first sentence is
requested alone so audio starts quickly, and the second request goes out as
soon as there is text for it. After that, at most one request is outstanding
ahead of the clip that is playing. When a request may be issued, it takes every
sentence queued at that moment, joined with single spaces, up to
`MAX_TTS_BATCH_CHARS` (600). A sentence is never split, so one longer than the
cap goes alone. A streamed reply is therefore requested as roughly
[s1] [s2] [s3..s7] [s8..]. Desktop forms a batch when it preloads, and the
preload and the later play use the same text. Sentence-click playback uses the
same rule.

Streamed batch boundaries depend on timing, so every whole-message play
records the batches it requested on the message's playback source
(`ttsBatchPlan`, in memory only). A later whole-message play regroups the
sentences along that plan while its texts still match. Its requests then carry
exactly the original texts, which lets the server's exact-text audio cache
answer them. A mismatch falls back to the normal rule. A replay that follows the
plan replaces it only once it gets further than the plan, so a replay stopped
early keeps the longer plan. A play that diverged records its own batches.
Sentence-click lists neither use nor record a plan.

On Android, a batch is one native job: one token request and one queued clip,
covering token requests, downloads, ready audio, and the clip being written to
AudioTrack. Token requests overlap, and a ready head is enqueued without waiting
for later token responses. `TtsDownloadQueue` runs two GETs concurrently and
presents their results in order, allowing the next batch's synthesis to overlap
the current download. `beginSession` advertises `maxQueuedClips`. JS then keeps
at most `MAX_TTS_OUTSTANDING_BATCHES` (2) jobs, the playing one and one ahead,
and each generation-tagged `clipConsumed` event releases one slot. Older APKs
without that capability use enqueue acknowledgements with a window of
`MAX_NATIVE_TTS_LOOKAHEAD` (4) jobs. Because a slot frees at enqueue, they batch
only sentences that are already queued together.

Every native clip completion carries an explicit `played`, `expired`, or
`failed` outcome. `played` releases the lookahead slot and advances in order;
an expired token causes one fresh admission for the same sentence operation,
then the native queue is restarted and pending lookahead clips are replayed in
sentence order. The admission keeps the original idempotency key. A failed clip
or a second expiry stops the queue and surfaces a voice-output failure rather
than consuming the sentence as successful or advancing later audio. Desktop
expired-token recovery also re-admits under the original sentence operation.

Each native clip allows four GET attempts with backoff. The server caches the
audio for the initial transfer plus three replays, avoiding resynthesis after
an interrupted body. Synthesis/header reads retain a 120-second timeout;
audio-body reads have a separate 15-second idle watchdog that disconnects a
stalled transfer. Stop closes the scheduler, cancels outstanding clips, and
disconnects all active downloads. The full test suite executes JS queue
behavior tests and platform-independent Java scheduler/watchdog tests in the
test image, in addition to Rust route and Opus tests.

The rolling queue and body watchdog require an updated Android APK. Deploy
the matching webserver image for the JS window, 16 kbps encoder, and replay
budget; server-pull assets are applied by rebuilding/restarting webserver on
the host.

```
┌──────────────────────────────────────────────────────────────┐
│                        Android Device                         │
│  ┌─────────────────────────────┐    ┌──────────────────────┐  │
│  │     Capacitor WebView       │    │    Android Auto      │  │
│  │  ┌───────────────────────┐  │    │    (Native Java)     │  │
│  │  │  chat.js              │  │    │                      │  │
│  │  │  - Native Silero VAD  │  │    │  ChatbotCarAppService│  │
│  │  │  - NativeVoiceTts     │  │    │  - Voice input (RMS) │  │
│  │  │  - Chat UI            │  │    │  - REST / TTS        │  │
│  │  │                       │  │    │  - Exit button       │  │
│  │  └───────────┬───────────┘  │    └──────────────────────┘  │
│  │              │              │                             │
│  │              ▼              │                             │
│  │  ┌───────────────────────┐  │                             │
│  │  │  NativeMicPlugin.java │  │                             │
│  │  │  - 16kHz mono PCM     │  │                             │
│  │  │  - VOICE_COMMUNICATION│  │                             │
│  │  │  - speakerphone route │  │                             │
│  │  │  VoiceMode FGS        │  │                             │
│  │  │  - lock-screen Stop   │  │                             │
│  │  └───────────────────────┘  │                             │
│  │  Desktop browser: Silero VAD (not shown)                  │
│  └─────────────────────────────┘                             │
└──────────────────────────────┼────────────────────────────────┘
                               │   REST API
                               ▼
                    ┌──────────────────────┐
                    │   chatbot-server     │
                    │  /stt  /chat  /tts   │
                    └──────────────────────┘
```

Android Auto uses durable `/chat` NDJSON views and a contiguous event cursor for
`GET /generations/{id}/events?after=N` reconnects. Duplicate deltas do not append
answer text; Exit issues explicit Stop and clears local playback. Car requests
carry the session cookie and do not follow redirects. This native
protocol update requires an updated APK. Native admission resolves the WebView's
last selected set from the server-rendered `lastSet` preference obtained during
identity refresh, falling back to the default when it is absent from the current
set list. Lost admissions, including TTS response-body loss, retain the same key;
a 404 TTS stream renews admission under that key. Only an explicit rejected version
conflict refreshes the version and creates a new intent. STT connections disconnect
in `finally`, including upload and response-read failures. Off-device tests cover
framing, set selection, retry identity and token renewal, not authenticated device
sessions or car audio routing.
Web voice sends use the same durable
adapter as text sends; confirmed handheld/desktop barge-in sends Stop without
changing either VAD gate. Reloaded recovered text is displayed silently.

### Why not other frameworks?

- **React Native**: Partial web reuse — jQuery/Bootstrap must be ported (~2-4 week rewrite).
- **Flutter**: Zero web reuse — full Dart rewrite (~2-3 months). Platform channel overhead for real-time audio is a concern.
- **All frameworks**: Android Auto always requires a separate native Java module regardless of framework choice.

Capacitor is the only option that preserves the existing web UI unchanged.

## Implementation Phases

### Phase 1: Capacitor Android Shell ✅
**Goal**: Existing web UI runs in native Android app, loaded from server (not bundled).

1. Add Capacitor:
   ```bash
   npm install @capacitor/core @capacitor/cli
   npx cap init "Chatbot" "com.chatbot.app" --web-dir=./static
   npm install @capacitor/android
   npx cap add android
   ```

2. Modify `MainActivity.java` to load from server URL instead of bundled assets:
   - WebView loads `http://<server>:80` on launch
   - Server URL configurable via `server_url` string resource
   - WebView caching disabled for development

3. Configure `AndroidManifest.xml`:
    - `RECORD_AUDIO`, `POST_NOTIFICATIONS`, `INTERNET`, `WAKE_LOCK`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_MICROPHONE` permissions
   - `android:exported="true"` for intent filters

4. Build and verify shell app loads and connects to running server.

**Effort**: ~1-2 days.

---

### Phase 2: Native Microphone Plugin (Android) ✅
**Goal**: Voice mode works reliably without browser restrictions.

1. Write `NativeMicPlugin.java`:
   - Uses `AudioRecord` for 16kHz mono PCM capture (`VOICE_COMMUNICATION` — VoIP/speakerphone uplink with hardware AEC/AGC)
   - Sends fixed 20 ms frames to JS via Capacitor events (`nativeMicData`)
   - Exposes `window.NativeMic.start()` / `stop()` / `isRecording()` / `enterVoiceRoute()` / `exitVoiceRoute()` to web layer
     - Handheld voice mode holds `MODE_IN_COMMUNICATION` + built-in speaker (`setCommunicationDevice` on API 31+, `setSpeakerphoneOn` fallback) for the **whole session**. Do not enter/exit that route per TTS clip — that is what flipped Bluetooth HFP/SCO. An answered phone call (`MODE_IN_CALL`) must pause voice mode: stop TTS, release the mic, and drop the communication route so the call can own audio. Resume after the call without clearing `voiceModeWanted`. This is a Capacitor/Android path; desktop has no telephony mode.
     - The same session holds `FLAG_KEEP_SCREEN_ON` (`VoiceSessionKeepAwake` via `enterVoiceRoute` / `exitVoiceRoute`) so auto screen sleep cannot pause the WebView VAD/STT/TTS loop. `chat.js` also requests a Screen Wake Lock (HTTPS / browser).
     - Power-button / pocket lock starts `VoiceModeForegroundService` (microphone FGS + `PARTIAL_WAKE_LOCK` + `ConnectivityManager.requestNetwork` with `CHANGE_NETWORK_STATE` permission; `START_NOT_STICKY` with null-intent safety for killed processes) from the same `enterVoiceRoute` / `exitVoiceRoute` pair. `enterVoiceRoute` requests `POST_NOTIFICATIONS` on API 33+ so the notice can post (Android 13+ hides FGS chips without it). It also prompts `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` (GrapheneOS/AOSP **Unrestricted**): Doze Light still cuts network after a couple of minutes for **Optimized** apps even with an FGS. Set Tailscale to Unrestricted too if the server is reached over the VPN. MainActivity keeps the WebView resumed (`resumeTimers`, `RENDERER_PRIORITY_IMPORTANT`) and reasserts `View.VISIBLE` while that session is active so Chromium does not apply hidden-WebView throttling. Capacitor is forced to use `useLegacyBridge` because Chromium/Vanadium throttles the newer WebMessage bridge in the background even with an FGS. The FGS re-resumes the WebView every 15s and pokes JS; a one-shot `onPause` resume is not enough. The lock-screen control is `Notification.CallStyle.forOngoingCall` (`VISIBILITY_PUBLIC` / `IMPORTANCE_HIGH`) so it stays a hangup bar instead of a collapsed FGS row. Do not attach a `MediaSession`: SystemUI moves that into the media player and GrapheneOS/AOSP hide it unless real `USAGE_MEDIA` audio is playing, so the shade row vanishes too. Hangup/Stop is a broadcast. Do not use an Activity pending intent for Stop.

2. Handheld native Silero VAD:
   - Native 16 kHz PCM is scored by Java `SileroVadStream` on CPU with the existing pinned browser v5 ONNX asset. It assembles 512-sample (32 ms) inference frames from 20 ms native PCM callbacks. The WebView receives nullable `vadProbability` plus `vadDurationMs` on each `nativeMicData` callback; 32 marks a newly completed inference and 0 means no score is ready yet. Native VAD does not use WebView `AudioContext`.
   - Manual `NativeMic.start()` capture does not enable VAD; voice mode opts in with `NativeMic.start({vad: true})` and requires the start result to confirm `vadEnabled: true`.
   - Native and desktop share one Silero gate with 0.3/0.25 hysteresis. Capture starts after 120 ms of speech probability and accepted speech requires 400 ms. Barge-in errs toward interrupting: 3 frames (about 100 ms) above 0.5, where a lower frame subtracts one instead of resetting the count. It fires during capture, not at end-of-speech, and pauses TTS until the utterance outcome stops or resumes it (see TTS barge-in policy).
   - **500 ms** PCM pre-roll preserves speech onset; **1500 ms** end-of-speech silence avoids splitting short mid-sentence pauses; **400 ms** cooldown applies on native and desktop after TTS ends on its own (not after barge-in / GUI stop).
   - One `stopAllTtsPlayback` path for play/stop, message click, Send/Stop, confirmed barge-in speech, and disabling voice mode (desktop HTML audio + native `AudioTrack`)
    - Desktop voice mode uses the same `playTTS` / `playOneTtsUtterance` HTML `Audio` path as the play button. Android voice mode uses the `NativeVoiceTts` AudioTrack queue because a hidden WebView can pause HTML audio after the screen locks. Both paths use `POST /tts` then `GET /tts_stream/{token}`. Mic capture stays `VOICE_COMMUNICATION`.

3. Desktop/browser still uses Silero VAD (`static/deps/vad/`) with `getUserMedia` when not on Capacitor.

Handheld Silero VAD requires an updated Android APK containing ONNX Runtime and the model asset, plus a rebuilt `webserver` image serving the matching `static/` JavaScript. An older APK that does not report `vadEnabled: true` fails voice-mode startup visibly; there is no RMS fallback.

Handheld voice mode uses `VOICE_COMMUNICATION` + session-held speakerphone routing so the far-field mic works at table distance. Native VAD pauses TTS on likely speech, stops it once STT confirms real speech, and uses a post-TTS cooldown only when playback ends on its own. Software AEC/AGC attach when the device provides them; do **not** stack `NoiseSuppressor` on this source (it treats distant speech as noise). Android Auto `VoiceScreen` stays on `VOICE_RECOGNITION` + `USAGE_MEDIA` (car, not handheld speakerphone).

**Effort**: ~1 week.

---

### Phase 3: Android Auto Module ⚠️ partial
**Goal**: App appears on AA head unit as a voice-only interface.

**Done:** native `CarAppService` / `VoiceSession` / `VoiceScreen`, Android Auto RMS voice path, REST chat/TTS, DHU/emulator testing path.
**Failure bounds** (pure decisions in `car/CarVoicePolicy`, covered by the Android JVM unit test `CarVoiceFailureModesTest`): a negative `AudioRecord.read` stops capture and empty reads back off one frame with rate-limited logging; one turn runs at a time with at most one pending utterance (newer speech replaces it); the TTS drain waits only for audio still inside the `AudioTrack` buffer; expired `/tts_stream` tokens renew at most `MAX_TTS_OPENS` times with backoff; Exit and screen destroy end the session through `stopSession`, which abandons the in-flight turn (open HTTP connection disconnected, playback stopped and released, audio focus abandoned) so no request or playback outlives the screen, and screen destroy also shuts down both executors.  
**Not done for production:** `HostValidator` is still `ALLOW_ALL_HOSTS_VALIDATOR` (local/DHU only); real AA requires Play-trusted install + production host allowlist (see distribution section below).

1. Implement `CarAppService` in Java:
   - `ChatbotCarAppService` with `onCreateSession()` returning `VoiceSession`
   - `VoiceScreen` with listening indicator and Exit button
   - Voice input via native `AudioRecord` + RMS VAD (not `SpeechRecognizer`)
   - REST calls: `/chat` → response, `/tts` → `/tts_stream` → audio playback
   - Exit button terminates session and closes AA UI

2. Manifest declarations (per [Car App Library setup](https://developer.android.com/training/cars/apps/library/set-up-project)):
   - `com.google.android.gms.car.application` meta-data → `@xml/automotive_app_desc`
   - `automotive_app_desc.xml` must declare `<uses name="template"/>` (not `audio`)
   - `CarAppService` intent-filter with `androidx.car.app.category.POI`
   - `androidx.car.app.minCarApiLevel` meta-data on the service
   - `android:exported="true"` on CarAppService
   - Dependencies: `androidx.car.app:app` + `androidx.car.app:app-projected`

**Effort**: ~1 week.

---

### Phase 4: iOS Support (Low Priority)
**Goal**: Same codebase builds for iOS.

1. `npx cap add ios`
2. Write Swift `NativeMicPlugin` (same pattern as Android)
3. Configure `audio` background mode in `Info.plist`
4. `npx cap build ios`

**Effort**: ~1 day (after Android is done).

---

## Server-Pull Model

The app does NOT bundle `static/` files. Instead, the WebView loads directly from the running `chatbot-server`. This means:

- Web UI updates (chat.js, CSS, templates) do not require rebuilding the APK; the operator must rebuild `webserver` on the host to pick up static changes in the running server.
- The device must have network access to the server (same WiFi or port-forwarded)
- For car use, the server URL should point to the machine running `chatbot-server`
- Default URL is `http://10.0.2.2:80` (Android emulator's host loopback) for emulator flavor, `https://desktop-1.tailfc0df0.ts.net` (Tailscale Serve) for physical flavor. The physical URL must stay https: the WebView origin needs a secure context or WebCodecs STT compression never engages (every utterance falls back to WAV). These URLs are for the native app (password login derives the key via the OS plugin; the data key then lives in HttpOnly cookies). For any browser-based testing, use http://localhost or a https URL. Under RFC 6265bis §5.4, Chromium / Android WebView drops cookies with the `Secure` flag over non-localhost plain HTTP; the server cookie sanitization middleware automatically strips `Secure` from `Set-Cookie` on plain HTTP requests so the WebView stores session, remember, and enc-key cookies without requiring `csrf: false`.
- Server URL resolution in `MainActivity` and `NativeSecureKeyPlugin` prioritizes the active Bridge configuration (`getBridge().getServerUrl()`) before falling back to flavor string resources (`R.string.server_url`), ensuring consistent cookie jar origin mapping across flavors.
- `MainActivity.isUserLoggedIn()` detects authenticated sessions by checking for `remember=` or `enc_key=` cookies (ignoring guest `session=` cookies) so the 1-minute resume lock only triggers for logged-in users.
- `static/login.js` handles mobile login gracefully: if a session expires or CSRF token fails (303 redirect to `/login`), it automatically extracts the fresh CSRF token from the redirect response, updates the form, and auto-retries once. If still failing, it displays "Session expired. Please try signing in again." rather than asking the user to reload (as Capacitor apps have no reload control).

**Note**: WebView uses `LOAD_DEFAULT` so `<img src="/history_image/...">` can be cached long-term (`Cache-Control: private, max-age=31536000, immutable`) like a normal browser. The server marks the app shell (home/login/signup HTML) `Cache-Control: no-store` (live session state, per-session CSRF token), and marks all static assets (`/static/*`) `Cache-Control: no-cache, must-revalidate`. This ensures the WebView always validates ETag/304 with the server on page load and reload to immediately pull fresh CSS/JS bundles after webserver updates without heuristic freshness caching serving stale assets or requiring manual app storage/cache clearing. The top navbar account dropdown floats (`position: absolute !important`, `top: 100% !important`, `right: 0 !important`) with `position: relative !important` on its container so the toggle link stays right-anchored across mobile and desktop viewports. Rebuild the APK after changing `MainActivity` cache mode.

### Key cache & biometrics

The data key is stored in HttpOnly `enc_key` / `enc_key-{username}` cookies. Page JS does not call a key-export API on the request path and never handles the raw Fernet key. `deriveKeyFromPassword` is used at password login only. On mobile, cached credentials are sealed in hardware-backed Android Keystore. At cold-process entry, credential cookies in the WebView jar or sealed credential slots trigger a native unlock gate before authenticated page content is shown, even if a live cookie jar survived process death. Biometric/device-credential authentication is required before the protected WebView is revealed. The separate 1-minute background resume lock applies after same-process backgrounding; confirmed continuing foreground voice is exempt. The login page requests `purgeCachedCookies`, and completion is acknowledged only after CookieManager reports the purge; this does not mean active-session cookies are globally removed from the jar. Engaging the resume lock hides the WebView and sets `FLAG_SECURE` before the lock overlay appears. Unlock is available when `BiometricManager` reports a usable authenticator (API 30+: strong biometric or device credential; below API 30: weak biometric or device credential) or, below API 30, when the device has a secure lock screen. Overview leaks in the app switcher are prevented via `setRecentsScreenshotEnabled(false)` and focus-toggled `FLAG_SECURE`, allowing in-app screenshots when the app is focused and unlocked. Credential cookies re-injected from sealed slots carry `Secure` when the server origin is https. Android backups and device transfer are disabled (`allowBackup="false"`; `res/xml/backup_rules.xml` and `data_extraction_rules.xml` exclude every domain), so the cookie jar, sealed credential slots and logs never leave the device. Clearing app storage or forgetting an account removes the Keystore entries and cookies. Plugin changes always require an APK rebuild; JS/template changes come from the server.

---

## VAD Implementation Notes

### Native (Capacitor) vs desktop VAD

1. **NativeMicPlugin.java** — 16kHz mono PCM via `AudioRecord` (`VOICE_COMMUNICATION`, software AEC/AGC when available), 20 ms frames → `nativeMicData`. Voice mode calls `enterVoiceRoute` once for speakerphone + keep-screen-on + microphone FGS.

2. **`static/native-audio.js`** — Audio encoding and buffering helpers for STT upload. To maximize efficiency over spotty/mobile links and eliminate uncompressed PCM overhead, `encodeAudioForStt` uses hardware-accelerated `AudioEncoder` (WebCodecs) when available to compress captured PCM into AAC-LC with 7-byte ADTS framing (`audio/aac`), falling back to PCM16 WAV. Every encode decision is logged with a machine-readable reason (`STT codec: aac ...` on success; `STT codec fallback: reason=no-webcodecs|insecure-context|unsupported-config|empty-output|encoder-error` on fallback) to the browser console and adb logcat via `nativeLog` — `reason=insecure-context` on every utterance means the origin is plain HTTP and WebCodecs can never engage. The server overrides Axum's default 2MB body limit on `/stt` up to 50MB (`MAX_AUDIO_BYTES`), permitting arbitrary utterance lengths without 400 Bad Request errors, and logs every received upload at info level (`STT audio received`, with a `compressed=true/false` flag) so a silent client-side WAV fallback is visible in host logs. With `stt.streaming` on (the default), native and desktop capture also send the utterance to `/stt/stream` while it is spoken (`static/voice-stream.js`); the encoder and upload run only when that stream fails.

3. **Handheld Silero VAD** — `NativeMicPlugin.java` runs the existing pinned browser v5 ONNX asset through native CPU ONNX Runtime. It assembles 512-sample (32 ms) frames from 20 ms native PCM callbacks and returns nullable `vadProbability` plus `vadDurationMs` (`32` for a newly completed inference, `0` while waiting for a score) on `nativeMicData`. The WebView owns the utterance and TTS decisions; it does not run an `AudioContext` for native VAD. Manual `NativeMic.start()` remains capture-only; voice mode calls `NativeMic.start({vad: true})` and requires `vadEnabled: true` in the start result:
   - Native and desktop share the same Silero gate thresholds (0.3 positive, 0.25 negative); capture starts at 120 ms, accepted speech is 400 ms, and TTS barge-in is 3 frames (about 100 ms) above 0.5, where a lower frame subtracts one instead of resetting the count. Barge-in pauses TTS; STT text stops it, anything else resumes it.
   - Keep 500 ms of PCM pre-roll and 1500 ms end-silence. **400 ms** post-TTS cooldown applies on native and desktop (`voice-capture.js`) only when playback ends on its own; it never delays barge-in while TTS is active. STT in flight does not drop the next utterance: each upload (`handleSpeechEnd` in `voice-mode.js`) owns its abort controller, stop and the phone-call pause abort every in-flight upload, and a TTS start aborts only an upload linked to the live shared STT controller. Stop and the phone-call pause also cancel the pending amend flush and the barge-in resume check.
   - Self-heal: voice-mode `NativeMic.start({vad: true})` restarts leftover capture after Capacitor reload; `chatbotVoiceModeWanted` resumes voice mode without a second tap
   - STT that starts within **2s** of the last speech end **amends** the last user turn and regenerates (retry 429). After that window, stop generation/TTS (`[Stopped]`) and send a **new** `/chat`

4. **Voice-mode TTS** — desktop uses `playTTS` HTML `Audio` (`playOneTtsUtterance`) with in-memory `Blob` object URLs and prefetching (`preloadDesktopTtsSentence`), preventing mid-sentence drops and inter-sentence latency over spotty remote links. Android uses the ordered `NativeVoiceTtsPlugin` `AudioTrack` queue so playback survives screen lock and WebView suspension. Native TTS decouples clip fetching (`downloaderThread`) from playback (`workerThread`) via an in-memory `audioQueue` of fully decoded `AudioClip`s. Both paths use the pre-signed `/tts_stream` URL; the server retains a generated clip for a short, bounded retry window so a truncated mobile download does not skip a sentence. Spotty-link rules (do not regress these):
   - The JS sentence pump requeues a sentence on **any** transient failure — network error, stall timeout, 429/5xx (`MAX_TTS_SENTENCE_RETRIES`, backoff before the delayed pump). Exhausted retries end the session with `appendMessage('Voice output failed. Try again.', 'error-message')` plus `console.error`/`reportVoice` diagnostics, and never advance to later sentences. During active voice mode, desktop persists retries on transient failures instead of ending the session. Desktop `playOne` reports a permanent failure (`TTS_PLAY_PERMANENT_FAILURE`: HTTP 4xx other than 408/429, autoplay block, undecodable clip) that ends playback with the visible error without retrying, also in voice mode. Native sentence admission stops retrying on a non-retryable `err.status`. 401 redirects to `/login`.
   - `/tts` and `/stt` go through `activitySync.request` (`static/activity-sync.js`): 408/5xx, network errors and 429 retry with jittered backoff under the same `Idempotency-Key`; a user stop is never retried; a session 401 refreshes once. There is no client-side stall timeout and no attempt cap.
    - The native downloader decodes complete clips into `AudioClip` before pushing to `audioQueue`: Ogg-Opus responses (the server default, `tts_codec: opus`) decode through the streaming pure-Java `audio/OggOpusStreamDecoder` (concentus, no NDK), WAV fallback responses through the existing WAV decoder. The decoder decodes at 48 kHz and downsamples to the OpusHead rate because Concentus 1.0.2 drops the SILK layer of hybrid packets at any resampling output rate (see [audio-decoder-check.md](audio-decoder-check.md)); the app still sees the clip's own rate. Off-device coverage of exactly that decode step (pre-`AudioTrack`, not run by `cargo test`) lives in the trusted executor operation `android-opus-decoder-check`: it compares the decoder against a libopus reference decode of real server-encoder output across network chunk shapes. Fixtures, tolerances, and the rollout/run commands are in [audio-decoder-check.md](audio-decoder-check.md). An interrupted download fails cleanly and retries with backoff (`CLIP_RETRY_BACKOFF_MS`) while the session generation is active; partial audio is never written to `AudioTrack`, preventing mid-sentence cutoffs. An Ogg-Opus clip whose decoded PCM exceeds `TtsClipFetcher.MAX_DECODED_PCM_BYTES` (five minutes of 24 kHz mono 16-bit) fails instead of being queued. Desktop similarly buffers full clips into in-memory `Blob`s and creates `blob:` URLs before passing to `<audio>` (browsers decode Ogg-Opus natively), revoking object URLs after playback or on stop.
   - `stopPlaybackInternal(true)` emits `playbackState: 'ended'` only when a session was actually active. A teardown `stop()` before `beginSession()` must stay silent — its async stale `'ended'` can land on the new session's listener after a cold app start (kill + relaunch) and kill the session at birth, leaving TTS silent until the next message. In addition, `NativeVoiceTtsPlugin` tracks a monotonic generation ID returned by `beginSession` and included in all `playbackState` events (`started`, `ended`, `error`). The JS listener filters out events from older generations and ignores `ended` events before playback has started or end-of-queue was requested, guaranteeing that stopping a prior session never kills a new or replayed playback at birth.
    - Unified audio output and focus co-existence: Android unifies all TTS playback (manual play button, sentence clicks, and voice mode streaming) through the native `NativeVoiceTtsPlugin` `AudioTrack` pipeline, eliminating dual-engine conflicts with WebView HTML5 audio. Handheld voice mode is full-duplex communication: capture uses `VOICE_COMMUNICATION` (hardware AEC/AGC) under `MODE_IN_COMMUNICATION` + speakerphone, and TTS output uses `USAGE_VOICE_COMMUNICATION` / `CONTENT_TYPE_SPEECH` with matching focus attributes (same-attributes player/focus per the audio-focus guide); standalone TTS outside voice mode keeps `USAGE_MEDIA` with the `STREAM_MUSIC` legacy mapping. The communication track omits `setLegacyStreamType` (it overwrites attrs per AOSP audio attributes). The track recreates on voice enter/exit even at the same rate and reuses otherwise, so steady playback avoids per-sentence focus/binder churn; the holder releases only the focus it requested. The preferred-device speaker hack applies only where the owned route holds communication (`TtsAudioPolicy` from actual `isRouteActive`, never blind foreground/mode); a Bluetooth-skipped route stays `MODE_NORMAL` with media playback. While TTS is active, `NativeMicPlugin` avoids stealing focus back via `reclaimAudioFocus()`. Stopping capture abandons the mic's focus request whenever one is held, including after a transient loss. On playback completion (`isEndOfQueue` drained) or explicit user stop (`stopPlaybackInternal(true)`), `NativeVoiceTtsPlugin` releases audio focus and notifies `NativeMicPlugin` to reclaim focus. In `static/chat.js`, all TTS paths on Android native route to `playNativeVoiceModeTts`, and `CURRENT_AUDIO.stop()` and `stopAllTtsPlayback()` explicitly invoke `resetPlayButtonUi()` and `clearMessageTtsPlayingUi()`. The app never writes system stream volumes: entering/exiting voice mode holds `MODE_IN_COMMUNICATION` + speakerphone only (no max/restore, so a user-lowered level survives the session) and TTS acquires matching focus without touching any stream; hardware keys follow the active stream (call stream in voice mode, music standalone; call steps/minimum are device-dependent) with no activity pin and no remote `VolumeProvider`/`MediaSession` workaround. Pause releases the route so a real call owns audio. Off-device harness coverage proves the owned route/policy composition selects communication vs media, recreates on usage change, and writes no volumes; it does not prove actual Android routing, which needs device validation.
   - First-sentence streaming latency: In voice mode (on Android and desktop), TTS begins streaming and playing audio as soon as the initial complete sentence arrives over text, without waiting for the full response to finish generating. `splitSentences` identifies paragraph breaks (`\n\n`), colons preceding line breaks (`:\n`), and list items (`\n-`, `\n*`, `\n1.`) as sentence boundaries, and `sanitizeForTTS` preserves newlines so paragraph boundaries are not collapsed into spaces. An unclosed code fence hides everything from the fence onward while it streams, so code is never queued and sentence offsets never move backwards. `discoverSentences` (native) and `discoverAbsolute` (desktop) distinguish trailing in-flight fragments from completed earlier sentences: earlier sentences are pushed to the TTS pump immediately while generating, and only the trailing fragment waits for `sentenceEndsWithTerminator`, which holds extendable endings (trailing colon, digit period, short all-caps initialism, known abbreviations/honorifics) until their continuation arrives; a chunk that only appends punctuation/closers to an already-queued sentence is ignored instead of repeated. `NativeVoiceTtsPlugin` sets the `AudioTrack` buffer size to 64KB (down from 256KB) to avoid hardware preroll thresholds delaying the first sample.

5. **Desktop/browser**: vad-web runs Silero v5 and supplies only per-frame scores and 16 kHz frames (`onFrameProcessed`). Its own segmenter is unused: it counts only frames ≥0.3 toward `minSpeechMs` and drops real speech scoring 0.25–0.3 as a `VADMisfire`. Desktop feeds the same `SileroUtteranceGate` as native (500 ms pre-roll, 120 ms start, 0.3/0.25 hysteresis, 1500 ms end-silence, 400 ms minimum). `pause()`/`start()` is OK on desktop. Do not rely on Silero restart behavior inside Android WebView.

### Client log reporting (debug builds only)

Android errors are visible in host logs instead of only opaque adb logcat:

- **`util/ClientLogReporter.java`** — POSTs error/crash reports to the webserver's `POST /client_logs`. **`BuildConfig.DEBUG`-gated** (release builds stay silent; `buildFeatures.buildConfig` is enabled in `android/app/build.gradle`). Crashes upload synchronously (bounded to ~3s) from the uncaught-exception handler installed in `MainActivity.installCrashReporter` (once per process via `ChainedCrashHandler.installOnce`, so activity recreation does not chain it again), including the crash stack plus the last ~150 `FileLogger` ring lines; `Logger.report` bridge calls (non-fatal) upload asynchronously. Authorization uses the session cookie — the native side cannot obtain the page's CSRF token, and the endpoint is log-only (no state mutation), rate limited, and capped (64KB body, 64 lines).
- **Server** (`chatbot-server/src/client_logs.rs`) — sanitizes every line before it reaches host logs (defense in depth beyond client-side redaction): control characters (CR/LF, tab, escapes) become spaces so a client cannot forge log lines, emails → `[EMAIL]`, IPv4 → `[IP]`, long hex/opaque tokens (session/CSRF/TTS tokens, cookies, bearers) → `[HEX]`/`[REDACTED]`, URL query strings → `?[REDACTED]`, truncation at 512 chars. Each line logs at warn level with `source=android` and `client_log=...`; grep host logs with `grep "client log"`.
- **JS bridge** (`static/chat.js`) — `window.onerror` / `unhandledrejection` forward to `Logger.report` via Capacitor; gated on `window.Capacitor` so desktop browsers never invoke it.
- **Voice telemetry** (`reportVoice` in `static/chat.js`, `ClientLogReporter.report` in `NativeMicPlugin` / `NativeVoiceTtsPlugin`) — voice-session start/stop, `enterVoiceRoute` result, first-PCM-frame, utterance end (chunks/speechMs), STT upload start (format/bytes) / ok (text length only) / fail, mic start failures, TTS clip give-up and non-retryable codes. Hot paths (dropped PCM frames, STT-overlap skips) report at most once per 10–30s. Metadata only: never transcripts, audio bytes, cookies, tokens, or URLs. Debug builds only; release stays silent.
- **Diagnosing TTS failures and barge-in:** `TTS sentence failed (native): <reason> ...` names the cause (`clip-failed`, `token-expired`, `unknown-outcome`, `restart` or `request`, the last two with `status=<http>` from the error's `status` or `name=<error name>`) plus `textLen` and `outstanding`. Native lines: `voice: tts session build=<marker>` once per session (identifies the installed APK build), `voice: tts pause paused=… playState=… written=…` / `voice: tts resume resumed=…` with the plugin's answer, `voice: tts write failed code=<AudioTrack code> paused=… playState=… pcmBytes=…`, and `voice: tts clip outcome=<expired|failed> paused=… active=…`. JS barge-in lines: `barge-in: nothing to pause, stopping`, `barge-in: native pause failed, stopping`, `barge-in: native resume resumed=<bool>`, and `barge-in: resume deferred (utterance|stt)` once per pause.
- **Debug log dialog:** Settings (gear) → **Debug log** card → **Debug log** opens the last 300 reported lines (voice telemetry and JS/native errors) as `HH:MM:SS.mmm LEVEL message` in local time, with Copy, Refresh, Clear and Close. Works in every build type, including release, where nothing is uploaded. In the app it reads `Logger.recent` (the `ClientLogReporter` ring, which already holds the JS lines); desktop browsers and APKs without `Logger.recent` show the page's own buffer from `NativeBridge.reportClientError`. In memory only: cleared on app restart (the JS buffer on page reload).
- Useful checks: `adb logcat -s ClientLogReporter` shows upload attempts and result codes; server side shows the sanitized payload. Voice sessions emit a few lines per turn (boundaries + STT summary); crashes and failures always report.
- **No-adb collection:** every `Logger.report` uploads asynchronously to `POST /client_logs`, which lands in the webserver log at warn level (`source=android`, `client_log=...`). Grep host logs with `grep "client log" | grep -i voice`. The reporter needs a live session cookie (guest `session=` is enough) and the server image must include the `/client_logs` route — pull/rebuild `webserver` if voice reports never appear.

### TTS barge-in policy

Native and desktop share one Silero gate. Recording and interruption are separate decisions, and interruption errs toward firing: a user talking over TTS scores unevenly, so a missed interruption is the worse failure. A false fire costs only a short pause.

The gate fires after 3 frames (about 100 ms) above 0.5, where a lower frame subtracts one instead of resetting the count (`voiceLifecycle.noteFrameProcessed`, `BARGE_IN_SPEECH_PROB` / `BARGE_IN_FRAMES`), checked on every frame while TTS is active. A short "hey" or a cough the model scores as speech fires it; sound scored at or below 0.5 never does, whatever its loudness or length. Isolated high frames separated by silence do not add up.

Firing **pauses** TTS (`voiceLifecycle.pauseForBargeIn`); it does not stop it or cancel the reply. Desktop pauses the `<audio>` element and holds the next clip's start; Android calls `NativeVoiceTts.pause()`, and a PCM write that fills the paused `AudioTrack` waits for resume or stop instead of failing (`TtsTrackController.writeFully`). The session, play button, Send/Stop state and voice-session flags stay as they are, the generation keeps running and later clips keep being fetched and queued. While paused the gate neither fires nor counts frames. The utterance outcome then decides (`voice-mode.js`):

- STT returns text: full stop through `stopAllTtsPlayback({preserveListen: true})`, generation Stop, then the usual amend-or-new-turn routing.
- No utterance begins within `VOICE_BARGE_IN_RESUME_MS` (500 ms: the 120 ms start gate plus room for uneven scores and bursty native PCM delivery), the utterance is rejected as too short (`onUtteranceRejected`), STT is skipped as too short, returns empty text, fails or is discarded: TTS resumes from where it paused (`resumeAfterBargeIn`).
- Resume waits while another utterance is open, a completed one waits for STT, or STT is in flight; that one's outcome decides.

Stop, voice-mode off, phone-call pause, a new playback and set switches end a paused session through the existing full-stop paths. An APK without `NativeVoiceTts.pause` (the call rejects or reports nothing paused) falls back to the stop-and-cancel behaviour at the gate. A native resume that reports nothing to resume ends the session instead of leaving it silent.

The gate is covered by the `native-gate` and `desktop` groups of `chatbot-server/tests/fixtures/voice_capture_test.js` and by `voice_lifecycle_test.js`; pause, resume and stop routing by `voice_mode_session_test.js` (`turns`), `voice_mode_native_tts_test.js` and `voice_mode_desktop_tts_test.js`. The Java test also runs the packaged ONNX model against silence; Java stream and JS voice fixtures supply controlled probabilities to verify frame and boundary handling. These checks do not validate far-field speech or TTS echo rejection on an Android device.

Android Auto remains RMS-based and has separate car-noise limitations. Handheld native voice mode uses Silero; probability fixtures verify the stream logic, while echo rejection and far-field performance still require real-device validation.

---

## Android Auto: testing and distribution

This app uses the **Android for Cars App Library** (`CarAppService`, `PaneTemplate`). That choice has strict distribution rules that affect day-to-day development.

### Sideload does not work on real Android Auto (even parked)

Per [Test Android apps for cars](https://developer.android.com/training/cars/testing):

- On a **real** Android Auto session (phone AA UI or car projection), the app must be installed from a **trusted source** (Google Play or Play-internal distribution).
- AA developer setting **Unknown sources** applies only to **media**, **messaging notifications**, and **parked** apps — **not** to Car App Library apps.
- Enabling Unknown sources while parked does **not** make a sideloaded (`adb install`) build appear in the AA launcher. This is Google platform policy, not a project manifest bug.

**Observed:** Wired AA works for other apps; a debug APK installed via `adb` never appears in AA customize/launcher, with or without Unknown sources.

**Workaround for phone/car testing:** [Internal App Sharing](https://play.google.com/console/about/internalappsharing/) or an [internal testing track](https://play.google.com/console/about/internal-testing/) — Play-signed install without a public store listing or full review per iteration.

**Fast local iteration:** Desktop Head Unit (DHU) or AVD-based flows below (sideload is fine there).

### Three testing setups (do not mix install instructions)

| Setup | Where DHU runs | Where Android Auto + your APK run | APK flavor | Connection |
|-------|----------------|-----------------------------------|------------|------------|
| **A. AVD + DHU** (recommended dev loop) | Dev PC | Same Android emulator | `emulator` (`10.0.2.2`) | `adb forward tcp:5277 tcp:5277` (no USB to phone) |
| **B. Physical phone + DHU** | Dev PC | Physical phone | `physical` (or dev server URL) | Wireless `adb connect` + `adb forward` — USB not required; avoid DHU `--usb` (libusb) |
| **C. Real car / phone AA UI** | N/A (real head unit or AA on phone) | Physical phone | Any | Wired AA; install via **Play internal**, not `adb install` |

**DHU architecture (clarification):** DHU emulates the **head unit on the PC**. Android Auto still runs on the **phone or AVD** (head-unit server on port 5277). Your **Chatbot APK must be installed on that device** — you are not installing DHU on the phone. Default connection is **ADB tunneling** (`adb forward`), not USB accessory mode.

### A. Emulator + DHU (all on dev PC)

Community-documented path when USB or GrapheneOS complicates phone testing ([reference](https://stackoverflow.com/questions/76482834/can-we-test-android-auto-purely-in-emulators-2023)):

1. SDK Manager → install **Android Auto Desktop Head Unit Emulator** (`extras/google/auto`).
2. Create AVD with Google APIs / Play image (x86_64; API 33+ reported working).
3. Sideload **Android Auto** (`com.google.android.projection.gearhead`) onto the AVD if not present (Play image or x86_64 APK).
4. Enable emulator developer options and **Android Auto developer mode** (tap AA version ~10× in AA settings).
5. AA settings → **Start head unit server** (developer menu).
6. `adb install` Chatbot APK (`assembleEmulatorDebug`).
7. `adb forward tcp:5277 tcp:5277`
8. Run `$ANDROID_HOME/extras/google/auto/desktop-head-unit` on the PC (Linux/Wayland may need `SDL_VIDEODRIVER=x11`).

Open Chatbot from the **DHU launcher window on the PC**, not the phone launcher.

### B. Physical phone + DHU

1. Install/update **Android Auto** on the phone (on GrapheneOS: **Sandboxed Google Play**).
2. Enable AA developer mode; optionally **Start head unit server** for ADB tunneling.
3. `adb connect <phone-ip>:5555` (wireless ADB is sufficient — no working USB cable needed).
4. `adb install` physical/debug APK.
5. `adb forward tcp:5277 tcp:5277`
6. Run `desktop-head-unit` on the PC (default `--adb`, not `--usb`).

Sideload may work for DHU even when the app never appears in real AA (setup C).

### C. Real vehicle or phone Android Auto UI

- Requires Play-trusted install (internal sharing/track).
- **GrapheneOS:** Wired AA often works well for Play-distributed apps; grant Sandboxed Play / AA permissions as needed. Sideloaded Car App builds still will not list in AA (same CAL policy as stock Android). Extra friction for non-Play apps (installer checks) is documented in [GrapheneOS#3257](https://github.com/GrapheneOS/os-issue-tracker/issues/3257); CAL sideload exemption does not exist on stock either.
- Wireless AA on GrapheneOS is commonly less stable than wired ([issue tracker](https://github.com/GrapheneOS/os-issue-tracker/issues?q=android+auto)).

### Manifest checklist (real AA / DHU discovery)

Already configured in this repo; if the app is missing everywhere, verify:

- `automotive_app_desc.xml`: `<uses name="template"/>` (not `audio` alone)
- `CarAppService` intent-filter: `androidx.car.app.category.POI`
- `com.google.android.gms.car.application` meta-data
- `androidx.car.app.minCarApiLevel` on the service
- Dependencies: `androidx.car.app:app` and `androidx.car.app:app-projected`

`HostValidator.ALLOW_ALL_HOSTS_VALIDATOR` is for local/DHU only; use a production `HostValidator` before Play release.

**Play Store note:** POI apps must meet [car app quality guidelines](https://developer.android.com/docs/quality-guidelines/car-app-quality). A voice chatbot is a stretch for the POI category; internal Play distribution is still required for real AA even when not publishing publicly.

## Build Instructions

Capacitor dependency requirements in `package.json` must match the root entry in `package-lock.json`; the Rust distribution test checks this consistency without pinning a particular release. npm validates resolved version ranges and package integrity during installation.

Scoped `xcode -> uuid` override (GHSA-w5hq-g745-h8pq): `uuid` before `11.1.1` misses buffer-bounds checks in `v3`/`v5`/`v6` when a caller supplies `buf`, so the root `overrides.xcode.uuid` floor (`^11.1.1`) resolves that transitive copy to the patched release. `11.1.1` keeps a CommonJS entry (`dist/cjs`) so `xcode`'s `require('uuid').v4()` path is unchanged.

`xcode` 4.0.0 dropped its `uuid` dependency. The distribution test accepts a lockfile without `uuid` and requires every npm `uuid` entry it finds to be a stable release of `11.1.1` or later.

### Automated staging releases

The private `iac` repository owns the Android staging release workflow and its
host setup instructions in `docs/android-releases.md`. It builds unsigned APKs
on GitHub-hosted runners, then signs them on a local runner with a persistent key.
Published prereleases in this repository use `android-staging-<versionCode>` tags;
these tags and releases are excluded from the Docker publishing workflow.

The staging build installs separately as `com.chatbot.app.staging` and connects
to the staging server. In Obtainium, add this repository's GitHub URL, enable
prereleases, and filter release tags to `^android-staging-` and APK filenames to
`^chatbot-staging-.*\.apk$`. The first installation requires Android's normal
installation permission; later updates can use Obtainium's background updates.
This distribution path is for handheld testing, not Android Auto store approval.

### Local debug builds

Prerequisites: **JDK 21** (not 25+), Android SDK (command-line tools or Android Studio)

Pinned versions (do not bump casually — library compatibility breaks on newer JDKs/AGP):
- Gradle **8.14.3** (`gradle/wrapper/gradle-wrapper.properties`)
- Android Gradle Plugin **8.13.0** (`build.gradle`)
- Java bytecode **21** (Capacitor-generated `capacitor.build.gradle`)

```bash
# Recommended: wrapper script picks JDK 21 automatically
cd android && ./build-apk.sh physical

# Or explicit JDK + Gradle
export JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64
export ANDROID_HOME=/home/malakar/Android/Sdk
cd android && ./gradlew assemblePhysicalDebug

# Build Android APK (emulator flavor)
cd android && ./build-apk.sh emulator

# APK locations
android/app/build/outputs/apk/physical/debug/app-physical-debug.apk
android/app/build/outputs/apk/emulator/debug/app-emulator-debug.apk

# Install via adb
/home/malakar/Android/Sdk/platform-tools/adb install -r android/app/build/outputs/apk/physical/debug/app-physical-debug.apk
```

Product flavors configure `server_url` string resource:
- **emulator**: `http://10.0.2.2:80` (Android emulator's host loopback)
- **physical**: `https://desktop-1.tailfc0df0.ts.net` (Tailscale Serve; https keeps the WebView a secure context so WebCodecs compression engages)

`network_security_config.xml` allows cleartext HTTP for emulator IP and tailscale domains (required for native; the app does not use Web Crypto secure context paths on mobile). For browser dev against the server, prefer localhost or https (e.g. Tailscale Serve).

---

## Files Created/Modified

| File | Action |
|------|--------|
| `docs/mobile-apps.md` | Create — this document |
| `docs/design.md` | Modify — add mobile-apps reference |
| `capacitor.config.json` | Create — root config, synced to `android/app/src/main/assets/` after changes |
| `package.json` | Create |
| `android/` | Create — Capacitor Android project |
| `android/.../MainActivity.java` | Modify — server-pull WebView, disable cache, register plugins |
| `android/.../AndroidManifest.xml` | Modify — audio permissions, CarAppService |
| `android/.../NativeMic/NativeMicPlugin.java` | Create — native mic capture with `VOICE_COMMUNICATION` source + session speakerphone route + keep-screen-on |
| `android/.../audio/VoiceSessionKeepAwake.java` | Create — session-held `FLAG_KEEP_SCREEN_ON` so auto screen sleep cannot pause WebView voice mode |
| `android/.../audio/VoiceModeForegroundSession.java` | Create — session-held microphone FGS so power-button lock cannot kill voice mode |
| `android/.../audio/VoiceModeForegroundService.java` | Create — FGS + CPU wake lock + 15s WebView keep-alive + ongoing notification |
| `android/.../audio/VoiceModeNotification.java` | Create — lock-screen public Stop broadcast |
| `android/.../audio/VoiceModeStopReceiver.java` | Create — Stop without unlocking |
| `android/.../car/ChatbotCarAppService.java` | Create — Android Auto entry |
| `android/.../car/VoiceSession.java` | Create — Android Auto session |
| `android/.../car/VoiceScreen.java` | Create — Android Auto UI, reads server URL from flavor string |
| `android/.../Logger/LoggerPlugin.java` | Create — native logging to adb logcat |
| `android/.../build.gradle` | Modify — product flavors (emulator/physical) |
| `android/.../res/xml/network_security_config.xml` | Create — allow cleartext for emulator + tailscale |
| `android/.../res/values/arrays.xml` | Create — `car_app_supported_types` |
| `android/.../res/values/strings.xml` | Modify — `server_url` per flavor |
| `android/.../util/ServerUrlSetting.java` + `ServerUrlSettingStore.java` | Create — persisted post-install server selection policy + prefs/cookie glue |
| `android/.../ServerSettingsActivity.java` | Create — native Apply/Reset to default/Cancel card (`NoActionBar` + `adjustResize`, `ScrollView` max 420dp, URL keyboard) |
| `android/.../util/ServerUiStyle.java` | Create — shared login-card styling (`#212529`/`#f8f9fa`/`#6c757d`/`#0d6efd`, 8/12dp rounding, 16sp sentence-case, ripple + dimmed disabled, dark bars) |
| `android/.../ServerSettingsPlugin.java` | Create — Capacitor `ServerSettings.open` bridge delegating to MainActivity (preserves result/recreate) |
| `android/.../MainActivity.java` | Modify — WebView origin applies the persisted override (activity recreate on change); offline card shares the helper |
| `android/.../AndroidManifest.xml` | Modify — ServerSettingsActivity uses `NoActionBar` + `adjustResize` (no light bars, keyboard scroll) |
| `static/templates/chat.html` | Modify — settings-panel `native-server-card` (`card mb-3`, `btn-outline-secondary btn-sm`, hidden unless native) |
| `static/templates/login.html` | Modify — login `native-server-settings-wrap` + `native-server-settings` (`btn-outline-secondary btn-sm`, hidden unless native) |
| `static/native-bridge.js` + `static/chat.js` + `static/login.js` | Modify — native-only reveal (`isNativePlatform`) and `ServerSettings.open` wiring |
| `android/.../NativeSecureKeyPlugin.java` | Modify — origin-scoped credential/key pref slots; pending-unlock origin guard; cache clear on server change |
| `android/.../util/ClientLogReporter.java` | Modify — per-call origin resolution for report uploads |
| `android/.../car/VoiceScreen.java` | Modify — per-turn (capture at turn start) origin for /stt /chat /tts |
| `android/app/src/test/java/com/chatbot/app/util/ServerUrlSettingTest.java` | JUnit tests for the selection policy (Android unit suite) |
| `static/voice-capture.js` | Modify — shared `SileroUtteranceGate` for native and desktop capture (`NativeMicUtteranceVAD`, `DesktopUtteranceVAD`); constructed by `static/chat.js` for voice-mode TTS and native bridge |
| `static/deps/vad/` | Create — Silero VAD WASM assets |
| `.gitignore` | Modify — exclude Capacitor build artifacts |

---

## Summary

| Phase | Deliverable | Status |
|-------|-------------|--------|
| 1 | Capacitor Android shell (server-pull) | ✅ Complete |
| 2 | Native mic plugin + native Silero VAD | ✅ Complete |
| 3 | Android Auto voice module | ⚠️ Partial — code/DHU done; production HostValidator + Play-trusted real-AA install still open |
| 4 | iOS build (same codebase) | Pending |

**Total**: ~2-3 weeks for full Android delivery. iOS nearly free after.
# Native server selection

Android build flavor determines the default server address. Root `capacitor.config.json` must define both `serverUrls.emulator` and `serverUrls.physical`; Gradle selects one as `R.string.server_url`. The emulator uses `http://10.0.2.2:80` to reach the development machine directly, without Tailscale. Physical builds use the configured HTTPS endpoint. Users can select another server after installation using the native settings below. WebView loading, credential cookies, native logging and Android Auto share that selection; do not add a competing Capacitor `server.url` override.

### Post-install server selection (editable origin)

After installation, the server origin is **editable** without an APK
rebuild. `ServerUrlSetting` (pure Java, under `com.chatbot.app.util`) owns
the policy; `ServerUrlSettingStore` binds it to `SharedPreferences`
(`chatbot_server_setting/server_url_override`). Selected origin =
validated persisted override, else the flavor default.

- **Validation**: user-entered overrides must be an exact `https://` origin
  — host[:port] only, no userinfo, query, fragment, or any path except a
  single trailing `/` (stripped). Plain HTTP is never accepted as user
  input; the default HTTP emulator endpoint stays reachable through the
  flavor authority (Reset to default), never by typing it.
- **UI**: `ServerSettingsActivity` uses the login screen's dark palette,
  rounded bordered fields, primary Apply button and outlined Reset/Cancel
  buttons. `ServerUiStyle` shares this treatment with the offline screen.
  The form is scrollable, width-limited and resizes around the URL keyboard.
  Buttons are disabled while cookie cleanup runs. Invalid entries show an
  inline error; a no-op closes canceled without purging or reloading.
- **Remembered servers**: each switch records the old and new origin
  (`server_urls_remembered`, same preferences file; valid https origins
  only). Once there is more than one known server, a drop-down above the URL
  field lists the build default, then the remembered servers in first-use
  order. Picking one switches immediately through the Apply/Reset path. The
  ✕ on a row removes that server from the list; the build default and the
  server in use have none. Removal leaves any sealed credentials for that
  origin in place.
- **Entry points**: Server settings appears in the existing chat settings
  panel (opened with the usual gear) and below the signup link on Login.
  Both use the existing Bootstrap button styles and are hidden in ordinary
  browsers. `ServerSettings.open` delegates to
  `MainActivity.openServerSettings`, preserving the activity-result reload
  path. When the server is unreachable, the native offline screen offers
  Retry and Change server. It appears on a reported main-frame error, or
  when a load started by the app (launch, Retry, sign-in return, Switch
  Account) has shown no page after 8 seconds, because the WebView reports
  nothing while a connection hangs (`ServerLoadWatchdog`); a server that
  answers later dismisses it. From the start of such a load until a page
  appears, and while the WebView shows one of the selected
  server's identity-aware proxy pages (main-frame path `/oauth2` or under
  `/oauth2/`, decided by `IapSignIn.isProxyPageUrl`), a native outlined
  Change server button sits at the bottom of the screen above the system
  bars; it is hidden on every loaded app page, behind the offline screen and
  while the app is locked.
- **Apply**: a real change purges the OLD origin's session + credential
  cookies first (cookie jars are host-scoped, NOT host+port+scheme, so
  nothing transfers across a port or scheme change), persists the override
  only after the purge is acknowledged, then MainActivity
  recreates the activity — the CapConfig origin only applies to a newly
  created Bridge, so the old Bridge and its injected JS/cookie origin are
  fully replaced. The remaining native surfaces re-resolve per use:
  `ClientLogReporter` resolves the origin per report call (reports queued
  before a switch keep their pre-switch origin; post-switch reports go to
  the new one), and car `VoiceScreen` pins one origin per voice turn
  (STT → chat → TTS against the origin captured at turn start), so a
  mid-turn selection change cannot splice turn requests across two servers.
- **No credential transfer**: enc-key wraps and sealed credential payloads
  in `NativeSecureKeyPlugin` use origin-scoped pref slots
  (`<originSlotToken>:<account>` — unpadded URL-safe Base64 of the full
  origin, replacing the legacy `:<account>` format). Sealed material bound
  to one origin can never be unlocked against another; legacy untagged
  slots migrate read-only at the flavor default (host+port+scheme never
  collide because the token encodes both). Pending biometric callbacks
  re-check the selected origin before the decrypt completes and reject
  with "server changed during unlock" if the selection moved, and the
  process-wide unlocked-key cache is cleared on every selection change.
- **Persistence**: the override survives restarts and app updates (app
  prefs outlive APK updates). Reset restores the build default
  (`ServerUrlSettingStore.resetAsync`); already-default reset is a no-op.

### Sign-in through the identity-aware proxy

Staging and production servers sit behind an identity-aware proxy (nginx
`auth_request` + oauth2-proxy) that gates every path: an unauthenticated
request is redirected to a provider chooser page whose links point at
`/oauth2/google/start` and `/oauth2/github/start`. Google refuses OAuth in
embedded WebViews, and Capacitor's proxied loads keep only the final
response's cookies, so the provider round trip cannot happen inside the
WebView.

`MainActivity`'s WebView client intercepts main-frame navigations to a start
URL on the selected origin (`IapSignIn.isStartUrl`). `IapSignInFlow` performs
the start request natively without following redirects, stores the proxy's
CSRF cookie in the WebView `CookieManager`, records a pending-sign-in marker
(valid for 10 minutes, persisted so it survives process death) and opens the
provider URL in the system browser. If the start fails or no browser exists,
a toast reports it and the chooser stays. The provider redirects to
`https://<flavor host>/oauth2/<provider>/callback`, which a verified Android
App Link hands back to the `singleTask` `MainActivity` (`onNewIntent`, or
`onCreate` on a cold start). Only a callback matching `IapSignIn.isCallbackUrl`
with a fresh pending marker is accepted; the app completes it natively,
stores the session cookies and loads the returned page, or the server root
(showing the chooser again) on failure. The biometric lock is not bypassed:
the page loads behind the lock overlay. Logs record only coarse outcomes,
never callback queries, provider URLs or cookies.

The App Link host is the build flavor's server host, derived in
`android/app/build.gradle` from `capacitor.config.json` `serverUrls` (staging
CI rewrites those before building); a non-https flavor gets the reserved
`iap-callback.invalid` host. A user-selected override server behind a proxy is
therefore not supported: its callback stays in the browser. Verification
requires the server to publish `/.well-known/assetlinks.json` listing the app
id and the SHA-256 fingerprint of the signing certificate; the `iac` nginx
configuration serves it outside the proxy gate. A debug-signed APK verifies
only if its debug certificate fingerprint is listed as well. The proxy
session lasts about 7 days, after which the chooser appears again.
