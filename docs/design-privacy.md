# Privacy Design Specification

## Design Rationale
Per-set privacy policy separates encrypted application storage from eligibility for outbound processing. The following remain design considerations, not all implemented features:

- **Security Trade-offs**: Server-side encryption (Recoverable Mode) protects against external data theft but remains accessible to system administrators
- **The password reset dilemma**: Password-derived encryption (Private Mode) provides isolation at the cost of unrecoverable data
- **LLM logging risks**: Private sets require local or verified no-retention processing; classification depends on the entire configured processing chain, not merely a local URL or a provider flag
- **Tempest use cases**: Selectable Ephemeral mode remains a future design
- **Hybrid reality**: Local GPU availability allows Private Mode without actual system hosting
- **User experience focus**: Modes map to clear mental models rather than abstract security classes

## Privacy Modes

Saved sets currently support selectable **Private**, **Standard** and **Non-private** outbound-privacy levels. The three-level policy is `private` (local or verified no-retention processing), `standard` (operator-classified reputable third parties with limited/anonymized retention), and `non_private` (everything else). New and legacy sets default to `private`; unclassified destinations default to `non_private`. All saved modes retain application history encrypted under the user's key. Eligibility follows `private < standard < non_private`: a chat may use a destination at its level or a stricter level, independently of tier/access restrictions. Mode changes govern future transmissions, not content previously sent.

### 1. Private Mode [Current Default for Saved Sets]
*   **Best for:** Sensitive personal data, intellectual property, private matters.
*   **Key Management:** **Client-Derived.** The encryption key is derived directly from the user's secret (login password or separate storage password). The server *never* persists this key.
*   **Recoverability:** **None.** If the secret is lost, this data is mathematically irretrievable. Password resets will cause these chats to become inaccessible.
*   **OAuth Implication:** OAuth users must set a separate "Storage Password" to use this mode.
*   **Provider Access:** Only operator-classified Private destinations with local or verified no-retention processing are eligible for model inference, search and voice. A local address, `store: false` or `xai_zdr: true` alone does not establish Private eligibility; the classification must cover the configured service and downstream processing. The server handles plaintext during active requests.

### 2. Standard Mode [Implemented; selectable]
*   **Storage:** Same per-request user-key encryption and lack of server-key recovery as Private.
*   **Provider Access:** Private and Standard destinations are eligible. Standard includes qualified ZDR LLM endpoints, xAI search on ZDR teams (upstream retention is undocumented), and Brave standard search (90-day retention) or enterprise ZDR, when the operator verifies the full route; none qualify as Private solely on those terms.

### 3. Non-private Mode [Implemented]
*   **Storage:** Same per-request user-key encryption and lack of server-key recovery as Private.
*   **Provider Access:** Under the three-level policy, Private, Standard and Non-private destinations are eligible, subject to tier and other access policy. Unclassified destinations default to Non-private. Destinations are classified by the operator.

### 4. Recoverable Mode (Server-Managed) [Planned; not selectable]
*   **Best for:** General tasks, coding assistance, OAuth users.
*   **Key Management:** **Server-Managed.** The encryption key is stored on the server, protected by a system master key.
*   **Recoverability:** **High.** Password resets or OAuth re-authentication allow full access to be restored.
*   **OAuth Implication:** This is the **default** mode for OAuth users.

### 5. Ephemeral Mode (Incognito) [Planned; not selectable]
*   **Best for:** "Digital vapor trails", quick questions, testing.
*   **Key Management:** None (Keys exist only in volatile RAM).
*   **Recoverability:** **Impossible** under the proposed design. Guest chats currently have RAM-only app history, but this does not constrain provider retention and is not a selectable Ephemeral saved-chat mode.

## Risk Mitigation (User-Managed Security)

### 1. Recovery Kit (Emergency Access)
*   **Concept:** A user-downloadable file generated upon account creation/update containing the encryption key or salt.
*   **Usage:** Allows unlocking "Private" chats after a password reset.

### 2. Chat Export (Local Backup)
*   **Concept:** Ability to "eject" data from the system.
*   **Mechanism:** Server generates plaintext/JSON export using the active session key.
*   **Usage:** Users can locally backup their Private chats.

## Implementation Details

### Architecture & Authentication Matrix

| Feature | Password Auth (Current) | OAuth (Planned) |
| :--- | :--- | :--- |
| **Default saved-set mode** | **Private** (using login-derived key) | Not implemented |
| **Private / Standard / Non-private sets** | All use the same user-key encrypted storage | Not implemented |
| **Recoverable chats / account recovery** | Not implemented; lost data key cannot be recovered | Not implemented |

## Per-Request Encryption Key Model
*Implemented June 2026*

Authenticated chat data requires **two independent secrets per request**:

1. **Session cookie** — bearer token proving the HTTP session is logged in.
2. **Enc-key cookie** (browsers: last-used `enc_key` and per-account `enc_key-{username}`) or **`X-Enc-Key` header** (tests / non-browser) — the client-derived Fernet data key. Page JS does not read or send this key.

The server validates the presented key against a per-user **key verifier** (HMAC-SHA256 over the key material) before any decrypt. The key exists in server RAM only for the lifetime of that request (**not** a standing copy in the session store), then is zeroized. Login establishes/rotates the verifier but **does not retain the key** after the redirect.

### Threat model addressed

| Attack | Mitigation |
| :--- | :--- |
| Stolen session / remember cookie used on another machine | Server has no standing key; other machine has no `enc_key` cookie → decrypt fails (401). |
| XSS reading the Fernet key from JS | Enc-key cookies are HttpOnly. Page JS does not unwrap or send the key. XSS can still scrape already-decrypted chat in the DOM. |
| XSS exporting login to another machine | Remember and enc-key cookies are HttpOnly (XSS cannot copy those). There is no `/login/keyauth`; the Fernet key is not a login credential. |
| Full browser profile theft | Cookie jar + profile copy still wins. |
| Server compromise while user idle | Disk holds only AEAD ciphertext and the server holds no standing data key, so idle users' history cannot be decrypted. Cached plaintext is purged within one purge interval after the 1-hour idle TTL. A compromise during active use exposes what the server is processing. |

### In-Memory Plaintext Handling & RAM Lifecycle

This is not end-to-end encryption: an LLM must read plaintext, so the server handles plaintext while serving a request. Within that constraint, this design is as close to E2E encryption as this stack allows. Durable history is stored in `redb` as AES-256-GCM ciphertext, with keys derived from the user's key via HKDF and AAD binding user, set, kind and identity (a forked chat shares blobs still bound to the set that sealed them); set names are sealed too.

The server stores no standing data key. The data key is client-side (HttpOnly `enc_key` / `enc_key-{username}` cookies; native app via the OS secure-key plugin), arriving only with requests from an active session. At password login the client derives it from the password and sends it once; only when Web Crypto is unavailable (a non-native, insecure origin) does the server derive it. The server then sets the HttpOnly cookie. The server validates it per request against the HMAC-SHA256 verifier and zeroizes it after the request. Plaintext necessarily exists in server RAM during request processing, including prompt assembly and LLM calls.

To balance performance with security:
- The process-local `SetCache` (`chatbot-core/src/history/cache.rs`) holds decrypted `Arc<LogicalSnapshot>` snapshots and set summaries.
- Cache limits are a 1-hour idle TTL (`DEFAULT_TTL`), 256 entries and a 64 MiB byte budget. Expired entries are removed on every insert and by the server's background purge task every `SESSION_PURGE_INTERVAL_SECS` (default 300 seconds), so cached plaintext is removed no later than one purge interval after its idle TTL. Evicted snapshots zeroize their decrypted strings on drop (display name, memory, system prompt and every message).
- This zeroization covers cached snapshot buffers; transient per-request copies are freed normally, and plaintext sent to an upstream LLM/search/STT/TTS destination is governed by that destination's retention. Privacy modes Private/Standard/Non-private govern which destinations are allowed.
- The single durable source of truth is always the encrypted ciphertext in `redb`.
- Guest chats are RAM-only and are never written to disk. Guest history keeps at most 2,000 pairs and 16 MiB of text, dropping the oldest pairs first, and at most 50,000 guest HTTP session records are kept (oldest evicted first; authenticated sessions are never evicted). Session state holds session metadata and a sealed working mirror, not standing encryption keys or permanent plaintext history.

### Client-side key storage tiers

| Tier | Platform | UX | Protection |
| :--- | :--- | :--- | :--- |
| **Option 2 (default web)** | Browser | Zero extra steps after login | HttpOnly `enc_key` plus per-account `enc_key-{username}` (`SameSite=Strict`, same max-age as remember). IndexedDB stores account names for the login dropdown only. |
| **Option 3 (opt-in web)** | Browser with WebAuthn PRF (Pseudo-Random Function: authenticator HMACs a salt with a credential-bound secret) | One biometric/PIN per unlock (manual opt-in) | Not on the request path while page JS must not hold the data key. |
| **Option 4 (native keystore)** | Capacitor Android | Biometric/PIN gate on cold-process entry when credential cookies or sealed credentials exist; 1-minute same-process resume lock after backgrounding, except confirmed continuing voice | Android Keystore hardware-backed AES/GCM wrap for cached credentials (`NativeSecureKey` plugin). The gate hides authenticated WebView content until platform authentication. It does not imply all HttpOnly cookies are absent from the WebView jar: live-session cookies remain usable while active. iOS Keychain plugin still open when the iOS target ships. |

Browsers grant secure context (required for Web Crypto key derivation) for https:// origins and http://localhost (or 127.0.0.1). Plain HTTP to other LAN hostnames or IPs will not allow client-side key derivation; login then falls back to server-side derivation. The native Capacitor app loads over plain HTTP and derives the key via the `NativeSecureKey` plugin at password login only (`deriveKeyFromPassword`). On mobile, remembered credentials are sealed into Android Keystore. At cold-process entry, the native shell treats either cached credential cookies in the WebView jar or sealed credential slots as requiring authentication, hides the WebView before its first navigation, and requires biometric/device-credential confirmation before revealing authenticated content. This gate applies even when the WebView cookie jar still contains a live session. The one-minute background resume lock is a separate same-process grace; confirmed continuing background voice is exempt. The login page invokes `purgeCachedCookies`; cookie removal is considered complete only after CookieManager acknowledges the purge, but active-session cookie retention is not described as globally eliminated. Recents overview leaks are blocked via `setRecentsScreenshotEnabled(false)` and focus-toggled `FLAG_SECURE` when unfocused/locked, while allowing in-app screenshots when focused and unlocked.

For LAN/browser development with full Private Mode support, use Tailscale Serve (or equivalent) to terminate TLS on your node with publicly-trusted certs, or access via http://localhost. See the development notes in README.md.

The native resume-lock overlay requires successful biometric/device-credential authentication for both Unlock and Switch Account. Unavailable, cancelled or failed authentication leaves the overlay locked and does not navigate; account switching begins only after success. Native TTS download/retry/queue diagnostics omit bearer URLs and throwable text that could contain those URLs, retaining status codes, attempt numbers and fixed failure descriptions.

Enrollment flow: login derives the key client-side (or on the server if Web Crypto is unavailable) → server stores the key verifier and sets HttpOnly `enc_key` and, when remember is checked, `enc_key-{username}` → IndexedDB records the username for the login dropdown. Data requests send the cookies; tests may send `X-Enc-Key`.

### Transport requirements

- Browsers send the key in **HttpOnly** `enc_key` / `enc_key-{username}` cookies (`Path=/`, `SameSite=Strict`, `Secure` when CSRF is on). Tests and non-browser clients send `X-Enc-Key`. `<img src>` uses the Path=`/` `enc_key` cookie. Page JS must not write a JS-visible copy.
- Must travel over TLS (reverse-proxy terminated HTTPS in production).
- Must **never** appear in access logs, `tracing` spans, or error reports. Proxies should scrub `Cookie` and `X-Enc-Key` from logs.

### Migration

Existing users without a verifier get one created at **password login** (not from a data request presenting `X-Enc-Key`). Until a verified enc-key cookie (or test header) is present, encrypted endpoints return **401** with a clear unlock message.

### Remembered devices & cached logins
*Implemented August 2026*

**Remember this computer for 30 days** (login checkbox, checked by default; unchecking opts the device out and revokes any token it holds) issues a durable device token that restores the HTTP session after a server restart. Design properties:

- **Session-only.** The token restores the HTTP session; every data endpoint still requires the enc-key cookie (or `X-Enc-Key`), so a stolen remember token on another machine decrypts nothing (two-secrets model unchanged).
- **Hashed at rest, rotated on use.** The server persists only a hash of the token's current secret, and every restore rotates it. A process-wide lock serializes concurrent resumes. A mismatched secret fails closed without deleting the family: unauthenticated deletion on partial-token knowledge would permit denial of service, and theft of a current secret is indistinguishable from bearer use. The previous-generation secret is still accepted for forget revocation so a rotation-then-forget succeeds. Re-login as the same account refreshes that family instead of minting another. Logging in as a different remembered account mints or refreshes that account's family and does not revoke the previous account's. Logout does not revoke it.
- **HttpOnly cookie** (`Secure` when CSRF is on, automatically sanitized for plain HTTP) — the server cookie sanitization middleware strips `Secure` for plain HTTP requests without HTTPS proxy headers, allowing Android WebView / RFC 6265bis clients to accept cookies without requiring `csrf: false`. Reverse-proxied HTTPS requests retain the `Secure` flag.
- **Silent resume on app entry.** `GET /` restores a remembered session for guest visitors, making restarts invisible, and writes the rotated secret to both the last-used `remember` cookie and that account's `remember-{username}` cookie; when the presented enc-key verifies, both enc-key cookies are re-issued with the remember lifetime. For a logged-in session that no remember family covers, `GET /` re-issues a verified last-used `enc_key` with the session max-age, so it slides with the session. `/login` never auto-restores — it is the account-selection surface. When a live page's request 401s mid-use (e.g. after a restart), the client transparently re-establishes the session (`POST /login/remember` with a bootstrapped CSRF token, adopting the restored session's CSRF from the response) and retries the call — no reload, no prompt; it only falls back to `/` when the device holds no valid token.
- **Cached-account picker.** Accounts remembered on this device appear in the login page's account dropdown. Login with no password calls `POST /login/remember` (per-account `remember-{username}` cookie, else last-used `remember` if it matches). A matching `enc_key-{username}` cookie (or test `X-Enc-Key`) is copied onto last-used `enc_key` — it cannot mint a session. Data requests and cookie promotion prioritize the authenticated session user's account cookie (`enc_key-{username}`) over generic last-used cookies, preventing cross-account key misattribution. Password is hidden unless restore fails; a typed password still posts `/login`. A ✕ control forgets an account locally and `POST /login/forget` revokes this device's remember token only when that cookie belongs to the forgotten username, while always clearing that account's specific cookies.
- **Checkbox semantics.** Checked: issue/refresh the 30-day last-used `remember` cookie, a per-account `remember-{username}` cookie, last-used `enc_key`, and `enc_key-{username}` (same max-age). Unchecked: revoke that account's remember family, clear `enc_key-{username}` (and native keystore entry), and issue a session-scoped enc-key cookie without inheriting or clobbering other accounts' remember tokens. **Switch account** (`GET /logout`) clears the session and last-used `enc_key` and redirects to `/login`; it and `POST /login/forget` send `Clear-Site-Data: "cache"` so decrypted history images cached `immutable` by the browser are dropped; remember and `enc_key-{username}` cookies stay so cached accounts remain password-free. **Log out of this computer** forgets this account on this device (`POST /login/forget` + local slot) then logs out. ✕ on the login dropdown is the same forget. Visiting `/login` as a guest drops `remembered: false` username slots; remembered slots stay until forgotten or aged out (30 days, sliding on use).
- **Data-key verifier.** The HMAC verifier used on every enc-key check does not expire and is created only at password login. Missing verifiers are not enrolled from data requests (a stolen session cannot rebind the key). Pre-JSON `{user}_kv` files migrate in place.

### Trade-offs (session restore vs encryption key)

| Choice | What we kept | What we gave up |
| :--- | :--- | :--- |
| **Remember cookies** (HttpOnly; last-used + per-account) | Checkbox still means: no password on this computer for 30 days (app entry + login dropdown until ✕). XSS cannot copy the cookies. Logout is not forget. | Profile copy of the cookie jar still restores a session (not decrypt). |
| **No `/login/keyauth`** | The Fernet key cannot mint a session on another machine. | A copied IndexedDB slot is not enough to log in. |
| **HttpOnly `enc_key` + `enc_key-{username}`** | Cookie covers `<img>` and fetch. XSS cannot read the key from JS. Switch account stays password-free. | Cookie `Path=/`. Proxies must not log `Cookie` / `X-Enc-Key`. Profile copy still steals the cookie jar. |
| **First-party JS + tight CSP** | CDN compromise cannot run on this origin. | Vendored jquery/bootstrap/marked/hljs in `static/deps/`. |
| **Trusted Types** | `require-trusted-types-for 'script'`; first-party sinks use policy `chatbot`. | Policy `default` is identity so jquery/bootstrap/highlight.js still assign HTML. Accidental library sinks are not locked. |
| **WebAuthn PRF not default** | Desktops without Hello/Touch ID/a security key still work. | Profile copy of the default web store is only a partial mitigation. |

A compromised origin (XSS that runs) can still read decrypted chat in the DOM. CSRF tokens do not stop XSS. There is no posture where the page is owned and private chat stays private.

## Current Architecture Status

Saved chats currently have selectable **Private / Standard / Non-private** modes with per-request keying. Neither Recoverable/server-key storage nor selectable Ephemeral chats exist. Coding-agent execution is not implemented.

1.  **Authenticated Users:**
    *   Durable chat sets live in **redb** as AEAD (AES-256-GCM + HKDF) ciphertext via `HistoryService` (see [design-history-store.md](design-history-store.md)). Display names and the authoritative versioned `SETS_POLICY` mode are encrypted; legacy sets without a policy row read as Private, and newly created sets write Private. Forks inherit source mode. Listing projects mode without decrypting history; regular history edits cannot change it.
    *   Optional multi-set plaintext snapshot cache keyed `(user, set_id)`; session may still hold a Fernet-sealed **working mirror** of the active set for the request path (not durable SoT).
    *   Keys are derived from the login password on the client.
    *   The server stores only an HMAC key verifier, not the data key.
    *   Browsers send the key in HttpOnly cookies; page JS never holds it. WebAuthn PRF is not on the request path.
    *   **CRITICAL LIMITATION:** There is **NO Account Recovery**. Losing a password means permanent data loss.
    *   OAuth is not yet implemented.
    *   `POST /set_privacy` requires authentication, CSRF, the user key, an owned set and an expected set version. It atomically advances policy and version with CAS (`409 version_conflict` for a stale version). A shared in-process set-level coordinator holds content permits through outbound work and rejects mode changes during active work with `409 privacy_busy`; this is not a cross-process coordination guarantee.
    *   Operator-configured model, model-native search, Brave search, STT and TTS privacy classifications default to Non-private. Private content can reach only destinations classified Private; Standard permits Private or Standard destinations, while Non-private permits all three, subject to tier and voice access rules. Chat/regenerate deny an incompatible model or requested search before transmission with `403 privacy_restricted`, including checks for fallback destinations. Classification is an operator assertion about the full route, not proof of upstream deletion.
    *   Voice requests bind an owned `set_id` to the initiating conversation. Authenticated old clients without one use an immutable Private context with a valid key, never the active set; disallowed voice destinations are denied. Guests without `set_id` retain guest access rules with **no Private guarantee**; guests with `set_id` and authenticated requests with invalid/foreign IDs are rejected. TTS authorizes at token admission and again at delayed synthesis, retaining the bound destination without retaining the data key; a successful set-mode change or set deletion invalidates queued/cached tokens for that set, while active synthesis blocks a mode change. Authenticated clips reused across tokens keep the sanitized text and audio in RAM for up to 30 minutes, keyed by the full binding and destination; guests are never cached, and the same mode change or deletion drops that set's clips.
    *   The shared UI indicates 🔒 Private, Standard or Non-private, deliberately confirms transitions to Standard and Non-private from stricter levels, and gates saved-set send/search/voice until policy loads. It gates incompatible destinations without silently changing the selected model. Guest UI calls history “Temporary in this app” and distinguishes provider retention.

2.  **Anonymous Users:**
    *   Guests have RAM-only application history (no redb or `X-Enc-Key` requirement), not selectable Ephemeral mode or an upstream-retention guarantee.

### User-owned coding-agent connections

Connections are encrypted per-user settings, fixed as `non_private`, and independent of the selected chat. Their URLs and Basic credentials are encrypted with the user's data key; the service requires a valid key verifier and exposes redacted records. Deployment policy gates eligible accounts and destinations separately. Explicit checks request only authenticated service health metadata (no prompts, chat names/history, or files); results are bounded, sanitized reachability observations, not lasting authorization; a failed or timed-out check records the connection as `unreachable`. Deleting a local record does not revoke remote credentials. Routes: `GET/POST /agent_connections`, `PATCH/DELETE /agent_connections/{id}`, and `POST /agent_connections/{id}/check`.

Coding-agent execution remains unimplemented. Intended scope: require an owned connection and authorized Non-private set for submission; expose only owned remote sessions and filtered events; recover activity and support cancellation; do not expose native session/config/auth/file APIs as an arbitrary proxy.

## Roadmap

### Phase 1: Recoverable Mode & UX (future)
- [ ] Implement Server-Managed Key infrastructure.
- [ ] Add Recoverable storage to saved-set selection if designed and implemented; it is independent of the three outbound-privacy levels.
- [ ] Add tooltips explaining the "No Recovery" risk of Private Mode.

### Phase 2: OAuth & Hybrid Auth
- [ ] Implement OAuth (GitHub/Google).
- [ ] Build "Storage Password" flow for OAuth users accessing Private Mode.

### Phase 3: Advanced Features
- [ ] **Chat Migration:** Allow converting a chat from "Private" to "Recoverable".
- [ ] **Recovery Kit:** Implement the UI/Logic to generate and accept emergency kits.
