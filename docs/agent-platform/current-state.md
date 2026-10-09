# Current State and Gap Analysis

Snapshot of `chatbot-rust` relevant to an agent platform, with the gaps each
later document closes.

## Backend

### Crates and ownership

- `chatbot-core` owns business rules: prompt assembly and context truncation
  (`chat.rs`: `prepare_prompt_messages`, `prepare_chat_messages`,
  `strip_think_tags`), session state and generation leases (`session.rs`,
  `ChatService`), encrypted history (`history/` with `api.rs`, pure `ops.rs`,
  sealed `store/`, `crypto.rs`), configuration, privacy levels, and encrypted
  agent-connection records with egress validation (`agent_connections.rs`,
  `agent_egress.rs`).
- `chatbot-server` adapts HTTP: chat and regenerate handlers, the durable
  generation registry (`generations.rs`), providers (`providers/`), Brave search
  (`search.rs`, `brave.rs`), agent connections, idempotency, policy and the Axum
  router (`lib.rs`). `AppServices` (`services.rs`) owns injected dependencies.

### Model access

- Providers are a closed enum: OpenAI-compatible and xAI. Provider config holds
  identity, type, model, context size, endpoint, key, retry bounds and search
  settings.
- Tool use is limited to search. The Brave flow streams until the model emits a
  `brave_web_search` call, runs the search, injects up to 8,000 characters of
  results as a user message, and streams a follow-up. Tool-aware streaming falls
  back to a plain stream if it fails before any content was sent. xAI may use its
  native `web_search`; privacy policy can forbid that fallback. `/chat` requests that
  enable web search continue through the legacy chat path rather than the native-thread bridge.
- There is no general tool registry, no tool-result message role in the prompt
  DTO, no multi-step sampling loop and no parallel tool calls.

### Agent threads

- Startup scans durable thread indexes for running work. Server-managed Native turns are recovered as interrupted and continued using persisted settings; other running threads are marked interrupted and await a client key without automatic resumption.

### Durable generations

- Opt-in with `X-Generation-Mode: durable`, `set_id`, `expected_version` and an
  `Idempotency-Key`. Admission returns 202, `X-Generation-Id` and an NDJSON view.
- A worker owned by `AppServices` holds the provider stream, the privacy permit,
  the reservation and the admitting request's data key, for at most 30 minutes.
- Events: `{generation_id, seq, type, channel: answer|thinking, text}`; heartbeat
  every 5 s; buffer capped at 4 MiB / 8,192 events; finished entries are kept for
  a replay grace period. Routes are owner-scoped.
- The registry is RAM-only. A process restart loses active work and replay
  history. Admission is serialized and allows one active generation per set.

### History and encryption

- redb store, AES-256-GCM with random 96-bit nonces, HKDF-SHA256 subkeys from the
  user's data key, AAD binding owner, set id, blob kind/format and set version.
- Mutations are pure transforms committed with compare-and-swap on set version.
- The data key is client-derived and arrives per request (HttpOnly cookie or
  `X-Enc-Key`), validated against an HMAC verifier and zeroized afterwards. The
  server holds no standing key. Background work cannot decrypt history unless a
  request supplied the key.
- A set stores chat *pairs* (user text + assistant answer, optional images).
  There is no representation for tool calls, multi-item turns or nested runs.

### Privacy

- Levels `private < standard < non_private`. A task may use a destination at its
  level or stricter. Providers default to `non_private`; sets default to `private`.
- A shared in-process coordinator holds content permits through outbound work
  and blocks privacy-mode changes during active work (`409 privacy_busy`).

### Agent connections

- Per-user encrypted OpenCode connection records (URL + Basic credentials sealed
  with the data key, AAD = owner + record id + revision), fixed `non_private`.
- CRUD under `/agent_connections` and `POST /agent_connections/{id}/check`, which
  calls only `/global/health` with DNS pinning, forbidden-IP rejection, no
  redirects, no proxy, a 2-slot semaphore, a per-user rate limit and a 10 s
  timeout. No prompts, sessions or files are ever sent. There is no execution.

- Runner-side SSH clone, fetch and push accept an operation-scoped private key
  and pinned `known_hosts` entry. The runner uses strict host-key checking and
  `IdentitiesOnly`, stores the key only in a mode-0600 temporary file outside
  the workspace, and removes operation files afterward. SSH remotes without a
  matching pin fail closed; control-plane SSH connection configuration remains
  unavailable.

## Agent platform

- The agent runner supports generic ACP over stdio, selectable as Gemini CLI
  (`gemini --acp`), Hermes (`hermes acp`), or a configured command
  (`AGENT_RUNNER_ACP_COMMAND`, defaulting to Gemini). ACP authentication uses
  only the user's own provider login; permission choices map to advertised ACP
  options and the runner records the provider session for resume when supported.

## Frontend

- Server-rendered Minijinja (`home.rs`, `static/templates/chat.html`) plus
  vanilla UMD JavaScript modules with explicit dependencies:
  `activity-sync.js` (durable start/attach/replay/stop/recover, sequence gaps,
  exponential backoff, 20 s silence timeout), `conversation-state.js`
  (set-version and generation fencing), `chat-renderer.js` (safe DOM builders),
  `session-client.js` (CSRF and 401 retry), `chat.js` (coordinator).
- `activity-sync.js` collapses durable events back into a text stream with
  `<think>` blocks so the old renderer can consume it. Rendering is therefore
  string-oriented: there is no per-item DOM model.
- Android uses a Capacitor WebView; Android Auto is a native `VoiceScreen`
  (`PaneTemplate`) speaking `DurableVoiceProtocol`.
- JavaScript tests are Rust tests that run Node fixtures under
  `chatbot-server/tests/fixtures`.
- Android polls pending agent requests while its activity is started and posts
  content-free approval notifications; notification decisions are limited to
  exec requests, with pending-request reconciliation dismissing resolved items.
- Optional Firebase Cloud Messaging sends data-only approval events. Operators
  configure `fcm.service_account_path` and `fcm.project_id` in `.config.yml`,
  and provide the Android build's `google-services.json`; without server
  configuration, push sending is disabled and Android polling remains the
  fallback. The service-account file must be available to the server at runtime
  and kept secret.

## Agent-platform implementation status

- The `apply-patch` crate accepts Codex-style whitespace around patch boundary
  markers and empty patches, strips valid heredoc wrappers without synthesizing
  missing patch markers, and matches Codex `seek_sequence` exact, whitespace,
  Unicode punctuation/space, and EOF-anchored lookup behavior. Parity fixtures
  live in `apply-patch/tests/codex_parity.rs`.

### Thread turn snapshots

- Native runner turns snapshot their worktree before model execution, produce a `TurnDiff` before `TurnCompleted`, and prune snapshot refs after 14 days or the latest 50 per thread.
- `POST /threads/{id}/turns/{turn_id}/undo` confirms sorted changed paths, restores the snapshot and records an undo notice plus developer history. `POST /threads/{id}/fork` copies pre-turn history and forks a worktree from a turn snapshot; absent snapshots and shared scratch directories produce history-only forks.
- The runner excludes ignored and oversized untracked paths from snapshots. `SnapshotTaken.not_restorable` is persisted per turn and replayed from the event log; undo includes those paths in confirmation and its `skipped` result, passing them to the runner's restore keep-list so oversized untracked files survive. Turn diffs are exact binary Git diffs; no path-list field is included in the `TurnDiff` event.

## Sandbox escape validation

- `agent-runner/tests/sandbox_escape.rs` checks bwrap workspace-write containment
  for shell writes and symlinks, host `/tmp`, host-loopback networking in `None`
  mode, and hidden helper sockets. It also checks file reads and `apply_patch`
  against symlink escapes; bwrap-dependent checks use the sandbox suite's explicit
  probe-and-report skip behavior when enforcement is unavailable.


| # | Gap | Closed by |
|---|---|---|
| G1 | No agent loop: one sampling request per answer, no tool results in history, no follow-up decision | `agent-loop.md` |
| G2 | No tool registry, no exec/patch/fs tools, no approvals, no sandbox | `tools.md` |
| G3 | History stores pairs, not threads/turns/items | `events-and-storage.md` |
| G4 | Durable events are RAM-only, text-only, two channels | `events-and-storage.md` |
| G5 | No filesystem, repositories, worktrees or GitHub identity | `workspaces-git.md` |
| G6 | No execution host; webserver must never gain engine authority | `architecture.md` |
| G7 | Agent connections cannot submit work or observe events | `harness-adapters.md` |
| G8 | Provider layer lacks the Responses/Messages tool-calling shapes, reasoning items, prompt caching, usage accounting | `agent-loop.md` §4 |
| G9 | Per-request key custody blocks unattended Private runs | `architecture.md` §5 |
| G10 | Renderer collapses everything into text | `ui.md` |

## Assets to keep

- The durable activity contract (connections are disposable views; dropped
  connections never cancel work or duplicate turns) becomes the run contract.
- Idempotency receipts, owner-scoped routes and CAS mutations carry over.
- The privacy eligibility lattice and fail-closed egress validator extend to
  every outbound path an agent opens.
- The AEAD/AAD discipline extends to event-log records.
- The explicit-dependency JS module style and Node-fixture tests extend to the
  new event reducer and item renderers.
