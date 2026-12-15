# AGENTS.md - Development Guide

Project-specific agent instructions for chatbot-rust.

Cross-project direction for privacy-aware chat, agents, and workspaces lives in the sibling `../ai-platform-design/design.md`; implementation details remain in this repository.

Current privacy behavior: [docs/design-privacy.md](docs/design-privacy.md).

## Running tests

**Use targeted tests by default for faster iteration.** Run the smallest relevant package and test target via `testctl`, adding a test-name filter when appropriate. Do not run `cargo test` on the host or agent toolchain. GitHub Actions runs every suite on each branch push and pull request, so a full local run is never a completion requirement here: this takes precedence over any general rule that asks for a full-suite run before reporting a task complete. Run a full local suite only when the user asks for one.

```bash
testctl --project chatbot-rust --suite test --repo /workspace/chatbot-rust --package chatbot-server --test integration --filter js_syntax::
```

| Suite | Agent (`testctl`) | Host | CI job (workflow) |
| --- | --- | --- | --- |
| Rust workspace (includes the Node-driven `static/*.js` tests and DNS sidecar tests) | `testctl --project chatbot-rust --suite test --repo /workspace/chatbot-rust` | `docker compose up -d --build dns && docker compose run --rm tests` | `tests` (`docker-build-push.yml`) |
| Android JVM unit | `testctl --project chatbot-rust --suite android-unit --repo /workspace/chatbot-rust` | `npm ci && npx cap sync android && (cd android && ./gradlew testPhysicalDebugUnitTest)` | `android-unit` (`docker-build-push.yml`) |
| Browser (Playwright, `tests/browser/`, real server binary + Node mock upstream) | — | `(cd tests/browser && npm ci && npx playwright install chromium && npm run test:browser)` (`CHATBOT_SERVER_BIN` or the cargo debug binary) | `browser` (`docker-build-push.yml`) |
| Served-asset secret scan (secret field names and provider key value patterns) | — | `bash .github/scripts/verify_no_secrets.sh && bash .github/scripts/test_verify_no_secrets.sh` | `secret-scan` (`ci.yml`, and `docker-build-push.yml` as a `ci-ok` publish gate) |
| Release image smoke (`/health`, `/`, `/static/chat.js` on a secret-free container) | — | `.github/scripts/smoke-release-image.sh IMAGE` | `build`, before push (`docker-build-push.yml`) |

`ci-ok` (`docker-build-push.yml`) succeeds only when every test job in its `needs` list succeeded; add new test jobs there.

Integration tests are consolidated so each crate links few test executables. `chatbot-core/tests/integration/` and `chatbot-server/tests/integration/` each build one `integration` binary: `main.rs` declares one `mod <file>;` per former test file, and the server's `main.rs` declares the shared `tests/common/mod.rs` once (modules use `crate::common`). Run one former file with `--test integration --filter <file>::`. Files that change process-global state (cwd, env vars, global config/rate-limit resets, `TestWorkspace`, global error counter or log capture) are modules of each crate's `tests/stateful/` binary instead, laid out the same way; every test there holds the shared test lock for its whole body (`common::test_lock()` in the server, `crate::test_lock()` in core). The server lock restores the env vars tests set to their values before the first test, resets config, the rate limiter and the error counter, so tests do not see each other's leftovers. Production code has no test hooks: server tests that need model or search output point the provider `base_url` and `search_providers.brave.base_url` at `common::MockUpstream` (scripted SSE chunks, per-chunk delay, Brave tool call, recorded requests; `tests/common/mock_upstream.rs`), or give owned routers `GenerationDeps::with_fake_*` inputs. `common::owned_router` (`tests/common/owned_router.rs`) builds a router whose identity, chat/history, accounts, config, rate budgets, generation and TTS are all owned and rooted in a temporary directory. Only files that assert first initialisation of a process-global store keep their own top-level `tests/<file>.rs` target; the header comment of each `main.rs` lists them and why.

To add a test file: if it does not touch process-global state, create `tests/integration/<name>.rs`, add `mod <name>;` to `tests/integration/main.rs`, use `crate::common` instead of `mod common;`, and write `include_str!` paths relative to `tests/integration/` (one more `../`). If it does, add it to `tests/stateful/` the same way and take the test lock first in every test. Add a top-level `tests/<name>.rs` target only when it needs a fresh process.

The `tests` service caps CPU pressure at half the physical cores (`CARGO_BUILD_JOBS` / `RUST_TEST_THREADS`, min 1; SMT threads excluded) plus a hard `cpus` quota in cores' worth of CPU time (default 3, `TEST_CPUS` override) that also bounds single-rustc LLVM threads; adjust there if needed, not per-invocation.

Use `--package NAME` (repeatable), `--test TARGET` or `--lib`, and `--filter NAME` with optional `--exact` to select relevant tests. Omit selectors for a full workspace run. Select a package and target when possible to avoid compiling unrelated test binaries. Confirm the intended tests actually ran: a filter matching zero tests is not verification.

**Do not repeat unchanged green tests.** Tee output to `temp/test-logs/` and inspect the saved file if you need details again. Expand to other affected targets when the change affects shared behavior. When the affected scope cannot be covered reliably by targeted tests, say so and name what CI will cover instead of starting a full local run.

If a test fails because implementation code needs fixing, fix the code and re-run the affected tests. Never weaken or rewrite a test's expectations to make broken code pass. Updating existing tests is expected when the change intentionally alters the behavior or wiring they cover (refactors, replaced code paths, harness dependencies); make those updates without stopping and call them out in the handoff. Do not narrow a selection to hide a known failure, ignore failures, or declare the task done while required tests are failing.

First-party `static/*.js` is parsed by the `js_syntax` cargo test (`oxc_parser`, locked in `Cargo.lock`). Do not install Node/npm for this, and do not add hand-rolled brace scanners.

Node fixtures under `chatbot-server/tests/fixtures/` (`static/chat.js` is loaded by the `page_chat` fixture) register completion through `lib/settle_guard.js` when async; the process fails if it exits before `done()` or on an unhandled rejection.

Logs: `temp/test-logs/`. Caches: `temp/.cargo/`; image layers stay in the Docker daemon's own build cache.

## Build & Run Commands

- Tests (default): `testctl --project chatbot-rust --suite test --repo /workspace/chatbot-rust --package PACKAGE --test TARGET` (or `--lib`; optionally add `--filter NAME --exact`). Omit selectors only when a full workspace run is warranted. On the host, start DNS with `docker compose up -d --build dns` before `docker compose run --rm tests` (full suite).
- Do not run `cargo test` / app binaries outside that container
- Allowed compose from the sandbox: **`tests` only**. It injects its own env and does not need workspace `.env`.
- Do **not** `docker compose up`, `build`, or recreate **`webserver`**. Ask the **user** to rebuild/restart those on the host when a live deploy is needed.

`static/` and templates are **copied into the image at build time** (hermetic Docker). UI/asset changes do not show on a running phone or browser until the user rebuilds/restarts **webserver on the host**. Agents should note that in the handoff, not run compose themselves.

## CI/CD

- Work lands on `main` only from a branch whose CI is green: push the branch (or open a pull request), wait for the required checks `ci-ok` and `secret-scan`, then merge. Do not push untested commits straight to `main`.
- `.github/workflows/docker-build-push.yml` runs the test jobs on every branch push and pull request. On `main`, tags and releases, `build` (`needs: ci-ok`) builds the release image once, smoke-tests it, and pushes that same image. An image existing on Docker Hub implies a green commit.
- The `tests` job persists the compose service's `temp/.cargo` (registry, git, pruned target) and `temp/.docker/tests` (exported only in CI, by `deploy/compose/docker-compose.ci.override.yml`) with `actions/cache`, keyed on `Cargo.lock` and the toolchain (`rust-toolchain.toml` plus the Dockerfile's `FROM rust:` line; `rust-toolchain.toml` pins the same version as that line, guarded by `docker_build.rs`); `android-unit` caches Gradle through `actions/setup-java`.
- After a successful Docker Hub publish from a `main` push, the workflow dispatches `chatbot-rust-images` to `Soren8/iac`. Configure repository variable `IAC_APP_ID` and secret `IAC_APP_PRIVATE_KEY` in this repository. The GitHub App must be installed on `Soren8/iac` and have repository `Contents: Read and write` permission so the token can create a repository dispatch. The workflow mints a token scoped only to `iac`.
- `.config-version` (repo root) is the minimum config schema version the app requires; the image carries it as the `chat.config_version` label, and the deploy side (iac) gates image deploys on it. Bump it in any PR that makes the app need new config keys. See `iac/docs/cicd.md`.
- Config parsing tolerates unknown keys at runtime (forward-compatible config deploys); typo protection lives in the `config_example_has_no_unknown_keys` test, which fails on unknown keys in `.config.yml.example`.

## Code Style Guidelines

- **Imports**: Standard library first, then third-party, then local modules
- **Error Handling**: Use `anyhow` or `thiserror` for error handling, log errors appropriately with `tracing`
- Use logging (via `tracing`) instead of print statements for debugging

## Scratchpad / Temp Files

- Preserve the `temp/.cargo/` cache directory; do not delete it because it stores Rust build artifacts used by other agents. If it is missing, recreate it inside `temp/` (never at repo root).
- Keep Docker build caches under `temp/.docker/`; create that directory inside `temp/` when needed so the repository root stays free of sandbox artefacts.
- Store test run artifacts under `temp/test-logs/`; do not create a top-level `test-logs/` directory.

## Important Notes

- **NEVER destroy uncommitted work.** Do not run `git checkout --`, `git restore`, `git reset --hard`, `git clean -f`, `rm` on untracked files, or any equivalent that discards uncommitted changes — including files owned by other agents. Uncommitted work is sacrosanct. Only the user may authorize discarding it, explicitly, per path.
- **IMPORTANT:** Desktop and mobile (Capacitor) must work as similarly as possible. Diverge only when a Capacitor/WebView/OS limitation makes the shared path impossible. Do not invent a second architecture, playback pipeline, or API shape for native.
- Before starting work, read `docs/design.md` and `docs/design-privacy.md` to align with the current architecture and privacy posture.
- Always validate provider configurations before committing
- Never add cache busting mechanisms (e.g., query parameters on script tags) unless the user explicitly asks for it. Assume the user knows how to clear their cache.
- When searching, skip gitignored trees (`data/`, `temp/`, `target/`, `.git/`) — they are large and noisy.
- Do not read `.env`, `.config.yml`, or `data/` unless the user explicitly asks you to; in the sandbox these paths are stubs or examples only.
- The `/tts` endpoint uses a two-step "Pre-sign" pattern for browser compatibility: a `POST` to `/tts` submits text and receives a token, followed by a `GET /tts_stream/{token}` for native browser streaming. `POST /tts` requires CSRF and respects `tts_access` (`anyone` | `authenticated` | `premium`; default `anyone`). Do not reintroduce unauthenticated webserver `/api/tts*` routes; the `tts:` provider (chatbot-voice or a hosted OpenAI-compatible API) is a backend the webserver calls, not a public product API.
- Voice-mode barge-in (native and desktop) errs toward interrupting: TTS pauses after 3 frames (about 100 ms) above 0.5, where a lower frame subtracts one instead of resetting the count; non-empty STT text stops it and cancels or amends the reply, any other utterance outcome resumes it. Recording and interruption stay separate gates. Do not tighten it back toward confident-speech-only; a missed interruption is worse than a spurious one. Details: [docs/mobile-apps.md](docs/mobile-apps.md) (TTS barge-in policy).
