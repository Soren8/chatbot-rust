# Browser tests

`tests/browser/` holds page-level tests: the real `chatbot-server` binary, the
real `static/` client and a real Chromium, driven by `@playwright/test`. The LLM,
TTS and STT upstreams are a deterministic mock (`tests/browser/mock-upstream.js`)
that the server reaches through ordinary `.config.yml` base URLs; no test hook
env vars are involved.

## Layout

- `global-setup.js` starts the mock, writes a temporary `.config.yml`
  (`Mock LLM`, TTS and STT all `privacy_level: private`, `tts_codec: wav`,
  CSRF on), and starts the server on a free loopback port with that directory
  as its working directory, `HOST_DATA_DIR` under it and
  `CHATBOT_STATIC_ROOT=<repo>/static`. Set `KEEP_BROWSER_WORKDIR=1` to keep the
  directory and its `server.log`.
- `mock-upstream.js` answers `/v1/chat/completions` (SSE), `/v1/audio/speech`
  (PCM tone) and `/v1/audio/transcriptions`. The last user message selects the
  reply: `[slow]` streams for about 30 s, `[fail-once:KEY]` fails once with HTTP
  500, `[code]` returns a fenced code block, anything else is echoed. Tests read
  what reached it from `GET /__requests` and clear it with `POST /__reset`.
- `fixtures.js` records page errors, console errors, failed responses, every
  request and every dialog for each test, and provides sign-up and send helpers
  plus a Capacitor stub for the native-only paths.
- `specs/*.spec.js` are the tests. Tests that need the mock upstream carry the
  `@upstream` tag in their title.

## Running locally

```bash
cargo build -p chatbot-server
npm ci --prefix tests/browser
(cd tests/browser && npx playwright install chromium)   # or set PLAYWRIGHT_CHROMIUM_PATH
npm run test:browser
```

`CHATBOT_SERVER_BIN` overrides the binary path (relative to the repository
root); by default the suite uses
`<cargo target dir>/debug/chatbot-server` from `cargo metadata`.
`PLAYWRIGHT_CHROMIUM_PATH` makes Playwright use an installed Chromium instead
of its downloaded build. Arguments after `--` reach Playwright, for example
`npm run test:browser -- specs/sets.spec.js` or `-- --grep @upstream`.

To test a server that is already running (for example the executor preview),
set `CHATBOT_BASE_URL`. No server or mock is started then, so select the tests
that need no upstream:

```bash
CHATBOT_BASE_URL=http://preview-chatbot-rust:8080 PLAYWRIGHT_CHROMIUM_PATH=/usr/bin/chromium \
  npm run test:browser -- --grep-invert @upstream
```

Failure traces and screenshots go to `temp/browser-test-results/`.

## CI

The `browser` job builds the server, installs the suite and its Chromium, and
runs the whole suite including `@upstream` tests:

```bash
cargo build --locked -p chatbot-server
npm ci --prefix tests/browser
(cd tests/browser && npx playwright install --with-deps chromium)
CHATBOT_SERVER_BIN=target/debug/chatbot-server npm run test:browser
```
