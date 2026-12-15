'use strict';

// Starts the mock upstream and the real chatbot-server binary pointed at it
// through a generated .config.yml. Set CHATBOT_BASE_URL to test an already
// running server instead; only tests without the @upstream tag can pass there.

const { spawn, execFileSync } = require('child_process');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const { startMockUpstream } = require('./mock-upstream');

const REPO = path.resolve(__dirname, '..', '..');

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function serverBinary() {
  // A relative path is taken from the repository root.
  if (process.env.CHATBOT_SERVER_BIN) return path.resolve(REPO, process.env.CHATBOT_SERVER_BIN);
  const meta = JSON.parse(execFileSync('cargo', ['metadata', '--format-version', '1', '--no-deps'], { cwd: REPO }));
  return path.join(meta.target_directory, 'debug', 'chatbot-server');
}

function configYaml(upstream) {
  return [
    'csrf: on',
    'tts_codec: wav',
    'tts_access: anyone',
    'default_llm: "Mock LLM"',
    'search_providers:',
    '  brave:',
    '    privacy_level: private',
    'tts:',
    '  type: openai',
    `  base_url: ${upstream}`,
    '  model_name: mock-tts',
    '  voice: mock',
    '  sample_rate: 24000',
    '  privacy_level: private',
    'stt:',
    '  type: openai',
    `  base_url: ${upstream}`,
    '  model_name: mock-stt',
    '  privacy_level: private',
    'llms:',
    '  - provider_name: "Mock LLM"',
    '    type: openai',
    `    base_url: ${upstream}`,
    '    model_name: mock-model',
    '    tier: free',
    '    privacy_level: private',
    '    search: true',
    '    request_timeout: 60.0',
    '    rate_limit_retries: 0',
    '',
  ].join('\n');
}

async function waitForHealth(baseUrl, child, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error('chatbot-server exited with ' + child.exitCode);
    try {
      const res = await fetch(baseUrl + '/health');
      if (res.ok) return;
    } catch (e) { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('chatbot-server did not become healthy at ' + baseUrl);
}

module.exports = async function globalSetup() {
  if (process.env.CHATBOT_BASE_URL) return async () => {};

  const mock = await startMockUpstream();
  const upstream = `http://127.0.0.1:${mock.port}/v1`;
  const workdir = fs.mkdtempSync(path.join(os.tmpdir(), 'chatbot-browser-'));
  fs.mkdirSync(path.join(workdir, 'data'));
  fs.writeFileSync(path.join(workdir, '.config.yml'), configYaml(upstream));

  const port = await freePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const logPath = path.join(workdir, 'server.log');
  const log = fs.openSync(logPath, 'w');
  const child = spawn(serverBinary(), [], {
    cwd: workdir,
    stdio: ['ignore', log, log],
    env: {
      PATH: process.env.PATH,
      SECRET_KEY: 'browser-suite-dummy-not-a-secret',
      HOST_DATA_DIR: path.join(workdir, 'data'),
      CHATBOT_BIND_ADDR: `127.0.0.1:${port}`,
      CHATBOT_STATIC_ROOT: path.join(REPO, 'static'),
      RATE_LIMIT_PER_USER_PER_MINUTE: '0',
      RATE_LIMIT_GLOBAL_PER_MINUTE: '0',
      RUST_LOG: process.env.RUST_LOG || 'warn',
      LOG_FORMAT: 'plain',
      LOG_ANSI: 'false',
    },
  });

  try {
    await waitForHealth(baseUrl, child, 60000);
  } catch (e) {
    child.kill('SIGKILL');
    await mock.close();
    throw new Error(e.message + '\n' + fs.readFileSync(logPath, 'utf8').slice(-4000));
  }

  process.env.CHATBOT_BASE_URL = baseUrl;
  process.env.MOCK_UPSTREAM_URL = `http://127.0.0.1:${mock.port}`;
  console.log(`chatbot-server ${baseUrl} (log ${logPath}), mock upstream ${upstream}`);

  return async () => {
    child.kill('SIGTERM');
    await new Promise((r) => (child.exitCode !== null ? r() : child.once('exit', r)));
    await mock.close();
    if (!process.env.KEEP_BROWSER_WORKDIR) fs.rmSync(workdir, { recursive: true, force: true });
  };
};
