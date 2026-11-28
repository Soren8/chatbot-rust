'use strict';
// Voice HTTP as the page sends it: static/activity-sync.js createVoiceHttp
// (fetchVoiceRetry / postVoiceSttXhr) over the real request().
// Transport, backoff sleep and session refresh are fakes.
// usage: node voice_http_real_path_test.js <static dir>
const assert = require('node:assert/strict');
const path = require('node:path');

const dir = path.resolve(process.argv[2] || '');
const { createActivitySync, createVoiceHttp } = require(path.join(dir, 'activity-sync.js'));

const flush = async () => { for (let i = 0; i < 5; i++) await new Promise(resolve => setImmediate(resolve)); };

function reply(status, data) {
  const text = JSON.stringify(data || {});
  return {
    status, ok: status >= 200 && status < 300,
    json: async () => data || {}, text: async () => text,
    clone() { return reply(status, data); },
    body: { cancel: async () => {} },
  };
}

// fetch script entries: a status number, { error: 'network' }, or 'hang'
// (pending until the request's signal aborts).
function page(script, overrides) {
  const state = { calls: [], waits: [], refreshes: 0, states: [], pendingSleeps: [] };
  let step = 0;
  const fetch = (url, init) => {
    state.calls.push({ url, init });
    const next = script[Math.min(step++, script.length - 1)];
    if (next === 'hang') {
      return new Promise((resolve, reject) => {
        init.signal.addEventListener('abort', () => {
          const err = new Error('aborted');
          err.name = 'AbortError';
          reject(err);
        });
      });
    }
    if (next && next.error === 'network') return Promise.reject(new TypeError('Failed to fetch'));
    if (typeof next === 'object') return Promise.resolve(reply(next.status, next.body));
    return Promise.resolve(reply(next, next >= 400 ? { error: 'status ' + next } : { text: 'hi' }));
  };
  const sync = createActivitySync(Object.assign({
    fetch,
    rng: () => 0.5,
    sleep: ms => { state.waits.push(ms); return Promise.resolve(); },
    refreshSession: async () => { state.refreshes++; return true; },
    refreshCsrfInit: init => Object.assign({}, init, { headers: Object.assign({}, init.headers, { 'X-CSRF-Token': 'fresh' }) }),
    response401Kind: async response => ((await response.json()).error === 'invalid encryption key' ? 'enc_key' : 'session'),
    onState: s => state.states.push(s),
  }, overrides || {}));
  return { sync, state, box: createVoiceHttp(sync) };
}

const tts = signal => ({ method: 'POST', headers: { 'X-CSRF-Token': 'csrf' }, body: '{"text":"hi"}', signal });
const stt = signal => ({ method: 'POST', headers: { 'X-CSRF-Token': 'csrf' }, body: 'form', bodyBytes: 4, signal });

const cases = [
  ['a transient TTS failure retries with the same idempotency key', async () => {
    const { box, state } = page([503, 200]);
    const res = await box.fetchVoiceRetry('/tts', () => tts());
    assert.equal(res.status, 200);
    assert.equal(state.calls.length, 2);
    const keys = state.calls.map(c => c.init.headers['Idempotency-Key']);
    assert.ok(keys[0], 'voice request carries an idempotency key');
    assert.equal(keys[0], keys[1], 'a retry must replay the same operation');
    assert.equal(state.calls[1].init.headers['X-CSRF-Token'], 'csrf');
    assert.equal(state.calls[1].init.body, '{"text":"hi"}');
    assert.equal(state.waits.length, 1, 'one backoff before the retry');
    assert.ok(state.states.includes('reconnecting'));
  }],
  ['a network drop during STT retries and returns the transcript', async () => {
    const { box, state } = page([{ error: 'network' }, { status: 200, body: { text: 'hello' } }]);
    const out = await box.postVoiceSttXhr('/stt', () => stt());
    assert.equal(out.responseText, '{"text":"hello"}');
    assert.deepEqual(JSON.parse(JSON.stringify(out.net)), { bytes: 4, upMs: 0 });
    assert.equal(state.calls.length, 2);
  }],
  ['429 retries for voice routes only', async () => {
    const voice = page([429, 200]);
    assert.equal((await voice.box.fetchVoiceRetry('/stt', () => stt())).status, 200);
    assert.equal(voice.state.calls.length, 2, 'a rate-limited STT upload retries');
    const other = page([429, 200]);
    const res = await other.sync.request('/update_memory', { method: 'POST', body: '{}' });
    assert.equal(res.status, 429, 'a rate-limited non-voice write is returned');
    assert.equal(other.state.calls.length, 1);
  }],
  ['a 400 is not retried and surfaces its status', async () => {
    const { box, state } = page([400, 200]);
    await assert.rejects(box.postVoiceSttXhr('/stt', () => stt()), err => err.status === 400 && /status 400/.test(err.message));
    assert.equal(state.calls.length, 1);
    assert.deepEqual(state.waits, []);
  }],
  ['a user stop during an in-flight request is not retried', async () => {
    const { box, state } = page(['hang', 200]);
    const user = new AbortController();
    const pending = box.fetchVoiceRetry('/tts', () => tts(user.signal));
    await flush();
    assert.equal(state.calls.length, 1);
    user.abort();
    await assert.rejects(pending, err => err.name === 'AbortError');
    await flush();
    assert.equal(state.calls.length, 1);
    assert.deepEqual(state.waits, []);
  }],
  ['a user stop during the retry backoff ends the request', async () => {
    const waits = [];
    const { box, state } = page([503, 200], { sleep: ms => { waits.push(ms); return new Promise(() => {}); } });
    const user = new AbortController();
    const pending = box.fetchVoiceRetry('/stt', () => stt(user.signal));
    await flush();
    assert.equal(waits.length, 1, 'waiting out the backoff');
    user.abort();
    await assert.rejects(pending, err => err.name === 'AbortError');
    assert.equal(state.calls.length, 1, 'no request after the stop');
  }],
  ['an expired session refreshes once and resends with the fresh CSRF token', async () => {
    const { box, state } = page([401, 200]);
    assert.equal((await box.fetchVoiceRetry('/tts', () => tts())).status, 200);
    assert.equal(state.refreshes, 1);
    assert.equal(state.calls.length, 2);
    assert.equal(state.calls[1].init.headers['X-CSRF-Token'], 'fresh');
  }],
  ['a 401 that survives the refresh is surfaced, not looped', async () => {
    const { box, state } = page([401, 401, 200]);
    await assert.rejects(box.fetchVoiceRetry('/tts', () => tts()), err => err.status === 401);
    assert.equal(state.refreshes, 1);
    assert.equal(state.calls.length, 2);
  }],
  ['an unrestorable session is surfaced without resending', async () => {
    const { box, state } = page([401, 200], { refreshSession: async () => false });
    await assert.rejects(box.postVoiceSttXhr('/stt', () => stt()), err => err.status === 401);
    assert.equal(state.calls.length, 1);
  }],
  ['an encryption-key 401 never refreshes the session', async () => {
    const { box, state } = page([{ status: 401, body: { error: 'invalid encryption key' } }, 200]);
    await assert.rejects(box.fetchVoiceRetry('/tts', () => tts()), err => err.status === 401);
    assert.equal(state.refreshes, 0);
    assert.equal(state.calls.length, 1);
  }],
];

let current = 'setup';
process.on('exit', () => {
  if (current !== null) {
    console.error('never settled: ' + current);
    process.exitCode = 1;
  }
});

(async () => {
  const failures = [];
  for (const [name, fn] of cases) {
    current = name;
    try {
      await fn();
    } catch (error) {
      failures.push(name + ': ' + (error && error.stack ? error.stack : String(error)));
    }
  }
  current = null;
  if (failures.length) {
    console.error('voice HTTP real path FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
    return;
  }
  console.error('voice HTTP real path: ' + cases.length + ' cases passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
