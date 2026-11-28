'use strict';
// Voice HTTP over spotty links on the REAL static/session-client.js: the
// stall timeout retries, a user stop never does, STT uplink timing comes
// from upload progress, and a 401 asks to sign in instead of retrying.
// Transport (fetch/XHR), clock and the 60 s stall timer are fakes.
// usage: node voice_mode_http_retry_test.js <static dir>
const assert = require('node:assert/strict');
const path = require('node:path');

const dir = path.resolve(process.argv[2] || '');
const S = require(path.join(dir, 'session-client.js'));
assert.equal(typeof S.createSessionClient, 'function', 'session-client.js must export createSessionClient');

const realSetTimeout = globalThis.setTimeout;
const realClearTimeout = globalThis.clearTimeout;
const realNow = Date.now;
const stallTimers = [];
globalThis.setTimeout = function (fn, ms) {
  if (ms === 60000) {
    const timer = { fn, cleared: false };
    stallTimers.push(timer);
    return timer;
  }
  return realSetTimeout(fn, ms);
};
globalThis.clearTimeout = function (id) {
  if (id && typeof id === 'object' && 'cleared' in id) { id.cleared = true; return; }
  return realClearTimeout(id);
};

async function flush() {
  for (let i = 0; i < 5; i++) await new Promise(resolve => setImmediate(resolve));
}

function fireStall() {
  const live = stallTimers.filter(t => !t.cleared && !t.fired);
  assert.equal(live.length, 1, 'exactly one request must be waiting on its stall timer');
  live[0].fired = true;
  live[0].fn();
}

function client(overrides) {
  const state = { delays: [], redirected: 0, fetches: [], xhrs: [] };
  const c = S.createSessionClient(Object.assign({
    getLoggedIn: () => false,
    getCsrfToken: () => 'csrf',
    setCsrfToken() {},
    redirectHome() { state.redirected++; },
    sleep: ms => { state.delays.push(ms); return Promise.resolve(); },
    fetchImpl(url, init) {
      return new Promise((resolve, reject) => {
        const call = { url, init, resolve };
        state.fetches.push(call);
        init.signal.addEventListener('abort', () => {
          const err = new Error('aborted');
          err.name = 'AbortError';
          reject(err);
        });
      });
    },
    xhrFactory() {
      const xhr = {
        upload: {}, headers: {}, aborted: false,
        open(method, url) { xhr.method = method; xhr.url = url; },
        setRequestHeader(name, value) { xhr.headers[name] = value; },
        send(body) { xhr.body = body; },
        abort() { xhr.aborted = true; if (xhr.onabort) xhr.onabort(); },
      };
      state.xhrs.push(xhr);
      return xhr;
    },
  }, overrides || {}));
  return { c, state };
}

function okResponse() {
  return { ok: true, status: 200, headers: { get: () => null } };
}

const cases = [
  ['a stalled voice request times out and retries', async () => {
    const { c, state } = client();
    const user = new AbortController();
    const pending = c.fetchVoiceRetry('/tts', () => ({ method: 'POST', body: 'x', signal: user.signal }), 3);
    await flush();
    assert.equal(state.fetches.length, 1);
    fireStall();
    await flush();
    assert.equal(state.fetches.length, 2, 'the stall timeout must retry the request');
    assert.deepEqual(state.delays, [400]);
    state.fetches[1].resolve(okResponse());
    assert.equal((await pending).status, 200);
  }],
  ['a user stop during a voice request is not retried', async () => {
    const { c, state } = client();
    const user = new AbortController();
    const pending = c.fetchVoiceRetry('/tts', () => ({ method: 'POST', body: 'x', signal: user.signal }), 3);
    await flush();
    user.abort();
    await assert.rejects(pending, error => error.name === 'AbortError');
    assert.equal(state.fetches.length, 1);
    assert.deepEqual(state.delays, []);
  }],
  ['STT upload measures the uplink from upload progress', async () => {
    let now = 1000;
    Date.now = () => now;
    try {
      const { c, state } = client();
      const pending = c.postVoiceSttXhr('/stt', () => ({ headers: { 'X-CSRF-Token': 'csrf' }, body: 'form', bodyBytes: 9000 }), 3);
      const xhr = state.xhrs[0];
      assert.equal(xhr.timeout, 60000, 'a stalled upload gives up after 60 s');
      assert.equal(xhr.headers['X-CSRF-Token'], 'csrf');
      now = 1250;
      xhr.upload.onprogress({ lengthComputable: true, loaded: 8000 });
      now = 1900;
      xhr.status = 200;
      xhr.responseText = '{"text":"hi"}';
      xhr.onload();
      const out = await pending;
      assert.deepEqual(out.net, { bytes: 8000, upMs: 250 }, 'uplink ends at the last progress event, not the response');
    } finally {
      Date.now = realNow;
    }
  }],
  ['an STT upload stall retries; a user stop and a 401 do not', async () => {
    const stalled = client();
    const retried = stalled.c.postVoiceSttXhr('/stt', () => ({ headers: {}, body: 'form' }), 3);
    stalled.state.xhrs[0].ontimeout();
    await flush();
    assert.equal(stalled.state.xhrs.length, 2, 'timeout retries with a fresh request');
    const second = stalled.state.xhrs[1];
    second.status = 200;
    second.responseText = '{}';
    second.onload();
    assert.equal((await retried).status, 200);

    const stopped = client();
    const user = new AbortController();
    const aborted = stopped.c.postVoiceSttXhr('/stt', () => ({ headers: {}, body: 'form', signal: user.signal }), 3);
    user.abort();
    await assert.rejects(aborted, error => error.name === 'AbortError');
    assert.equal(stopped.state.xhrs[0].aborted, true, 'user stop aborts the upload');
    assert.equal(stopped.state.xhrs.length, 1);

    const expired = client();
    const unauthorized = expired.c.postVoiceSttXhr('/stt', () => ({ headers: {}, body: 'form' }), 3);
    expired.state.xhrs[0].status = 401;
    expired.state.xhrs[0].onload();
    await assert.rejects(unauthorized, /Session expired/);
    assert.equal(expired.state.xhrs.length, 1);
    assert.equal(expired.state.redirected, 1, 'a signed-out guest is sent home');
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
    console.error('voice mode HTTP retry FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
    return;
  }
  console.error('voice mode HTTP retry: ' + cases.length + ' cases passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
