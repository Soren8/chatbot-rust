'use strict';
// OpenCode remote sessions (static/remote-sessions.js + chat-generation.js
// remote branch + chat-privacy.js gate): picker optgroup rendering, the
// remote send path (fetch mocked) producing rendered text + local-only
// marking, and privacy-gate acceptance for remote:<id> values.
const assert = require('node:assert/strict');
const path = require('node:path');

const done = require(path.join(__dirname, 'lib', 'settle_guard.js'))('remote_sessions_test');
const staticDir = process.argv[2];
assert(staticDir, 'usage: node remote_sessions_test.js <static dir>');

const harness = require(path.join(__dirname, 'conversation_harness.js'));
const units = harness.loadUnits(staticDir);
const Remote = require(path.join(staticDir, 'remote-sessions.js'));
assert.equal(typeof Remote.createRemoteSessions, 'function', 'createRemoteSessions must be exported');

async function flush(n) { for (let i = 0; i < (n || 80); i++) await Promise.resolve(); }

function fakeEl(tag) {
  const el = {
    _tag: tag, _attrs: {}, _val: '', _text: '', _children: [], _handlers: {}, length: 1,
    attr(k, v) { if (v === undefined) return el._attrs[k]; el._attrs[k] = v; return el; },
    removeAttr(k) { delete el._attrs[k]; return el; },
    val(v) { if (v === undefined) return el._val; el._val = v; return el; },
    text(v) { if (v === undefined) return el._text; el._text = v; return el; },
    html(v) { if (v === undefined) return el._html || ''; el._html = v; return el; },
    prop(k, v) { el._props = el._props || {}; if (v === undefined) return el._props[k]; el._props[k] = v; return el; },
    append(child) { el._children.push(child); return el; },
    empty() { el._children = []; return el; },
    find(sel) { return el._find ? el._find(sel) : fakeEl(el._tag + '>' + sel); },
    on(ev, fn) { el._handlers[ev] = fn; return el; },
    show() { return el; }, hide() { return el; },
  };
  return el;
}

async function pickerCases() {
  const calls = [];
  const modelSelect = fakeEl('#modelSelect');
  modelSelect._val = 'model-a';
  const group = fakeEl('optgroup');
  group._children = [];
  group.find = (sel) => fakeEl('option');
  modelSelect.find = (sel) => (typeof sel === 'string' && sel.includes('optgroup')) ? group : fakeEl(sel);
  const pairEl = fakeEl('#remote-pair-string');
  const expiryEl = fakeEl('#remote-pair-expiry');
  const pairWrap = fakeEl('#remote-pair');
  const devicesEl = fakeEl('#remote-devices');
  const selectors = {
    '#modelSelect': modelSelect, '#remote-pair-string': pairEl,
    '#remote-pair-expiry': expiryEl, '#remote-pair': pairWrap, '#remote-devices': devicesEl,
  };
  function $(s) {
    if (typeof s === 'string' && s.startsWith('<option')) {
      const el = fakeEl('option');
      const m = s.match(/value="([^"]+)"/);
      if (m) el._attrs.value = m[1];
      return el;
    }
    if (typeof s === 'string' && s.startsWith('<optgroup')) {
      const el = fakeEl('optgroup');
      return el;
    }
    return selectors[s] || (selectors[s] = fakeEl(s));
  }
  const appended = [];
  const timers = [];
  const unit = Remote.createRemoteSessions({
    $,
    request: async (url, init) => {
      calls.push({ url, init });
      if (url === '/remote/pair') return { ok: true, json: async () => ({ code: 'K7QP-4M2X', expires_in: 300 }) };
      if (url === '/remote/sessions') return { ok: true, json: async () => ({ sessions: [
        { id: 's1', title: 'Proj A', device_name: 'Box', busy: false },
        { id: 's2', title: '', device_name: 'Laptop', busy: true },
      ] }) };
      if (url === '/remote/devices') return { ok: true, json: async () => ({ devices: [{ id: 'd1', device_name: 'Box', remember: true }] }) };
      return { ok: true, json: async () => ({}) };
    },
    withCsrf: (h) => h,
    isLoggedIn: () => true,
    appendMessage: (t, c) => { appended.push([t, c]); return fakeEl('m'); },
    markRemoteLocalOnly: () => {},
    getOrigin: () => 'https://dev.chat.example.com',
    getBasePath: () => '',
    setTimeout: (fn) => { timers.push(fn); return timers.length; },
    clearTimeout: () => {},
    isDocumentHidden: () => false,
  });

  // Pairing string shape: origin + '/' + code, with an expiry countdown.
  const text = await unit.requestPairing();
  assert.equal(text, 'https://dev.chat.example.com/K7QP-4M2X');
  assert.equal(pairEl._text, text);
  assert.match(expiryEl._text, /Expires in 5:00/);

  // Picker optgroup: remote:<id> options, busy label, title fallback.
  const sessions = await unit.refreshSessions();
  assert.equal(sessions.length, 2);
  const values = group._children.map((c) => c._attrs.value);
  assert.deepEqual(values, ['remote:s1', 'remote:s2']);
  assert.match(group._children[1]._text, /\(busy\)/);

  // Selected remote session going offline stays selected (disconnected),
  // instead of silently switching models.
  modelSelect._val = 'remote:s1';
  unit.renderSessions([]);
  assert.equal(modelSelect._val, 'remote:s1');
  assert.ok(group._children.some((c) => c._attrs.value === 'remote:s1' && /disconnected/.test(c._text)),
    'offline selected session renders as disconnected');

  // Privacy gate: remote is non_private — blocked under private/standard,
  // accepted under non_private.
  const P = units.P;
  let selected = 'remote:s1';
  let level = 'private';
  const gate = P.createChatPrivacy({
    $: (s) => {
      const el = fakeEl(s);
      if (s === '#modelSelect') { el.length = 1; el.val = () => selected; }
      if (s === '#modelSelect option') el.each = () => {};
      return el;
    },
    getAppData: () => ({ loggedIn: true, userTier: 'free', availableModels: [] }),
    currentSetId: () => 'set-A',
    isVoiceModeActive: () => false,
    confirm: () => true,
    captureBinding: () => ({}), isLiveBinding: () => true,
    request: async () => ({ ok: true, json: async () => ({}) }),
    withCsrf: (h) => h,
    noteSetVersionFromResponse: () => {},
    stopVoiceAndTts: () => {},
  });
  gate.setLoaded({ setId: 'set-A', level });
  assert.match(gate.selectedModelProblem(), /unavailable for Private/, 'private chat blocks remote');
  level = 'standard';
  gate.setLoaded({ setId: 'set-A', level });
  assert.match(gate.selectedModelProblem(), /unavailable for Standard/, 'standard chat blocks remote');
  level = 'non_private';
  gate.setLoaded({ setId: 'set-A', level });
  assert.equal(gate.selectedModelProblem(), '', 'non_private chat accepts remote');
  console.log('remote_sessions picker+privacy cases ran');
}

async function sendPathCases() {
  const world = harness.makeWorld(units, {});
  const { env, gen, privacy, fetchCalls, makeStream, appended } = world;
  // Select a remote session in the picker fake.
  const select = world.$('#modelSelect');
  select._val = 'remote:s1';
  const marked = [];
  env.isRemoteSelected = () => select._val.indexOf('remote:') === 0;
  env.remotePromptRequest = (url, init) => world.fetch(url, init);
  env.markRemoteLocalOnly = (u, a) => { marked.push([!!u, !!a]); };
  // Keep the durable path out: any /chat fetch would be a bug here.
  privacy.setLoaded({ setId: 'set-A', level: 'non_private' });
  env.getAppData().loggedIn = true;

  world.userInput._val = 'hello remote';
  gen.sendMessage();
  await flush();
  const call = fetchCalls[fetchCalls.length - 1];
  assert.ok(call, 'a fetch must fire');
  assert.equal(call.url, '/remote/sessions/s1/prompt', 'remote send posts to the prompt route');
  assert.match(call.init.body, /hello remote/);
  assert.ok(!fetchCalls.some((c) => c.url === '/chat'), 'durable /chat must not fire for remote');

  const stream = makeStream(call);
  call.resolve({ status: 200, ok: true, body: stream.body, headers: { get: () => null } });
  await flush();
  stream.pending[0].resolve({ done: false, value: new TextEncoder().encode('<think>thinking hard</think>Answer ') });
  await flush();
  stream.pending[1].resolve({ done: false, value: new TextEncoder().encode('text') });
  await flush();
  stream.pending[2].resolve({ done: true, value: new TextEncoder().encode('') });
  await flush(120);

  const aiText = world.textFake._html || '';
  assert.match(aiText, /Answer text/, 'remote reply renders as visible text');
  assert.ok(marked.length >= 1, 'turn must be marked local-only');
  assert.equal(world.loads.length, 0, 'remote turns must not reload durable sets');
  console.log('remote_sessions send-path case ran');
}

(async () => {
  await pickerCases();
  await sendPathCases();
  console.log('remote_sessions: all cases ran');
  done();
})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
