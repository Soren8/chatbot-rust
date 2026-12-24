'use strict';
// OpenCode remote sessions (static/remote-sessions.js + chat-generation.js
// remote branch + chat-privacy.js): sidebar "OpenCode" optgroup in
// #set-selector (not the model picker), entering/leaving the remote view,
// the EventSource decision logic (session/changed/closed, deferred reload
// while a prompt streams), the remote send path (no set_id, empty-reply
// notice, prompt-settled hook), and privacy-gate decoupling.
const assert = require('node:assert/strict');
const path = require('node:path');

const done = require(path.join(__dirname, 'lib', 'settle_guard.js'))('remote_sessions_test');
const staticDir = process.argv[2];
assert(staticDir, 'usage: node remote_sessions_test.js <static dir>');

const harness = require(path.join(__dirname, 'conversation_harness.js'));
const units = harness.loadUnits(staticDir);
const Remote = require(path.join(staticDir, 'remote-sessions.js'));
const Parts = require(path.join(staticDir, 'remote-parts.js'));
assert.equal(typeof Remote.createRemoteSessions, 'function', 'createRemoteSessions must be exported');

async function flush(n) { for (let i = 0; i < (n || 80); i++) await Promise.resolve(); }

function fakeEl(tag) {
  const el = {
    _tag: tag, _attrs: {}, _val: '', _text: '', _children: [], _handlers: {}, length: 1, parentNode: null,
    attr(k, v) { if (v === undefined) return el._attrs[k]; el._attrs[k] = v; return el; },
    removeAttr(k) { delete el._attrs[k]; return el; },
    val(v) { if (v === undefined) return el._val; el._val = v; return el; },
    text(v) { if (v === undefined) return el._text; el._text = v; return el; },
    html(v) { if (v === undefined) return el._html || ''; el._html = v; return el; },
    prop(k, v) { el._props = el._props || {}; if (v === undefined) return el._props[k]; el._props[k] = v; return el; },
    append(child) { el._children.push(child); if (child) child.parentNode = el; return el; },
    prepend(child) { el._children.unshift(child); if (child) child.parentNode = el; return el; },
    appendTo(parent) { parent.append(el); return el; },
    empty() { el._children.forEach((c) => { if (c) c.parentNode = null; }); el._children = []; return el; },
    find(sel) { return el._find ? el._find(sel) : fakeEl(el._tag + '>' + sel); },
    on(ev, fn) { el._handlers[ev] = fn; return el; },
    show() { return el; }, hide() { return el; },
    children() { return { each() {} }; },
  };
  el[0] = el;
  return el;
}

class FakeEventSource {
  constructor(url) { this.url = url; this.listeners = {}; this.closed = false; }
  addEventListener(name, fn) { (this.listeners[name] = this.listeners[name] || []).push(fn); }
  emit(name, data) { (this.listeners[name] || []).forEach((fn) => fn({ data: JSON.stringify(data) })); }
  close() { this.closed = true; }
}

async function sidebarCases() {
  const calls = [];
  let historyCalls = 0;
  const setSelector = fakeEl('#set-selector');
  setSelector._val = 'set-A';
  let group = null;
  const createdGroups = [];
  function freshGroup() {
    const g = fakeEl('optgroup');
    g._children = [];
    return g;
  }
  group = freshGroup();
  setSelector._children = [group];
  group.parentNode = setSelector;
  setSelector.find = (sel) => (typeof sel === 'string' && sel.includes('optgroup')) ? group : fakeEl(sel);
  const modelSelect = fakeEl('#modelSelect');
  modelSelect._val = 'model-a';
  const pairEl = fakeEl('#remote-pair-string');
  const expiryEl = fakeEl('#remote-pair-expiry');
  const pairWrap = fakeEl('#remote-pair');
  const devicesEl = fakeEl('#remote-devices');
  const selectors = {
    '#set-selector': setSelector, '#modelSelect': modelSelect,
    '#remote-pair-string': pairEl, '#remote-pair-expiry': expiryEl,
    '#remote-pair': pairWrap, '#remote-devices': devicesEl,
  };
  function $(s) {
    if (typeof s === 'string' && s.startsWith('<option')) return fakeEl('option');
    if (typeof s === 'string' && s.startsWith('<optgroup')) {
      const el = freshGroup();
      createdGroups.push(el);
      return el;
    }
    return selectors[s] || (selectors[s] = fakeEl(s));
  }
  const appended = [];
  const marked = [];
  const entered = [];
  const left = [];
  const titles = [];
  const closedSeen = [];
  let clears = 0;
  let lastES = null;
  const timers = [];
  const unit = Remote.createRemoteSessions({
    $,
    request: async (url, init) => {
      calls.push({ url, init });
      if (url === '/remote/pair') return { ok: true, json: async () => ({ code: 'K7QP-4M2X', expires_in: 300 }) };
      if (url === '/remote/sessions') return { ok: true, json: async () => ({ sessions: [
        { id: 's1', opencode_session_id: 'oc1', title: 'Proj A', device_name: 'Box', busy: false },
        { id: 's2', opencode_session_id: null, title: '', device_name: 'Laptop', busy: true },
      ] }) };
      if (url === '/remote/sessions/s1/history') {
        historyCalls++;
        return { ok: true, json: async () => ({ session_id: 'oc1', messages: [
          { role: 'user', text: 'hi there' },
          { role: 'assistant', text: '› ran tests\nDone.' },
        ] }) };
      }
      if (url === '/remote/sessions/s1/new') return { ok: true, json: async () => ({}) };
      if (url === '/remote/devices') return { ok: true, json: async () => ({ devices: [{ id: 'd1', device_name: 'Box', remember: true }] }) };
      return { ok: true, json: async () => ({}) };
    },
    withCsrf: (h) => Object.assign({ 'x-csrf': '1' }, h),
    isLoggedIn: () => true,
    appendMessage: (t, c) => { appended.push([t, c]); return fakeEl('m'); },
    markRemoteLocalOnly: (u, a) => { marked.push([!!u, !!a]); },
    clearChatContent: () => { clears++; },
    onEnterRemote: (id, session) => { entered.push([id, session && session.title]); },
    onRemoteLeft: () => { left.push(true); },
    onRemoteTitleChange: (session) => { titles.push(session.title); },
    onRemoteClosed: (session) => { closedSeen.push(session.id); },
    createEventSource: (url) => { lastES = new FakeEventSource(url); return lastES; },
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

  // Sidebar optgroup at the top of #set-selector: title + device, busy
  // marker, and the model picker is never touched.
  const sessions = await unit.refreshSessions();
  assert.equal(sessions.length, 2);
  await unit.refreshSessions();
  await unit.refreshSessions();
  assert.equal(setSelector._children.filter((c) => c && c._tag === 'optgroup').length, 1,
    'repeated refreshes keep one OpenCode group');
  const topGroup = setSelector._children[0];
  assert.equal(topGroup._tag, 'optgroup', 'OpenCode group is first in the selector');
  const values = topGroup._children.map((c) => c._attrs.value);
  assert.deepEqual(values, ['remote:s1', 'remote:s2']);
  assert.match(topGroup._children[0]._text, /Proj A/);
  assert.match(topGroup._children[0]._text, /Box/);
  assert.match(topGroup._children[1]._text, /Laptop/);
  assert.match(topGroup._children[1]._text, /busy/);
  assert.equal(modelSelect._children.length, 0, 'model picker must not gain remote options');
  assert.equal(modelSelect._val, 'model-a');

  // Empty list hides the group.
  unit.renderSessions([]);
  assert.equal(setSelector._children[0]._props.hidden, true, 'empty session list hides the OpenCode group');
  await unit.refreshSessions();

  // Entering the remote view: callback, transcript as local-only turns,
  // and an EventSource on the session's events URL.
  setSelector._val = 'remote:s1';
  await unit.onSetSelectorChange('remote:s1');
  assert.equal(unit.isRemoteActive(), true);
  assert.equal(unit.getActiveRemoteId(), 's1');
  assert.deepEqual(entered, [['s1', 'Proj A']]);
  assert.deepEqual(appended, [['hi there', 'user-message'], ['› ran tests\nDone.', 'ai-message']]);
  assert.ok(marked.length >= 1, 'history turns marked local-only');
  assert.ok(lastES, 'event source opened');
  assert.equal(lastES.url, '/remote/sessions/s1/events');
  const es1 = lastES;

  // Privacy gate is decoupled: the loaded policy only gates saved-set
  // models now; a normal private model passes at every level the harness
  // loads, and nothing in the gate special-cases remote values.
  const P = units.P;
  const gate = P.createChatPrivacy({
    $: (s) => {
      const el = fakeEl(s);
      if (s === '#modelSelect') { el.length = 1; el.val = () => 'model-a'; }
      if (s === '#modelSelect option') el.each = () => {};
      if (s === '#web-search-toggle') el.hasClass = () => false;
      return el;
    },
    getAppData: () => ({ loggedIn: true, userTier: 'free', availableModels: [
      { provider_name: 'model-a', tier: 'free', privacy_level: 'private' },
    ] }),
    currentSetId: () => 'set-A',
    isVoiceModeActive: () => false,
    isRemoteActive: () => unit.isRemoteActive(),
    confirm: () => true,
    captureBinding: () => ({}), isLiveBinding: () => true,
    request: async () => ({ ok: true, json: async () => ({}) }),
    withCsrf: (h) => h,
    noteSetVersionFromResponse: () => {},
    stopVoiceAndTts: () => {},
  });
  for (const level of ['private', 'standard', 'non_private']) {
    gate.setLoaded({ setId: 'set-A', level });
    assert.equal(gate.selectedModelProblem(), '', 'normal model unaffected at ' + level + ' while remote view active');
  }
  console.log('remote_sessions sidebar+privacy cases ran');

  // session event, title only: header/sidebar update, no transcript reload.
  const h0 = historyCalls;
  es1.emit('session', { session_id: 'oc1', title: 'Proj A renamed', directory: '/work' });
  await flush();
  assert.equal(historyCalls, h0, 'title-only session event must not reload');
  assert.ok(titles.includes('Proj A renamed'), 'title change reported');

  // session event, new session_id: transcript reloads (cleared first).
  const clears0 = clears;
  es1.emit('session', { session_id: 'oc2', title: 'Fresh', directory: '/work' });
  await flush();
  assert.equal(historyCalls, h0 + 1, 'new session_id reloads transcript');
  assert.ok(clears > clears0, 'reload clears the view first');

  // changed while a prompt streams: deferred, then one reload on settle.
  unit.notifyPromptStart('s1');
  const defer = unit.handleRemoteEvent('changed', { session_id: 'oc2' });
  assert.equal(defer.action, 'defer');
  await flush();
  assert.equal(historyCalls, h0 + 1, 'changed during streaming must not reload');
  await unit.notifyPromptEnd('s1');
  await flush();
  assert.equal(historyCalls, h0 + 2, 'settled prompt reloads once after deferred change');

  // changed while idle: immediate reload.
  const idle = unit.handleRemoteEvent('changed', { session_id: 'oc2' });
  assert.equal(idle.action, 'reload');
  await flush();
  assert.equal(historyCalls, h0 + 3);

  // New Chat: POSTs /new (CSRF), and the session event does the reload.
  const before = historyCalls;
  await unit.requestNewSession();
  const newCall = calls.find((c) => c.url === '/remote/sessions/s1/new');
  assert.ok(newCall, 'new-session route called');
  assert.equal(newCall.init.method, 'POST');
  assert.equal(newCall.init.headers['x-csrf'], '1', 'new-session POST carries CSRF');
  assert.equal(historyCalls, before, 'no direct reload on new; session event reloads');

  // loadSets preservation: the saved-set list rebuild wipes the selector;
  // restoreSelection re-creates the group at the top and re-selects remote.
  setSelector.empty();
  setSelector._val = 'set-B';
  const wiped = setSelector._children;
  setSelector.append(fakeEl('option'));
  setSelector.find = (sel) => fakeEl(sel);
  unit.restoreSelection();
  assert.equal(setSelector._children[0]._tag, 'optgroup', 'OpenCode group restored at top');
  assert.ok(setSelector._children[0]._children.length >= 1, 'restored group carries the sessions');
  assert.equal(setSelector._val, 'remote:s1', 'remote selection restored across set reload');

  // closed event: disconnected state, stream closed, input callback fired.
  es1.emit('closed', {});
  await flush();
  assert.equal(unit.isRemoteClosed(), true);
  assert.equal(es1.closed, true, 'event source closed on closed event');
  assert.deepEqual(closedSeen, ['s1']);

  // Leaving to a saved set closes the stream and reports the leave.
  await unit.onSetSelectorChange('set-A');
  assert.equal(unit.isRemoteActive(), false);
  assert.equal(left.length, 1, 'leaving remote view reported once');

  // Re-enter, then a no-op re-select of the same value does not re-enter.
  setSelector._val = 'remote:s1';
  await unit.onSetSelectorChange('remote:s1');
  const enteredCount = entered.length;
  await unit.onSetSelectorChange('remote:s1');
  assert.equal(entered.length, enteredCount, 're-selecting the open session is a no-op');
  await unit.leaveRemoteView();
  console.log('remote_sessions events+view cases ran');
}

async function sendPathCases() {
  const world = harness.makeWorld(units, {});
  const { env, gen, fetchCalls, makeStream } = world;
  // Remote view active (keyed off view state, not the picker). The privacy
  // gate loaded for the retained saved set is private — remote sends must
  // not be gated by it, and must not carry a set_id.
  let promptStarted = null;
  let promptEnded = null;
  const marked = [];
  env.getRemoteSessionId = () => 's1';
  env.isRemoteSelected = () => true;
  env.remotePromptRequest = (url, init) => world.fetch(url, init);
  env.markRemoteLocalOnly = (u, a) => { marked.push([!!u, !!a]); };
  env.onRemotePromptStart = (id) => { promptStarted = id; };
  env.onRemotePromptEnd = (id) => { promptEnded = id; };
  env.getAppData().loggedIn = true;
  let drawn = null;
  env.remoteParts = Parts;
  env.renderRemoteReply = (el, parts) => { drawn = JSON.parse(JSON.stringify(parts)); };

  world.userInput._val = 'hello remote';
  gen.sendMessage();
  await flush();
  const call = fetchCalls[fetchCalls.length - 1];
  assert.ok(call, 'a fetch must fire');
  assert.equal(call.url, '/remote/sessions/s1/prompt', 'remote send posts to the prompt route');
  const body = JSON.parse(call.init.body);
  assert.equal(body.message, 'hello remote');
  assert.equal(body.set_id, undefined, 'remote prompt must not include set_id');
  assert.ok(!fetchCalls.some((c) => c.url === '/chat'), 'durable /chat must not fire for remote');
  assert.equal(promptStarted, 's1', 'prompt-start hook fired with the remote id');

  const stream = makeStream(call);
  call.resolve({ status: 200, ok: true, body: stream.body, headers: { get: () => null } });
  await flush();
  // Events arrive one per line; a line may be split across chunks.
  const wire = [
    { type: 'thinking', id: 'r1', delta: 'hard' },
    { type: 'text', id: 't1', delta: 'Answer ' },
    { type: 'text', id: 't1', delta: 'text' },
    { type: 'tool', id: 'c1', name: 'bash', title: 'ls', status: 'running', command: 'ls' },
    { type: 'tool', id: 'c1', name: 'bash', title: 'ls', status: 'completed', command: 'ls', output: 'a\nb' },
  ].map((e) => JSON.stringify(e) + '\n').join('');
  stream.pending[0].resolve({ done: false, value: new TextEncoder().encode(wire.slice(0, 70)) });
  await flush();
  stream.pending[1].resolve({ done: false, value: new TextEncoder().encode(wire.slice(70)) });
  await flush();
  stream.pending[2].resolve({ done: true });
  await flush(120);

  assert.deepEqual(drawn, [
    { type: 'thinking', id: 'r1', text: 'hard', running: false },
    { type: 'text', id: 't1', text: 'Answer text' },
    { type: 'tool', id: 'c1', name: 'bash', title: 'ls', status: 'completed', command: 'ls', output: 'a\nb' },
  ], 'the reply is drawn as ordered blocks');
  assert.ok(marked.length >= 1, 'turn must be marked local-only');
  assert.equal(world.loads.length, 0, 'remote turns must not reload durable sets');
  assert.equal(promptEnded, 's1', 'prompt-end hook fires so the transcript can reload');

  // Empty reply: stream ends with no visible text -> empty-reply notice,
  // never a stuck "Thinking…".
  world.userInput._val = 'again';
  gen.sendMessage();
  await flush();
  const call2 = fetchCalls[fetchCalls.length - 1];
  assert.equal(call2.url, '/remote/sessions/s1/prompt');
  const stream2 = makeStream(call2);
  call2.resolve({ status: 200, ok: true, body: stream2.body, headers: { get: () => null } });
  await flush();
  stream2.pending[0].resolve({ done: true, value: new TextEncoder().encode('') });
  await flush(120);
  assert.match(drawn[0].text, /empty reply/i, 'empty stream ends with an empty-reply notice');

  // Abort: posts to the abort route with no set_id.
  const stopping = gen.stopRemote();
  await flush();
  const abortCall = fetchCalls[fetchCalls.length - 1];
  assert.equal(abortCall.url, '/remote/sessions/s1/abort', 'remote abort posts to the abort route');
  const abortBody = JSON.parse(abortCall.init.body || '{}');
  assert.equal(abortBody.set_id, undefined, 'remote abort must not include set_id');
  abortCall.resolve({ ok: true, status: 200, headers: { get: () => null }, json: async () => ({}), text: async () => '' });
  await stopping;

  // A refused prompt still settles, so later updates are not held back.
  promptEnded = null;
  world.userInput._val = 'busy';
  gen.sendMessage();
  await flush();
  const refused = fetchCalls[fetchCalls.length - 1];
  refused.resolve({ status: 409, ok: false, headers: { get: () => null }, text: async () => 'busy' });
  await flush(120);
  assert.equal(promptEnded, 's1', 'prompt-end hook fires for a failed prompt');
  console.log('remote_sessions send-path cases ran');
}

// Transcript updates are in place, ordered and scoped to the open session:
// overlapping reloads never duplicate or regress, a streamed reply that
// matches OpenCode stays in the DOM (TTS keeps playing), and an answer that
// lands after leaving the remote view is dropped.
async function transcriptCases() {
  const dom = [];
  function wrap(b) {
    return {
      0: b, length: b ? 1 : 0,
      remove() { b.removed = true; const i = dom.indexOf(b); if (i !== -1) dom.splice(i, 1); },
      attr(k) { return k === 'data-original' ? b.original : undefined; },
      text() { return b.text; },
      hasClass(c) { return b.role === c; },
    };
  }
  function $(s) {
    if (s && typeof s === 'object') return wrap(s);
    if (s === '.ai-message:last-child' || s === '.user-message:last-child') {
      const last = dom[dom.length - 1];
      return wrap(last && s.startsWith('.' + last.role) ? last : null);
    }
    if (s === '#chat-content') {
      return { children() { return { each(fn) { dom.slice().forEach((b) => fn.call(b)); } }; }, empty() { dom.length = 0; } };
    }
    return fakeEl(s);
  }
  const pending = [];
  const unit = Remote.createRemoteSessions({
    $,
    request: (url) => {
      if (url === '/remote/sessions/s1/history') {
        return new Promise((resolve) => pending.push((messages) => resolve({ ok: true, json: async () => ({ session_id: 'oc1', messages }) })));
      }
      return Promise.resolve({ ok: true, json: async () => ({ sessions: [] }) });
    },
    withCsrf: (h) => h,
    isLoggedIn: () => true,
    appendMessage: (text, role) => { dom.push({ role, text, original: role === 'ai-message' ? text : undefined }); },
    markRemoteLocalOnly: () => {},
    clearChatContent: () => { dom.length = 0; },
    createEventSource: (url) => new FakeEventSource(url),
    getOrigin: () => '', getBasePath: () => '',
    setTimeout: () => 0, clearTimeout: () => {}, isDocumentHidden: () => false,
  });
  const texts = () => dom.map((b) => b.role[0] + ':' + b.text);

  unit.enterRemoteView('s1');
  pending.shift()([{ role: 'user', text: 'hi' }, { role: 'assistant', text: 'hello' }]);
  await flush();
  assert.deepEqual(texts(), ['u:hi', 'a:hello']);
  const firstReply = dom[1];

  // Two overlapping reloads answered out of order: the older answer is dropped.
  unit.handleRemoteEvent('changed', { session_id: 'oc1' });
  unit.handleRemoteEvent('changed', { session_id: 'oc1' });
  const older = pending.shift();
  const newer = pending.shift();
  newer([{ role: 'user', text: 'hi' }, { role: 'assistant', text: 'hello' }, { role: 'user', text: 'x' }, { role: 'assistant', text: 'y' }]);
  await flush();
  older([{ role: 'user', text: 'hi' }, { role: 'assistant', text: 'hello' }]);
  await flush();
  assert.deepEqual(texts(), ['u:hi', 'a:hello', 'u:x', 'a:y'], 'no duplicate or regressed transcript');
  assert.equal(dom[1], firstReply, 'unchanged bubbles stay in place');

  // A chat prompt streams in; the post-prompt reload keeps the matching reply.
  unit.notifyPromptStart('s1');
  dom.push({ role: 'user-message', text: 'q' });
  const streamed = { role: 'ai-message', text: 'answer\n text', original: 'answer\n text' };
  dom.push(streamed);
  unit.notifyPromptEnd('s1');
  pending.shift()([{ role: 'user', text: 'hi' }, { role: 'assistant', text: 'hello' }, { role: 'user', text: 'x' },
    { role: 'assistant', text: 'y' }, { role: 'user', text: 'q' }, { role: 'assistant', text: 'answer text' }]);
  await flush();
  assert.equal(dom[5], streamed, 'streamed reply that matches OpenCode is kept');
  assert.ok(!streamed.removed);
  assert.equal(dom.length, 6);

  // An answer that lands after leaving the remote view is not rendered.
  unit.handleRemoteEvent('changed', { session_id: 'oc1' });
  unit.leaveRemoteView();
  dom.length = 0;
  pending.shift()([{ role: 'user', text: 'late' }]);
  await flush();
  assert.deepEqual(texts(), [], 'stale transcript never lands in a saved chat');
  console.log('remote_sessions transcript cases ran');
}

// Replies with parts: a growing reply is updated in place by part id, turns
// that left the transcript's window stay, and `running` drives the indicator.
async function partsTranscriptCases() {
  const dom = [];
  const working = [];
  let messages = [];
  const bubble = (role, text, parts) => {
    const b = { role, said: text, parts, length: 1, updates: 0, remove() { dom.splice(dom.indexOf(b), 1); }, attr: () => text, text: () => text, hasClass: (c) => c === role };
    dom.push(b);
    return b;
  };
  const unit = Remote.createRemoteSessions({
    $: (s) => fakeEl(String(s)),
    request: async (url) => ({ ok: true, json: async () => (url.endsWith('/history') ? { session_id: 'oc1', messages } : { sessions: [] }) }),
    withCsrf: (h) => h, isLoggedIn: () => true,
    appendMessage: (text, role) => bubble(role, text),
    appendAssistantMessage: (parts) => bubble('ai-message', '', parts),
    updateAssistantMessage: (b, parts, first) => { b.parts = parts; b.first = first; b.updates++; },
    onWorkingChange: (on) => { working.push(on); },
    markRemoteLocalOnly: () => {}, clearChatContent: () => { dom.length = 0; },
    createEventSource: (url) => new FakeEventSource(url), getOrigin: () => '', getBasePath: () => '',
    setTimeout: () => 0, clearTimeout: () => {}, isDocumentHidden: () => false,
  });
  const load = async (next) => { messages = next; unit.handleRemoteEvent('changed', { session_id: 'oc1' }); await flush(); };
  const tool = { type: 'tool', id: 'c1', name: 'bash', title: 'ls', status: 'running' };
  const text = { type: 'text', id: 't1', text: 'Done.' };
  const user = { role: 'user', text: 'go' };

  messages = [user, { role: 'assistant', text: '', parts: [tool], running: true }];
  unit.enterRemoteView('s1');
  await flush();
  assert.equal(dom.length, 2, 'a reply without prose yet is shown');
  assert.deepEqual(working, [true]);
  const reply = dom[1];

  await load([user, { role: 'assistant', text: '', parts: [tool] }, { role: 'assistant', text: 'Done.', parts: [text] }]);
  assert.equal(dom[1], reply, 'the growing reply keeps its bubble');
  assert.deepEqual(reply.parts.map((p) => p.id), ['c1', 't1'], 'steps are one reply, in order');
  assert.deepEqual(working, [true, false]);

  // The window moved on: it now starts inside the reply.
  await load([{ role: 'assistant', text: 'Done.', parts: [text] }, { role: 'user', text: 'next', running: true }]);
  assert.equal(dom.length, 3, 'earlier turns stay');
  assert.equal(dom[1], reply);
  assert.equal(reply.first, true);
  assert.equal(dom[2].said, 'next');
  assert.deepEqual(working, [true, false, true], 'busy before the reply has any part');

  unit.leaveRemoteView();
  assert.equal(working[working.length - 1], false, 'leaving the view stops the indicator');
  console.log('remote_sessions parts transcript cases ran');
}

function domDocument() {
  class Node {
    constructor(tag) { this.tag = tag; this.children = []; this.className = ''; this.own = ''; this.on = {}; this.made = Node.count++; }
    get childNodes() { return this.children; }
    get lastChild() { return this.children[this.children.length - 1]; }
    get textContent() { return this.own + this.children.map((c) => c.textContent).join(''); }
    set textContent(v) { this.children = []; this.own = String(v); }
    get classList() { return { add: (c) => { this.className += ' ' + c; } }; }
    appendChild(c) { return this.insertBefore(c, null); }
    insertBefore(c, ref) {
      const at = this.children.indexOf(c);
      if (at !== -1) this.children.splice(at, 1);
      this.children.splice(ref ? this.children.indexOf(ref) : this.children.length, 0, c);
      return c;
    }
    removeChild(c) { this.children.splice(this.children.indexOf(c), 1); }
    querySelector(sel) {
      for (const c of this.children) {
        if (c.className.split(' ').includes(sel.slice(1))) return c;
        const deep = c.querySelector(sel);
        if (deep) return deep;
      }
      return null;
    }
    addEventListener(type, fn) { this.on[type] = fn; }
  }
  Node.count = 0;
  return { createElement: (tag) => new Node(tag) };
}

// Blocks: only prose is spoken, order is kept, and an opened block survives
// updates.
function partsCases() {
  const parts = [
    { type: 'thinking', id: 'r1', text: '**Plan**\n\nsecret thoughts', ms: 1500 },
    { type: 'text', id: 't1', text: "I'll look at the files:" },
    { type: 'tool', id: 'c1', name: 'bash', title: 'List', status: 'running', command: 'ls -la' },
  ];
  assert.equal(Parts.speakable(parts), "I'll look at the files.", 'prose before a block is a finished sentence');
  const more = parts.concat({ type: 'text', id: 't2', text: 'All good' });
  assert.equal(Parts.speakable(more), "I'll look at the files.\n\nAll good");
  assert.equal(Parts.speakable([{ type: 'text', id: 't', text: '```\nx\n```' }, parts[2]]), '```\nx\n```');

  // Clients without part ids: consecutive events of a type are one block.
  const old = [];
  [{ type: 'thinking', id: '', delta: 'a' }, { type: 'thinking', id: '', delta: 'b' }, { type: 'text', id: '', delta: 'c' },
    { type: 'tool', id: '', title: 'x' }, { type: 'tool', id: '', title: 'y' }, { type: 'text', id: '', delta: 'd' }]
    .forEach((e) => Parts.applyEvent(old, e));
  assert.deepEqual(old.map((p) => p.text || p.title), ['ab', 'c', 'x', 'y', 'd']);

  const document = domDocument();
  const host = document.createElement('div');
  host.appendChild(document.createElement('strong')).textContent = 'AI:';
  const buttons = host.appendChild(document.createElement('div'));
  buttons.className = 'regenerate-container';
  const view = Parts.createRemoteParts({ document, setMarkdown: (el, text) => { el.textContent = text; } });
  view.render(host, parts);
  const box = host.querySelector('.remote-parts');
  assert.deepEqual(host.children, [box, buttons], 'the button row stays');
  const [thinking, prose, shell] = box.children;
  assert.equal(thinking.children[0].textContent, 'Thought: Plan1.5s');
  assert.equal(prose.className, 'ai-message-text');
  assert.equal(shell.children[0].textContent, '$ls -la');
  assert.match(shell.className, /remote-shell running plain/);

  const done = more.map((p) => (p.id === 'c1' ? Object.assign({}, p, { status: 'completed', output: 'one\ntwo\n' }) : p));
  view.render(host, done);
  assert.equal(box.children[2], shell, 'a finished command keeps its block');
  assert.equal(shell.children[1].textContent, '', 'collapsed output is not drawn');
  shell.open = true;
  shell.on.toggle();
  assert.equal(shell.children[1].textContent, 'one\ntwo');
  assert.equal(box.children[3].textContent, 'All good');
  assert.deepEqual(view.partIds(host), ['r1', 't1', 'c1', 't2']);
  assert.deepEqual(view.withEarlier(host, done.slice(2)).map((p) => p.id), ['r1', 't1', 'c1', 't2'], 'parts outside the window stay');
  console.log('remote_parts block cases ran');
}

// A page refresh reopens the OpenCode session that was open, and coming back
// to the app catches the view up with OpenCode.
function makeRemoteWorld(opts) {
  const w = { store: opts.store || {}, list: opts.list, listFails: false, histories: [], sources: [], entered: [], closed: 0,
    timers: [], abandoned: 0, hidden: false, now: 1000 };
  const selector = fakeEl('#set-selector');
  const group = fakeEl('optgroup');
  selector.append(group);
  selector.find = () => group;
  w.selector = selector;
  w.unit = Remote.createRemoteSessions({
    $: (s) => {
      if (s === '#set-selector') return selector;
      return fakeEl(String(s));
    },
    request: async (url) => {
      if (url === '/remote/sessions') {
        if (w.listFails) throw new Error('offline');
        return { ok: true, json: async () => ({ sessions: w.list }) };
      }
      if (url.endsWith('/history')) {
        w.histories.push(url);
        return { ok: true, json: async () => ({ session_id: 'oc1', messages: [] }) };
      }
      return { ok: true, json: async () => ({}) };
    },
    withCsrf: (h) => h, isLoggedIn: () => true, appendMessage: () => {}, markRemoteLocalOnly: () => {},
    clearChatContent: () => {},
    onEnterRemote: (id) => { w.entered.push(id); },
    onRemoteClosed: () => { w.closed++; },
    abandonPrompt: () => { w.abandoned++; },
    createEventSource: (url) => { const es = new FakeEventSource(url); es.readyState = 1; w.sources.push(es); return es; },
    getStorage: () => ({
      getItem: (k) => (k in w.store ? w.store[k] : null),
      setItem: (k, v) => { w.store[k] = String(v); },
      removeItem: (k) => { delete w.store[k]; },
    }),
    getOrigin: () => '', getBasePath: () => '', now: () => w.now,
    setTimeout: (fn, ms) => { w.timers.push({ fn, ms }); return w.timers.length; },
    clearTimeout: (id) => { if (w.timers[id - 1]) w.timers[id - 1].fn = () => {}; },
    isDocumentHidden: () => w.hidden,
  });
  w.fire = (ms) => { const due = w.timers.filter((t) => t.ms === ms); w.timers = w.timers.filter((t) => t.ms !== ms); due.forEach((t) => t.fn()); };
  w.hideFor = async (ms) => {
    w.hidden = true; w.unit.onVisibilityChange();
    w.now += ms;
    w.hidden = false; w.unit.onVisibilityChange();
    await flush();
  };
  return w;
}

const entry = (id, oc, device) => ({ id, opencode_session_id: oc, title: 'T', device_name: device || 'laptop' });

async function refreshCases() {
  const first = makeRemoteWorld({ list: [entry('s1', 'oc1'), entry('s2', 'oc2')] });
  await first.unit.refreshSessions();
  await first.unit.onSetSelectorChange('remote:s1');

  // Same socket.
  let w = makeRemoteWorld({ store: Object.assign({}, first.store), list: first.list });
  assert.equal(await w.unit.restoreSaved(), true, 'the open session is restored after a refresh');
  assert.deepEqual(w.entered, ['s1']);
  assert.equal(w.selector._val, 'remote:s1', 'the selector shows the restored session');

  // OpenCode reconnected: new socket id, same OpenCode session.
  w = makeRemoteWorld({ store: Object.assign({}, first.store), list: [entry('n2', 'oc2'), entry('n1', 'oc1')] });
  assert.equal(await w.unit.restoreSaved(), true);
  assert.deepEqual(w.entered, ['n1'], 'the session is found by its OpenCode id');

  // Gone, and unreachable: the caller opens the saved set.
  w = makeRemoteWorld({ store: Object.assign({}, first.store), list: [entry('s2', 'oc2')] });
  assert.equal(await w.unit.restoreSaved(), false, 'never opens some other session');
  assert.deepEqual(w.entered, []);
  w = makeRemoteWorld({ store: Object.assign({}, first.store), list: [] });
  w.listFails = true;
  assert.equal(await w.unit.restoreSaved(), false);

  // Choosing a saved chat forgets the session, even during the restore.
  w = makeRemoteWorld({ store: Object.assign({}, first.store), list: first.list });
  const restoring = w.unit.restoreSaved();
  w.unit.onSetSelectorChange('set-A');
  assert.equal(await restoring, true, 'the choice made meanwhile stands');
  assert.deepEqual(w.entered, []);
  await first.unit.onSetSelectorChange('set-A');
  w = makeRemoteWorld({ store: first.store, list: first.list });
  assert.equal(await w.unit.restoreSaved(), false, 'leaving the remote view forgets it');
  console.log('remote_sessions refresh cases ran');
}

async function resumeCases() {
  async function open() {
    const w = makeRemoteWorld({ list: [entry('s1', 'oc1')] });
    await w.unit.refreshSessions();
    await w.unit.onSetSelectorChange('remote:s1');
    w.histories.length = 0;
    return w;
  }

  let w = await open();
  await w.hideFor(60000);
  assert.deepEqual(w.histories, ['/remote/sessions/s1/history'], 'resume reloads the transcript');
  assert.equal(w.sources.length, 2, 'resume reopens the event stream');
  assert.ok(w.sources[0].closed);

  // The event stream reconnecting by itself missed changes too.
  w.histories.length = 0;
  w.sources[1].emit('open');
  await flush();
  assert.equal(w.histories.length, 0, 'the first open has nothing to catch up on');
  w.sources[1].emit('open');
  await flush();
  assert.equal(w.histories.length, 1, 'a reconnect reloads the transcript');

  // OpenCode reconnected while the phone was locked.
  w = await open();
  w.list = [entry('n1', 'oc1')];
  await w.hideFor(60000);
  assert.equal(w.unit.getActiveRemoteId(), 'n1', 'the view follows the new socket');
  assert.equal(w.selector._val, 'remote:n1');
  assert.equal(w.closed, 0);

  // Really gone: reported once.
  w = await open();
  w.list = [];
  await w.hideFor(60000);
  await w.hideFor(60000);
  assert.equal(w.closed, 1, 'a missing session is shown as disconnected');

  // Network not back yet: not a disconnect, and the next poll catches up.
  w = await open();
  w.listFails = true;
  w.unit.startPolling();
  await w.hideFor(60000);
  assert.equal(w.closed, 0);
  assert.equal(w.unit.isRemoteClosed(), false);
  w.listFails = false;
  w.histories.length = 0;
  w.fire(5000);
  await flush();
  assert.equal(w.histories.length, 1, 'the poll finishes the failed resume');

  // A reply stream that died during the lock gives way to the transcript.
  w = await open();
  w.unit.notifyPromptStart('s1');
  await w.hideFor(60000);
  assert.equal(w.histories.length, 0, 'a reply that may still be streaming is left alone');
  w.fire(4000);
  await flush();
  assert.equal(w.abandoned, 1, 'the dead stream is dropped');
  assert.equal(w.histories.length, 1);
  w.unit.handleRemoteEvent('changed', { session_id: 'oc1' });
  await flush();
  assert.equal(w.histories.length, 2, 'live progress is shown again');

  // One that is still delivering keeps going.
  w = await open();
  w.unit.notifyPromptStart('s1');
  await w.hideFor(60000);
  w.unit.notifyPromptProgress('s1');
  w.fire(4000);
  await flush();
  assert.equal(w.abandoned, 0);

  // A refused prompt keeps its error on screen but does not block updates.
  w = await open();
  w.unit.notifyPromptStart('s1');
  await w.unit.notifyPromptEnd('s1', { failed: true });
  assert.equal(w.histories.length, 0);
  assert.equal(w.unit.handleRemoteEvent('changed', { session_id: 'oc1' }).action, 'reload');
  console.log('remote_sessions resume cases ran');
}

(async () => {
  await sidebarCases();
  await transcriptCases();
  await partsTranscriptCases();
  partsCases();
  await sendPathCases();
  await refreshCases();
  await resumeCases();
  console.log('remote_sessions: all cases ran');
  done();
})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
