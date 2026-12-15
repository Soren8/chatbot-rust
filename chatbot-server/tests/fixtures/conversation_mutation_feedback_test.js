'use strict';
// static/conversation-mutations.js: a branch button stays disabled through
// its version-conflict retry (no second fork), and a logged-in delete that
// ends in 401 reports the failure instead of doing nothing.
const assert = require('node:assert/strict');
const path = require('node:path');

const staticDir = process.argv[2];
assert(staticDir, 'usage: node conversation_mutation_feedback_test.js <static dir>');
const C = require(path.join(staticDir, 'conversation-state.js'));
const M = require(path.join(staticDir, 'conversation-mutations.js'));

async function flush() {
  for (let i = 0; i < 60; i++) await Promise.resolve();
}

function fake(name) {
  const el = {
    name, length: 1, attrs: {}, props: {}, removed: 0, triggered: [], value: '',
    attr(k, v) { if (v === undefined) return el.attrs[k]; el.attrs[k] = v; return el; },
    prop(k, v) { if (v === undefined) return el.props[k]; el.props[k] = v; return el; },
    val(v) { if (v === undefined) return el.value; el.value = v; return el; },
    text() { return ''; },
    find() { return fake(name + '>'); },
    closest() { return el.closestEl || fake(name + '^'); },
    next() { return el.nextEl || fake(name + '+'); },
    remove() { el.removed++; return el; },
    trigger(t) { el.triggered.push(t); return el; },
    empty() { return el; },
  };
  return el;
}

function response(status, body) {
  return {
    status, ok: status >= 200 && status < 300,
    json: async () => body,
    text: async () => JSON.stringify(body),
  };
}

function world() {
  const app = { loggedIn: true, lastSetId: 'set-A', lastSet: 'A', setVersion: 5 };
  const option = { name: 'A', text: 'A', value: 'set-A' };
  const fetches = [];
  const appended = [];
  const button = fake('button');
  const user = fake('user');
  const ai = fake('ai');
  const selector = fake('set-selector');
  user.attrs['data-original'] = 'saved user text';
  user.nextEl = ai;
  button.closestEl = user;
  const ctx = C.createSetContext({
    getAppData: () => app,
    ensureAppData: () => app,
    selectorValue: () => option.value,
    selectedOption: () => option,
    syncSelectedOptionVersion() {},
    currentGen: () => 1,
    isLiveGen: (g) => g === 1,
    isLiveSeq: () => true,
  });
  const mutations = M.createConversationMutations({
    $: (sel) => (sel === button ? button : sel === '#set-selector' ? selector : fake(String(sel))),
    querySelectorAll: () => [],
    request: (url, init) => new Promise((resolve, reject) => fetches.push({ url, init, resolve, reject })),
    withCsrf: (h) => Object.assign({}, h),
    setContext: ctx,
    conversationState: C,
    historyWindow: { reset() {}, noteDeletedPersisted() {} },
    getAppData: () => app,
    getLoadSets: () => () => Promise.resolve(),
    appendMessage: (message, cls) => appended.push({ message, cls }),
    refreshSession: () => Promise.resolve(false),
    redirectHomeOnAuthFailure: () => !app.loggedIn,
    liveUserPairIndex: () => 0,
    isLocalOnlyTurn: () => false,
    removeLocalOnlyTurn() {},
    reindexUserPairIndices() {},
    updateLoadOlderBar() {},
    console: { debug() {}, error() {} },
  });
  return { app, fetches, appended, button, user, ai, mutations };
}

async function forkButtonStaysDisabledThroughConflictRetry() {
  const w = world();
  w.mutations.handleForkMessage(w.button, false);
  await flush();
  assert.equal(w.fetches.length, 1);
  assert.equal(w.button.props.disabled, true, 'fork disables its button while sending');
  w.fetches[0].resolve(response(409, { error: 'version_conflict', set_id: 'set-A', current_version: 8 }));
  await flush();
  assert.equal(w.fetches.length, 2, 'a live conflict retries once');
  assert.equal(JSON.parse(w.fetches[1].init.body).expected_version, 8);
  assert.equal(w.button.props.disabled, true,
    'the button stays disabled while the retry is in flight, so a second click cannot create a second branch');
  w.fetches[1].resolve(response(200, { status: 'success', set_id: 'set-F', name: 'A fork', version: 1 }));
  await flush();
  assert.equal(w.button.props.disabled, false, 'the settled retry re-enables the button');
  assert(w.appended.some((a) => a.message === 'Branched to A fork.'));
}

async function loggedInDelete401ReportsFailure() {
  const w = world();
  w.mutations.handleDeleteMessage(w.button, false);
  await flush();
  assert.equal(w.fetches.length, 1);
  assert.equal(w.fetches[0].url, '/delete_message');
  w.fetches[0].resolve(response(401, { error: 'Invalid encryption key. Unlock your chats.' }));
  await flush();
  assert.equal(w.user.removed + w.ai.removed, 0, 'an unauthorized delete keeps the turn');
  assert(
    w.appended.some((a) => a.cls === 'error-message' && /Invalid encryption key/.test(a.message)),
    'a logged-in 401 that does not redirect reports why the delete failed: ' + JSON.stringify(w.appended)
  );
}

async function guestDelete401StillRedirectsSilently() {
  const w = world();
  w.app.loggedIn = false;
  w.mutations.handleDeleteMessage(w.button, false);
  await flush();
  w.fetches[0].resolve(response(401, { error: 'unauthorized' }));
  await flush();
  assert.equal(w.appended.length, 0, 'a redirecting 401 adds no message');
}

(async () => {
  let failed = 0;
  for (const scenario of [
    forkButtonStaysDisabledThroughConflictRetry,
    loggedInDelete401ReportsFailure,
    guestDelete401StillRedirectsSilently,
  ]) {
    try {
      await scenario();
    } catch (err) {
      failed++;
      console.error(scenario.name + ' failed: ' + (err && err.stack ? err.stack : err));
    }
  }
  if (failed) process.exit(1);
  console.error('conversation-mutations: fork retry keeps its button disabled; logged-in delete 401 reports');
})();
