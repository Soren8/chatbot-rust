'use strict';
const done = require('./lib/settle_guard.js')('page_enc_key_gate_test');
// Chat load gate through the real static/enc-key-gate.js: repeated automatic
// failures stop instead of looping; a user retry starts over.
const assert = require('node:assert/strict');

const modPath = process.argv[2];
assert(modPath, 'usage: node page_enc_key_gate_test.js <static/enc-key-gate.js>');
const { createEncKeyGate } = require(modPath);

function memoryStorage() {
  const data = new Map();
  return { getItem: k => (data.has(k) ? data.get(k) : null), setItem: (k, v) => data.set(k, String(v)), removeItem: k => data.delete(k) };
}

// One browser session: storage survives page loads, the gate is rebuilt per load.
function session(loadChatSets, storage) {
  const store = storage || memoryStorage();
  const ui = [];
  let loads = 0;
  const pageLoad = () => createEncKeyGate({
    getStorage: () => store,
    loadChatSets: () => { loads++; return loadChatSets(); },
    showLoading: msg => ui.push('loading:' + msg),
    showError: err => ui.push('error:' + err.message),
    hide: () => ui.push('hidden'),
    logError() {},
  });
  return { pageLoad, ui, loads: () => loads };
}

const unauthorized = () => Promise.reject(new Error('Session expired'));

const cases = [];
const test = (name, fn) => cases.push([name, fn]);

test('a successful load hides the gate', async () => {
  const s = session(async () => {});
  await s.pageLoad().begin();
  assert.deepEqual(s.ui, ['loading:Loading your sets…', 'hidden']);
});

test('automatic attempts stop after two consecutive failures in a session', async () => {
  const s = session(unauthorized);
  await assert.rejects(s.pageLoad().begin(), /Session expired/);
  await assert.rejects(s.pageLoad().begin(), /Session expired/);
  await assert.rejects(s.pageLoad().begin(), /stopped after repeated failures/);
  assert.equal(s.loads(), 2, 'the third page load does not try again');
  assert.equal(s.ui.at(-1), 'error:Could not load your chats. Sign out and log in with your password.');
});

test('page loads that end before the load settles do not spend the budget', async () => {
  // Reloads while /get_sets is still pending (a deploy, a slow server) are
  // not failures: the next automatic load must still try.
  let pending = true;
  const s = session(() => (pending ? new Promise(() => {}) : Promise.resolve()));
  for (let i = 0; i < 3; i++) s.pageLoad().begin().catch(() => {});
  await new Promise(resolve => setImmediate(resolve));
  pending = false;
  await s.pageLoad().begin();
  assert.equal(s.loads(), 4, 'every page load attempted the load');
  assert.equal(s.ui.at(-1), 'hidden');
});

test('a success clears the failure count', async () => {
  let fail = true;
  const s = session(() => (fail ? unauthorized() : Promise.resolve()));
  await assert.rejects(s.pageLoad().begin());
  fail = false;
  await s.pageLoad().begin();
  fail = true;
  await assert.rejects(s.pageLoad().begin());
  await assert.rejects(s.pageLoad().begin(), /Session expired/, 'count restarted after the success');
});

test('a user retry always runs and resets the automatic budget', async () => {
  let fail = true;
  const s = session(() => (fail ? unauthorized() : Promise.resolve()));
  const gate = s.pageLoad();
  await assert.rejects(gate.begin());
  await assert.rejects(s.pageLoad().begin());
  await assert.rejects(s.pageLoad().begin(), /stopped/);
  await assert.rejects(gate.retryFromUser(), /Session expired/);
  assert.equal(s.loads(), 3, 'user retry is not blocked by the automatic budget');
  await assert.rejects(s.pageLoad().begin(), /Session expired/);
  await assert.rejects(s.pageLoad().begin(), /Session expired/, 'a failed user retry does not spend the automatic budget');
  await assert.rejects(s.pageLoad().begin(), /stopped/);
  fail = false;
  await gate.retryFromUser();
  assert.equal(s.ui.at(-1), 'hidden');
});

test('concurrent starts share one attempt', async () => {
  let release;
  const s = session(() => new Promise(resolve => { release = resolve; }));
  const gate = s.pageLoad();
  const a = gate.begin();
  const b = gate.begin();
  assert.equal(a, b);
  await new Promise(resolve => setImmediate(resolve));
  release();
  await a;
  assert.equal(s.loads(), 1);
});

test('unavailable session storage does not block loading', async () => {
  const s = session(async () => {}, { getItem() { throw new Error('denied'); }, setItem() { throw new Error('denied'); }, removeItem() { throw new Error('denied'); } });
  await s.pageLoad().begin();
  assert.equal(s.ui.at(-1), 'hidden');
});

(async () => {
  const failures = [];
  for (const [name, fn] of cases) {
    try { await fn(); console.log('PASS ' + name); } catch (error) { failures.push(name + ': ' + (error && error.stack || error)); }
  }
  if (failures.length) {
    console.error('enc-key gate FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
  }
})().then(done);
