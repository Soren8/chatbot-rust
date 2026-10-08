'use strict';
const assert = require('node:assert/strict');

const [syncPath, reducerPath] = process.argv.slice(2);
assert(syncPath && reducerPath, 'usage: node thread_sync_test.js <static/thread-sync.js> <static/thread-state.js>');
const sync = require(syncPath);
const reducer = require(reducerPath);

function deferred() {
  let resolve;
  const promise = new Promise(function (done) { resolve = done; });
  return { promise, resolve };
}
function stream(chunks) {
  let index = 0;
  let canceled = false;
  return { getReader: function () { return {
    read: async function () {
      if (canceled || index >= chunks.length) return { done: true };
      return { done: false, value: new TextEncoder().encode(chunks[index++]) };
    },
    cancel: async function () { canceled = true; }
  }; } };
}
function timers() {
  let serial = 0;
  const pending = new Map();
  return {
    setTimeout: function (fn, ms) { const id = ++serial; pending.set(id, { fn, ms }); return id; },
    clearTimeout: function (id) { pending.delete(id); },
    fire: function (ms) {
      const found = Array.from(pending.entries()).find(function (entry) { return entry[1].ms === ms; });
      assert(found, 'expected timer of ' + ms + 'ms');
      pending.delete(found[0]);
      found[1].fn();
    },
    count: function () { return pending.size; }
  };
}
async function flush() { for (let i = 0; i < 12; i++) await Promise.resolve(); }
function jsonEvent(seq, status) { return JSON.stringify({ seq, body: { type: 'thread_status_changed', status } }) + '\n'; }

async function testSplitHeartbeatAndReconnect() {
  const t = timers();
  const calls = [];
  const states = [];
  const responses = [
    { ok: true, status: 200, body: stream([jsonEvent(1, 'running').slice(0, 12), jsonEvent(1, 'running').slice(12) + '{"type":"heartbeat"}\n' + jsonEvent(3, 'idle')]) },
    { ok: true, status: 200, body: stream([jsonEvent(3, 'failed')]) }
  ];
  const client = sync.createThreadSync({
    fetch: async function (url, init) { calls.push({ url, init }); return responses.shift(); },
    reducer, onState: function (state) { states.push(state); }, setTimeout: t.setTimeout, clearTimeout: t.clearTimeout, rng: function () { return 0; }
  });
  client.open('abc');
  await flush();
  assert.equal(client.state().last_seq, 3);
  assert.equal(client.state().status, 'idle');
  assert.equal(states.length, 1, 'events in one read batch notify once');
  t.fire(0);
  await flush();
  assert.match(calls[0].url, /after_seq=0$/);
  assert.match(calls[1].url, /after_seq=3$/);
  assert.equal(client.state().status, 'idle', 'replayed duplicate is ignored');
  assert.equal(calls[0].init.credentials, 'same-origin');
  client.close();
}
async function testSilenceAnd404() {
  const t = timers();
  let calls = 0;
  const client = sync.createThreadSync({
    fetch: async function () { calls++; return { ok: true, status: 200, body: { getReader: function () { return { read: function () { return new Promise(function () {}); }, cancel: async function () {} }; } } }; },
    reducer, setTimeout: t.setTimeout, clearTimeout: t.clearTimeout, rng: function () { return 0; }
  });
  client.open('silent');
  await flush();
  t.fire(15000);
  await flush();
  t.fire(0);
  await flush();
  assert.equal(calls, 2, 'silence abort reconnects');
  client.close();

  const errors = [];
  const stopped = sync.createThreadSync({ fetch: async function () { return { ok: false, status: 404 }; }, reducer, onError: function (error) { errors.push(error); }, setTimeout: t.setTimeout, clearTimeout: t.clearTimeout });
  stopped.open('missing');
  await flush();
  assert.deepEqual(errors, [{ status: 404, thread_id: 'missing' }]);
  assert.equal(t.count(), 0);
  stopped.close();
}
async function testCloseAndNoSnapshotReplay() {
  const t = timers();
  const saved = new Map([['thread-seq:restore', '7']]);
  const storage = { getItem: function (key) { return saved.get(key) || null; }, setItem: function (key, value) { saved.set(key, value); } };
  let resolveFetch;
  const fetchPromise = new Promise(function (resolve) { resolveFetch = resolve; });
  let delivered = 0;
  const client = sync.createThreadSync({ fetch: function () { return fetchPromise; }, reducer, storage, onState: function () { delivered++; }, setTimeout: t.setTimeout, clearTimeout: t.clearTimeout });
  client.open('restore');
  assert.equal(client.state().last_seq, 0, 'a stored seq without its snapshot must not skip replay');
  client.close();
  resolveFetch({ ok: true, status: 200, body: stream([jsonEvent(8, 'late')]) });
  await flush();
  assert.equal(delivered, 0, 'closed generation cannot deliver events');
  assert.equal(client.state().last_seq, 0);
}

(async function () {
  const cases = [testSplitHeartbeatAndReconnect, testSilenceAnd404, testCloseAndNoSnapshotReplay];
  for (const test of cases) await test();
  console.error('thread sync: all stream scenarios passed');
}()).catch(function (error) { console.error(error); process.exitCode = 1; });
