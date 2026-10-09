'use strict';
const assert = require('node:assert/strict');
const sync = require(process.argv[2]);

function response(lines) {
  const encoder = new TextEncoder();
  let sent = false;
  return { ok: true, status: 200, body: { getReader() { return {
    read() { if (sent) return Promise.resolve({ done: true }); sent = true; return Promise.resolve({ done: false, value: encoder.encode(lines.map(line => JSON.stringify(line)).join('\n') + (lines.length ? '\n' : '')) }); },
    cancel() { return Promise.resolve(); }
  }; } } };
}
function event(seq, type, body, turnId) {
  return { seq, thread_id: 'thread-a', turn_id: turnId || 'turn-a', ts_ms: seq, origin: 'native', body: Object.assign({ type }, body || {}) };
}
async function tick() { await new Promise(resolve => setTimeout(resolve, 0)); }

async function replayAndReconnect() {
  const calls = [];
  const updates = [];
  const streams = [
    [event(1, 'turn_started', { turn: { id: 'turn-a' } }), event(2, 'item_started', { item: { id: 'u1', type: 'user_message', content: [{ type: 'text', text: 'Hi' }] } })],
    [event(3, 'item_completed', { item: { id: 'a1', type: 'agent_message', text: 'Hello', phase: 'final' } }), event(4, 'turn_completed', { turn: { id: 'turn-a', status: 'completed' } })]
  ];
  const instance = sync.createThreadChatSync({
    fetch: (url, options) => { calls.push({ url, options }); return Promise.resolve(response(streams.shift() || [])); },
    rng: () => 0,
    setTimeout: fn => setTimeout(fn, 0), clearTimeout: id => clearTimeout(id),
    onState: state => updates.push(state)
  });
  instance.open('thread-a');
  for (let i = 0; i < 12 && instance.state().last_seq < 4; i++) await tick();
  assert.equal(instance.state().last_seq, 4);
  assert.equal(calls[0].url, '/threads/thread-a/events?after=0');
  assert(calls.length >= 2);
  assert(calls.some(call => call.url === '/threads/thread-a/events?after=2'));
  assert.deepEqual(instance.state().timeline, [['Hi', 'Hello']]);
  assert(updates.length >= 2);
  instance.close();
}

async function gapRefetch() {
  const calls = [];
  const records = [[event(1, 'turn_started', { turn: { id: 'turn-a' } }), event(3, 'item_completed', { item: { id: 'a1', type: 'agent_message', text: 'later' } })],
    [event(2, 'item_started', { item: { id: 'u1', type: 'user_message', text: 'first' } }), event(3, 'item_completed', { item: { id: 'a1', type: 'agent_message', text: 'complete' } })]];
  const instance = sync.createThreadChatSync({ fetch: url => { calls.push(url); return Promise.resolve(response(records.shift() || [])); }, rng: () => 0, setTimeout: fn => setTimeout(fn, 0), clearTimeout: id => clearTimeout(id) });
  instance.open('thread-a');
  for (let i = 0; i < 12 && instance.state().last_seq < 3; i++) await tick();
  assert.equal(instance.state().last_seq, 3);
  assert.deepEqual(calls.slice(0, 2), ['/threads/thread-a/events?after=0', '/threads/thread-a/events?after=1']);
  assert.deepEqual(instance.state().timeline, [['first', 'complete']]);
  instance.close();
}

function reducerAndMerge() {
  let state = sync.initialState();
  state = sync.reduce(state, event(1, 'turn_started', { turn: { id: 't', status: 'in_progress' } }, 't'));
  state = sync.reduce(state, event(2, 'item_completed', { item: { id: 'user', type: 'user_message', content: [{ type: 'text', text: 'ask' }] } }, 't'));
  state = sync.reduce(state, event(3, 'item_completed', { item: { id: 'assistant', type: 'agent_message', text: '<safe boundary>', phase: 'final' } }, 't'));
  assert.deepEqual(state.timeline, [['ask', '<safe boundary>']]);
  assert.equal(sync.reduce(state, event(3, 'warning', {})), state, 'duplicates are ignored');
  const merged = sync.mergePairsAndThreads([['legacy-u', 'legacy-a'], ['u2', 'a2']], [
    { thread_id: 't0', after_pair_index: 0 }, { thread_id: 't1', after_pair_index: 1 }, { thread_id: 't2', after_pair_index: 2 }
  ], { t0: [['thread-u0', 'thread-a0']], t1: [['thread-u1', 'thread-a1']], t2: [['thread-u2', 'thread-a2']] });
  assert.deepEqual(merged, [
    { type: 'thread', thread_id: 't0', pair: ['thread-u0', 'thread-a0'] },
    { type: 'legacy', pair: ['legacy-u', 'legacy-a'] },
    { type: 'thread', thread_id: 't1', pair: ['thread-u1', 'thread-a1'] },
    { type: 'legacy', pair: ['u2', 'a2'] },
    { type: 'thread', thread_id: 't2', pair: ['thread-u2', 'thread-a2'] }
  ]);
}

(async () => {
  await replayAndReconnect();
  await gapRefetch();
  reducerAndMerge();
})().then(() => process.exit(0), error => { console.error(error); process.exit(1); });
