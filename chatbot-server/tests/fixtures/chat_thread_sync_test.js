'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const sync = require(process.argv[2]);
const chatPath = process.argv[3];
assert(chatPath, 'usage: node chat_thread_sync_test.js <thread-chat-sync.js> <chat.js>');
const source = fs.readFileSync(chatPath, 'utf8');

// Keep the response discriminator independently testable and tied to the
// production chat path's explicit feature detection.
const marker = "response.headers && response.headers.get('X-Thread-Id')";
assert(source.includes(marker), 'chat.js must detect the thread response header');
assert(source.includes("response.headers.get('X-Turn-Id')"), 'chat.js must detect the response turn header');
assert(source.includes('(threadState.turns || []).find(turn => turn.id === activeTurnId)'), 'chat.js must select only the active request turn');
assert(source.includes('activeTurn.item_ids'), 'chat.js must render assistant text from active turn items');
assert(source.includes('swallowCancel(response.body.cancel())'), 'chat.js must cancel the unused thread response body');
assert(source.includes('createThreadChatSync({'), 'chat.js must use the thread chat sync module');

function response(lines) {
  const encoder = new TextEncoder();
  let sent = false;
  return { ok: true, status: 200, body: { getReader() { return {
    read() { if (sent) return Promise.resolve({ done: true }); sent = true; return Promise.resolve({ done: false, value: encoder.encode(lines.map(line => JSON.stringify(line)).join('\n') + '\n') }); },
    cancel() { return Promise.resolve(); }
  }; } } };
}
function event(seq, type, body) {
  return { seq, thread_id: 'thread-a', turn_id: 'turn-a', body: Object.assign({ type }, body || {}) };
}
async function tick() { await new Promise(resolve => setTimeout(resolve, 0)); }

async function threadBackedEventsRender() {
  const updates = [];
  const instance = sync.createThreadChatSync({
    fetch: () => Promise.resolve(response([
      event(1, 'turn_started', { turn: { id: 'turn-a' } }),
      event(2, 'item_completed', { item: { id: 'u', type: 'user_message', text: 'Question' } }),
      event(3, 'item_completed', { item: { id: 'a', type: 'agent_message', text: 'Answer', phase: 'final' } })
    ])),
    rng: () => 0,
    setTimeout: fn => setTimeout(fn, 0), clearTimeout,
    onState: state => updates.push(state.timeline)
  });
  instance.open('thread-a');
  for (let i = 0; i < 10 && instance.state().last_seq < 3; i++) await tick();
  assert.deepEqual(instance.state().timeline, [['Question', 'Answer']]);
  assert(updates.some(timeline => timeline[0] && timeline[0][1] === 'Answer'));
  instance.close();
}

async function legacyStreamRemainsAvailable() {
  // A response without X-Thread-Id stays on the existing body-reader path.
  assert(source.includes('const reader = response.body.getReader();'));
  assert(source.includes('if (threadBacked)'), 'thread sync must be conditional on a response thread id');
}

(async () => {
  await legacyStreamRemainsAvailable();
  await threadBackedEventsRender();
})().then(() => process.exit(0), error => { console.error(error); process.exit(1); });
