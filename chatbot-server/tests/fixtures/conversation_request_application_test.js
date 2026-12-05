'use strict';
// Composed request application over the real page units (see
// conversation_harness.js): send/regenerate with durable admission, stream
// rendering, recovered activity, history pages, the privacy gate and every
// conversation mutation. A set switch mid-flight must settle the old
// ownership without touching the new selection, a replacement request must
// stay usable, and a version conflict replays once with the authoritative
// version against the initiating set.
const assert = require('node:assert/strict');
const path = require('node:path');
const {
  loadUnits, flush, makeFake, makeWorld, okJson, lastFetch, fetchBody, header,
  durableResponse, errorResponse, runCases,
} = require('./conversation_harness.js');

const staticDir = process.argv[2];
const units = loadUnits(staticDir);
const world = (opts) => makeWorld(units, opts);

async function scenarioChatSwitch() {
  const w = world();
  w.userInput._val = 'hello A';
  w.gen.sendMessage({ message: 'hello A' });
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'chat-switch: one request sent');
  const first = lastFetch(w);
  assert.equal(first.url, '/chat', 'chat-switch: posts to /chat');
  assert.deepEqual(
    { set_id: fetchBody(first).set_id, message: fetchBody(first).message },
    { set_id: 'set-A', message: 'hello A' },
    'chat-switch: body targets the initiating set'
  );
  assert.equal(w.chatRequests.isGenerating(), true, 'chat-switch: request generates');

  // Headers arrive only after the switch to B.
  w.switchTo('set-B', 'B', 3);
  assert.equal(w.chatRequests.isGenerating(), false, 'chat-switch: switch settles the old ownership');
  assert.equal(first.init.signal.aborted, true, 'chat-switch: switch aborts the old fetch');
  const stream = w.makeStream(first);
  first.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  assert(!w.appended.some((a) => a.className === 'ai-message'), 'chat-switch: delayed headers append nothing into B');

  // A replacement request in B stays fully usable.
  w.userInput._val = 'hi B';
  w.gen.sendMessage({ message: 'hi B' });
  await flush();
  assert.equal(w.fetchCalls.length, 2, 'chat-switch: replacement sends');
  const second = lastFetch(w);
  assert.equal(fetchBody(second).set_id, 'set-B', 'chat-switch: replacement targets B');
  const stream2 = w.makeStream(second);
  second.resolve({ status: 200, ok: true, body: stream2.body });
  await flush();
  assert(w.appended.some((a) => a.className === 'ai-message'), 'chat-switch: replacement appends');
  const enc = new TextEncoder();
  stream2.pending[0].resolve({ done: false, value: enc.encode('Hello. ') });
  await flush();
  assert(w.textFake.calls.html.length > 0, 'chat-switch: replacement chunks render');
  stream2.pending[1].resolve({ done: true, value: enc.encode('') });
  await flush();
  assert.equal(w.APP_DATA.setVersion, 4, 'chat-switch: replacement advances B');
  assert.equal(w.historyWindow.snapshot().total, 1, 'chat-switch: replacement accounts B');
  assert.equal(w.chatRequests.isGenerating(), false, 'chat-switch: replacement settles');
  assert(w.loads.length > 0, 'chat-switch: replacement refreshes the set list');
}

async function scenarioChatQueuedHeaders() {
  const w = world();
  w.userInput._val = 'B DRAFT';
  w.imageInput._val = 'picked.png';
  w.userFake._attrs['data-local-only'] = '1';
  const preview = { removed: 0, remove() { preview.removed++; } };
  w.gen.setPendingImage('IMGDATA', preview);
  w.gen.sendMessage({ message: 'hello A' });
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'queued-headers: request sent');
  assert.match(fetchBody(lastFetch(w)).message, /\[IMAGE:IMGDATA\]$/, 'queued-headers: attachment rides the wire message');
  const first = lastFetch(w);
  // Headers resolve, but the switch lands before the microtask runs; an
  // abort cannot unresolve the already-resolved fetch.
  first.resolve({ status: 200, ok: true, body: w.makeStream(first).body });
  w.switchTo('set-B', 'B', 3);
  await flush();
  assert.equal(w.userInput._val, 'B DRAFT', 'queued-headers: B draft untouched');
  assert.equal(w.imageInput._val, 'picked.png', 'queued-headers: B attachment untouched');
  assert.equal(w.gen.pendingImage().data, 'IMGDATA', 'queued-headers: image payload retained');
  assert.equal(w.gen.pendingImage().preview, preview, 'queued-headers: preview retained');
  assert.equal(preview.removed, 0, 'queued-headers: preview stays mounted');
  assert.equal(w.userFake._attrs['data-local-only'], '1', 'queued-headers: ghost flag retained');
  assert(!w.appended.some((a) => a.className === 'ai-message'), 'queued-headers: no bubble into B');

  // Same-set control still clears after live headers.
  const v = world();
  v.userInput._val = 'draft';
  v.imageInput._val = 'picked.png';
  const vPreview = { removed: 0, remove() { vPreview.removed++; } };
  v.gen.setPendingImage('IMG2', vPreview);
  v.gen.sendMessage({ message: 'hi' });
  await flush();
  const vf = lastFetch(v);
  vf.resolve({ status: 200, ok: true, body: v.makeStream(vf).body });
  await flush();
  assert.equal(v.userInput._val, '', 'queued-headers: live headers clear the draft');
  assert.equal(v.imageInput._val, '', 'queued-headers: live headers clear the attachment');
  assert.equal(v.gen.pendingImage().data, null, 'queued-headers: live headers clear the payload');
  assert.equal(vPreview.removed, 1, 'queued-headers: live headers remove the preview');
  assert(v.appended.some((a) => a.className === 'ai-message'), 'queued-headers: live headers append');
}

async function scenarioChatAutoplayTimer() {
  const w = world();
  w.APP_DATA.autoplayTTS = true;
  w.userInput._val = 'hello A';
  w.gen.sendMessage({ message: 'hello A' });
  await flush();
  const first = lastFetch(w);
  first.resolve({ status: 200, ok: true, body: w.makeStream(first).body });
  await flush();
  assert.equal(w.timers.length, 1, 'chat-timer: autoplay schedules one timer');
  w.switchTo('set-B', 'B', 3);
  w.fireTimers();
  await flush();
  assert.equal(w.ttsPlays.length, 0, 'chat-timer: queued A timer never plays into B');

  const v = world();
  v.APP_DATA.autoplayTTS = true;
  v.userInput._val = 'hi';
  v.gen.sendMessage({ message: 'hi' });
  await flush();
  const vf = lastFetch(v);
  vf.resolve({ status: 200, ok: true, body: v.makeStream(vf).body });
  await flush();
  v.fireTimers();
  await flush();
  assert.equal(v.ttsPlays.length, 1, 'chat-timer: live timer plays');
}

async function scenarioRegenAutoplayTimer() {
  const w = world();
  w.APP_DATA.autoplayTTS = true;
  w.gen.performRegeneration(w.aiFake, 'q', 0);
  assert.equal(w.timers.length, 1, 'regen-timer: autoplay schedules one timer');
  await flush();
  w.gen.performRegeneration(w.aiFake, 'q', 0);
  await flush();
  assert.equal(w.timers.length, 2, 'regen-timer: replacement schedules again');
  w.fireTimers();
  await flush();
  assert.equal(w.ttsPlays.length, 1, 'regen-timer: only the replacement plays');

  const v = world();
  v.APP_DATA.autoplayTTS = true;
  v.gen.performRegeneration(v.aiFake, 'q', 0);
  v.fireTimers();
  await flush();
  assert.equal(v.ttsPlays.length, 1, 'regen-timer: live timer plays');
}

async function scenarioAbortedStreamStaysSilent() {
  const w = world();
  w.userInput._val = 'hello A';
  w.gen.sendMessage({ message: 'hello A' });
  await flush();
  const first = lastFetch(w);
  const stream = w.makeStream(first);
  first.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  assert(w.appended.some((a) => a.className === 'ai-message'), 'aborted-stream: live headers append');
  w.switchTo('set-B', 'B', 3);
  await flush();
  assert(w.playback.finishes.includes('source'), 'aborted-stream: switch finishes the outgoing source');
  assert.equal(w.textFake.calls.append.length, 0, 'aborted-stream: no [Stopped] painted into B');
  assert.equal(w.APP_DATA.setVersion, 3, 'aborted-stream: B version untouched');
  assert.equal(w.historyWindow.snapshot().total, 0, 'aborted-stream: B accounting untouched');
}

async function scenarioChatQueuedStale() {
  // Chunk bytes already resolved, then the switch lands before the loop runs.
  const w = world();
  w.userInput._val = 'hello A';
  w.gen.sendMessage({ message: 'hello A' });
  await flush();
  const first = lastFetch(w);
  const stream = w.makeStream(first);
  first.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  assert(w.appended.some((a) => a.className === 'ai-message'), 'queued-chat: live headers append');
  stream.pending[0].resolve({ done: false, value: new TextEncoder().encode('Hello. ') });
  w.switchTo('set-B', 'B', 3);
  await flush();
  assert.equal(w.textFake.calls.html.length, 0, 'queued-chat: resolved chunk never renders into B');
  assert.deepEqual(stream.events.cancels, ['reader'], 'queued-chat: resolved stream is cancelled');
  assert.equal(w.APP_DATA.setVersion, 3, 'queued-chat: B version untouched');
  assert.equal(w.historyWindow.snapshot().total, 0, 'queued-chat: B accounting untouched');

  // Completion bytes already resolved, then the switch lands first.
  const v = world();
  v.userInput._val = 'hello A';
  v.gen.sendMessage({ message: 'hello A' });
  await flush();
  const vf = lastFetch(v);
  const vstream = v.makeStream(vf);
  vf.resolve({ status: 200, ok: true, body: vstream.body });
  await flush();
  vstream.pending[0].resolve({ done: true, value: new TextEncoder().encode('') });
  v.switchTo('set-B', 'B', 3);
  await flush();
  assert.equal(v.APP_DATA.setVersion, 3, 'queued-chat: resolved completion never bumps B');
  assert.equal(v.historyWindow.snapshot().total, 0, 'queued-chat: resolved completion never accounts B');
  assert.equal(v.loads.length, 0, 'queued-chat: resolved completion never refreshes for B');
}

async function scenarioRegenReplacement() {
  const w = world();
  w.gen.performRegeneration(w.aiFake, 'q', 0);
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'regen: first sends');
  assert.equal(w.fetchCalls[0].url, '/regenerate', 'regen: posts to /regenerate');
  assert.equal(fetchBody(w.fetchCalls[0]).pair_index, 0, 'regen: body carries the pair');
  const stale = w.makeStream(w.fetchCalls[0]);
  w.fetchCalls[0].resolve({ status: 200, ok: true, body: stale.body });
  await flush();
  // A chunk resolves, then the replacement starts before the loop continues.
  stale.pending[0].resolve({ done: false, value: new TextEncoder().encode('Stale text. ') });
  w.gen.performRegeneration(w.aiFake, 'q', 0);
  await flush();
  assert.equal(w.fetchCalls.length, 2, 'regen: replacement sends');
  assert.equal(w.textFake.calls.html.length, 0, 'regen: stale chunk never renders');
  assert.deepEqual(stale.events.cancels, ['reader'], 'regen: stale stream is cancelled');
  assert.equal(w.APP_DATA.setVersion, 5, 'regen: stale work never bumps the version');
  if (stale.pending.length > 1) {
    stale.pending[1].resolve({ done: true, value: new TextEncoder().encode('') });
    await flush();
    assert.equal(w.APP_DATA.setVersion, 5, 'regen: stale completion never applies');
  }
  const live = w.makeStream(w.fetchCalls[1]);
  w.fetchCalls[1].resolve({ status: 200, ok: true, body: live.body });
  await flush();
  live.pending[0].resolve({ done: false, value: new TextEncoder().encode('Fresh answer. ') });
  await flush();
  assert.deepEqual(w.textFake.calls.html, ['Fresh answer. '], 'regen: replacement renders once');
  live.pending[1].resolve({ done: true, value: new TextEncoder().encode('') });
  await flush();
  assert.equal(w.APP_DATA.setVersion, 6, 'regen: replacement advances the version');
  assert.equal(w.chatRequests.isGenerating(), false, 'regen: replacement settles');
  assert.equal(w.playback.finishes.length, 1, 'regen: only the replacement settles playback');
}

// Both saves: a 401 refreshes the session and retries against the initiating
// set (never the new selection), and a live version conflict retries once
// with the authoritative version.
async function saveRetries(label, save, route, field, savedRe) {
  const w = world();
  save(w, 'A-text');
  await flush();
  assert.equal(w.fetchCalls.length, 1, label + ': save sends');
  const first = lastFetch(w);
  assert.equal(first.url, route, label + ': posts to ' + route);
  assert.deepEqual(
    { set_id: fetchBody(first).set_id, text: fetchBody(first)[field], expected_version: fetchBody(first).expected_version },
    { set_id: 'set-A', text: 'A-text', expected_version: 5 },
    label + ': body targets A'
  );
  w.switchTo('set-B', 'B', 3);
  first.resolve({ status: 401, ok: false, json: async () => ({}), text: async () => '{}' });
  await flush(120);
  const boot = w.fetchCalls.find((c) => c.url === '/login');
  assert(boot, label + ': 401 refreshes the session');
  boot.resolve({ status: 200, ok: true, text: async () => '<input name="csrf_token" value="boot-csrf">', json: async () => ({}) });
  await flush(120);
  const remember = w.fetchCalls.find((c) => c.url === '/login/remember');
  assert(remember, label + ': refresh redeems the remember cookie');
  remember.resolve({ status: 200, ok: true, json: async () => ({ csrf_token: 'new-csrf' }) });
  await flush(120);
  const second = w.fetchCalls.find((c) => c.url === route && c !== first);
  assert(second, label + ': retries after refresh');
  assert.deepEqual(
    { set_id: fetchBody(second).set_id, text: fetchBody(second)[field], expected_version: fetchBody(second).expected_version },
    { set_id: 'set-A', text: 'A-text', expected_version: 5 },
    label + ': retry resends A against A, never B'
  );
  second.resolve(okJson({ status: 'success', set_id: 'set-A', version: 6 }));
  await flush();
  assert.equal(w.APP_DATA.setVersion, 3, label + ': stale success never syncs into B');
  assert(!w.appended.some((a) => savedRe.test(String(a.message))), label + ': stale success stays silent in B');

  const v = world();
  save(v, 'text');
  await flush();
  const m1 = lastFetch(v);
  m1.resolve(okJson({ error: 'version_conflict', set_id: 'set-A', current_version: 6 }));
  await flush();
  const m2 = lastFetch(v);
  assert(m2 !== m1, label + ': conflict retries once');
  assert.equal(fetchBody(m2).expected_version, 6, label + ': retry uses the authoritative version');
  assert.equal(fetchBody(m2).set_id, 'set-A', label + ': retry keeps the set');
  m2.resolve(okJson({ error: 'version_conflict', set_id: 'set-A', current_version: 7 }));
  await flush();
  assert.equal(v.fetchCalls.filter((c) => c.url === route).length, 2, label + ': a second conflict is not retried');
  assert(v.appended.some((a) => a.className === 'error-message' && /updated elsewhere/.test(a.message)), label + ': second conflict reports');

  const u = world();
  save(u, 'text');
  await flush();
  lastFetch(u).resolve(okJson({ error: 'version_conflict', set_id: 'set-A', current_version: 6 }));
  await flush();
  lastFetch(u).resolve(okJson({ status: 'success', set_id: 'set-A', version: 7 }));
  await flush();
  assert.equal(u.APP_DATA.setVersion, 7, label + ': same-set success syncs');
  assert(u.appended.some((a) => savedRe.test(String(a.message))), label + ': same-set confirms');
  assert.deepEqual(u.loads, [false], label + ': success refreshes the set list once');
}

async function scenarioMemoryRetry() {
  await saveRetries('memory', (w, t) => w.mutations.saveMemoryNow(t, false), '/update_memory', 'memory', /Memory saved/);
}

async function scenarioSystemPromptRetry() {
  await saveRetries('prompt', (w, t) => w.mutations.saveSystemPromptNow(t, false), '/update_system_prompt', 'system_prompt', /System prompt saved/);
}

async function scenarioMemoryErrorUi() {
  const w = world();
  w.mutations.saveMemoryNow('A-memory', false);
  await flush();
  const first = lastFetch(w);
  w.switchTo('set-B', 'B', 3);
  first.resolve(okJson({ error: 'boom' }));
  await flush();
  assert.equal(w.appended.length, 0, 'memory-error: stale failure stays silent in B');
  const v = world();
  v.mutations.saveMemoryNow('m', false);
  await flush();
  lastFetch(v).reject(new Error('net down'));
  await flush();
  assert(v.appended.some((a) => /net down/.test(String(a.message))), 'memory-error: live failure reports');
  const u = world();
  u.mutations.saveMemoryNow('m', false);
  await flush();
  lastFetch(u).resolve(okJson({ error: 'boom' }));
  await flush();
  assert(u.appended.some((a) => /boom/.test(String(a.message))), 'memory-error: live error reports');
}

function thumbTurn(w) {
  w.env.__domList = [w.userFake];
  w.userFake._attrs['data-thumb'] = '1';
  w.userFake._attrs['data-local-only'] = '0';
  w.userFake._text = 'thumb [IMAGE:x]';
  const btn = makeFake('regen-button');
  btn._closest = w.aiFake;
  w.aiFake._prev = w.userFake;
  return btn;
}

async function scenarioPairPreread() {
  const w = world();
  w.gen.regenerateMessage(thumbTurn(w));
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'pair: pre-read fetches');
  assert.equal(w.fetchCalls[0].url, '/history_pair', 'pair: pre-read hits history_pair');
  assert.equal(fetchBody(w.fetchCalls[0]).set_id, 'set-A', 'pair: pre-read targets A');
  assert.equal(fetchBody(w.fetchCalls[0]).pair_index, 0, 'pair: pre-read reads the live pair');
  w.switchTo('set-B', 'B', 3);
  w.fetchCalls[0].resolve(okJson({ user: 'full A text', set_id: 'set-A', version: 6 }));
  await flush();
  assert.equal(w.fetchCalls.filter((c) => c.url === '/regenerate').length, 0, 'pair: stale pre-read never submits A into B');
  assert.equal(w.APP_DATA.lastSetId, 'set-B', 'pair: stale pre-read never rebinds the selection');
  assert.equal(w.APP_DATA.setVersion, 3, 'pair: stale pre-read never syncs B');

  const v = world();
  v.gen.regenerateMessage(thumbTurn(v));
  await flush();
  v.fetchCalls[0].resolve(okJson({ user: 'full A text', set_id: 'set-A', version: 6 }));
  await flush();
  const regen = v.fetchCalls.filter((c) => c.url === '/regenerate');
  assert.equal(regen.length, 1, 'pair: live pre-read submits');
  assert.equal(fetchBody(regen[0]).message, 'full A text', 'pair: live pre-read submits the full text');
  assert.equal(fetchBody(regen[0]).expected_version, 6, 'pair: the read version is adopted before submitting');

  // A pre-read answered for another set is not adopted: the local text is
  // regenerated and the foreign version is not synced.
  const x = world();
  x.gen.regenerateMessage(thumbTurn(x));
  await flush();
  x.fetchCalls[0].resolve(okJson({ user: 'other set text', set_id: 'set-Z', version: 9 }));
  await flush();
  const fallback = x.fetchCalls.filter((c) => c.url === '/regenerate');
  assert.equal(fallback.length, 1, 'pair: a foreign pre-read falls back to the local text');
  assert.equal(fetchBody(fallback[0]).message, 'thumb [IMAGE:x]', 'pair: the foreign text is not submitted');
  assert.equal(fetchBody(fallback[0]).set_id, 'set-A');
  assert.equal(x.APP_DATA.setVersion, 5, 'pair: the foreign version is not synced');

  // The regenerate path fences its own pre-read, whatever the reader returns.
  const y = world();
  let release;
  y.env.fetchHistoryPair = () => new Promise((resolve) => { release = resolve; });
  y.gen.regenerateMessage(thumbTurn(y));
  await flush();
  y.switchTo('set-B', 'B', 3);
  release({ user: 'full A text' });
  await flush();
  assert.equal(y.fetchCalls.filter((c) => c.url === '/regenerate').length, 0, 'pair: a pre-read settling after a switch never submits');

  // A ghost (never-saved) turn resends through /chat instead of regenerating.
  const g = world();
  g.env.__domList = [g.userFake];
  g.userFake._attrs['data-local-only'] = '1';
  g.userFake._attrs['data-original'] = 'ghost text';
  const ghostBtn = makeFake('regen-button');
  ghostBtn._closest = g.aiFake;
  g.aiFake._prev = g.userFake;
  g.gen.regenerateMessage(ghostBtn);
  await flush();
  assert.deepEqual(g.fetchCalls.map((c) => c.url), ['/chat'], 'pair: ghost turn resends via /chat');
  assert.equal(fetchBody(g.fetchCalls[0]).message, 'ghost text');
  assert(!g.appended.some((a) => a.className === 'user-message'), 'pair: ghost resend reuses the existing bubble');
}

// The regenerate button does nothing while a reply streams: it must not
// cancel following the live generation or post a conflicting /regenerate.
async function scenarioRegenIgnoredWhileGenerating() {
  const w = world();
  w.userInput._val = 'hello A';
  w.gen.sendMessage({ message: 'hello A' });
  await flush();
  assert.equal(w.chatRequests.isGenerating(), true, 'busy-regen: chat streams');
  const live = lastFetch(w);
  w.env.__domList = [w.userFake];
  w.userFake._attrs['data-local-only'] = '0';
  w.userFake._attrs['data-original'] = 'earlier question';
  const btn = makeFake('regen-button');
  btn._closest = w.aiFake;
  w.aiFake._prev = w.userFake;
  w.gen.regenerateMessage(btn);
  await flush();
  assert.deepEqual(w.fetchCalls.map((c) => c.url), ['/chat'], 'busy-regen: no request while generating');
  assert.equal(live.init.signal.aborted, false, 'busy-regen: the live generation keeps streaming');
  assert.equal(w.chatRequests.isGenerating(), true, 'busy-regen: the live generation stays owned');
}

async function scenarioPagination() {
  const w = world();
  w.historyWindow.applyPage({ history: [['u', 'a']], history_start: 8, history_total: 10, has_more: true }, 'replace');
  w.historyView.loadOlderMessages();
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'pagination: older page fetches');
  assert.equal(lastFetch(w).url, '/load_set');
  assert.equal(fetchBody(lastFetch(w)).before, 8, 'pagination: pages before the offset');
  w.historyView.loadOlderMessages();
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'pagination: one older load at a time');
  const first = lastFetch(w);
  w.switchTo('set-B', 'B', 3);
  w.historyWindow.applyPage({ history: [['b', 'c']], history_start: 5, history_total: 6, has_more: true }, 'replace');
  w.historyView.loadOlderMessages();
  await flush();
  assert.equal(w.fetchCalls.length, 2, 'pagination: new selection pages while old is in flight');
  first.resolve(okJson({ history: [['stale', 'x']], history_start: 7, history_total: 10, has_more: false, set_id: 'set-A' }));
  await flush(120);
  assert(!w.appended.some((a) => a.message === 'stale'), 'pagination: stale page never renders');
  assert.equal(w.historyWindow.getOffset(), 5, 'pagination: stale page never moves the window');
  assert.equal(w.historyWindow.snapshot().loadingOlder, true, 'pagination: stale settlement keeps the new load');
  const second = lastFetch(w);
  second.resolve(okJson({ history: [['older', 'y']], history_start: 4, history_total: 6, has_more: false, set_id: 'set-B' }));
  await flush(120);
  const rendered = w.appended.filter((a) => a.className === 'user-message');
  assert.deepEqual(rendered.map((a) => [a.message, a.pairIndex]), [['older', 4]], 'pagination: live page renders once at its offset');
  assert.equal(w.historyWindow.getOffset(), 4, 'pagination: live page moves the window');
  assert.equal(w.historyWindow.snapshot().loadingOlder, false, 'pagination: live settlement clears');
}

async function scenarioBlockedSendWithoutPolicy() {
  const w = world();
  // Policy has not loaded yet: the gate must block before any fetch.
  w.privacy.setLoaded(null);
  w.userInput._val = 'hello A';
  w.gen.sendMessage({ message: 'hello A' });
  await flush();
  assert.equal(w.fetchCalls.length, 0, 'blocked-send: no request without a loaded policy');
  assert(w.appended.some((a) => a.className === 'error-message' && /still loading/.test(a.message)),
    'blocked-send: explains that chat privacy is still loading');
  assert.equal(w.chatRequests.isGenerating(), false, 'blocked-send: nothing generates');

  // An ineligible model blocks with its own reason.
  const v = world();
  v.APP_DATA.availableModels[0].privacy_level = 'non_private';
  v.gen.sendMessage({ message: 'hi' });
  await flush();
  assert.equal(v.fetchCalls.length, 0, 'blocked-send: an ineligible model never sends');
  assert(v.appended.some((a) => /unavailable for Private chats/.test(a.message)), 'blocked-send: names the model problem');
}

async function scenarioGuestPrivacyControls() {
  const w = world();
  w.APP_DATA.loggedIn = false;
  w.privacy.setLoaded(null);
  w.privacy.refreshPrivacyControls();
  assert.match(w.$('#chat-privacy-indicator').text(), /^Temporary in this app/, 'guest: indicator explains temporary chats');
  assert.equal(w.$('#send-button').prop('disabled'), false, 'guest: send stays enabled without a saved policy');
  assert.equal(w.$('#privacy-select').prop('disabled'), false);
  w.gen.sendMessage({ message: 'guest hi' });
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'guest: sends without a saved-set policy');

  const s = world();
  s.privacy.setLoaded(null);
  s.privacy.refreshPrivacyControls();
  assert.equal(s.$('#chat-privacy-indicator').text(), 'Loading chat privacy…', 'saved: indicator waits for the policy');
  assert.equal(s.$('#send-button').prop('disabled'), true, 'saved: send is disabled until the policy loads');
  s.privacy.setLoaded({ setId: 'set-A', level: 'private' });
  s.privacy.refreshPrivacyControls();
  assert.equal(s.$('#chat-privacy-indicator').text(), 'Private');
  assert.equal(s.$('#send-button').prop('disabled'), false, 'saved: the loaded policy unlocks send');
}

async function scenarioResetConflictAfterSetSwitch() {
  const w = world();
  w.mutations.submitResetChat(false);
  await flush();
  const first = lastFetch(w);
  assert.equal(first.url, '/reset_chat');
  assert.equal(fetchBody(first).set_id, 'set-A', 'reset captures the initiating set');
  w.switchTo('set-B', 'B', 3);
  first.resolve(okJson({ error: 'version_conflict', set_id: 'set-A', current_version: 8 }));
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'stale conflict is not retried against a replacement view');
  assert.equal(w.APP_DATA.lastSetId, 'set-B', 'stale reset response cannot rebind the selected set');
  assert.equal(w.APP_DATA.setVersion, 3, 'stale reset response cannot alter replacement version');

  const v = world();
  v.mutations.submitResetChat(false);
  await flush();
  lastFetch(v).resolve(okJson({ error: 'version_conflict', set_id: 'set-A', current_version: 8 }));
  await flush();
  assert.equal(v.fetchCalls.length, 2, 'reset: a live conflict retries once');
  assert.equal(fetchBody(lastFetch(v)).expected_version, 8, 'reset: retry uses the authoritative version');
  lastFetch(v).resolve(okJson({ status: 'success', set_id: 'set-A', set_name: 'A', version: 9 }));
  await flush();
  assert.equal(v.APP_DATA.setVersion, 9);
  assert(v.appended.some((a) => /has been reset for set A/.test(a.message)), 'reset: success confirms');
}

function prepareMessageAction(w) {
  w.userFake._attrs['data-original'] = 'saved user text';
  w.userFake.next = () => w.aiFake;
  w.env.liveUserPairIndex = () => 0;
  w.env.isLocalOnlyTurn = () => false;
  const button = makeFake('message-action');
  button._closest = w.userFake;
  return button;
}

const MUTATIONS = [
  ['delete-message', '/delete_message', (w) => w.mutations.handleDeleteMessage(prepareMessageAction(w), false),
    (body) => assert.equal(body.user_message, 'saved user text')],
  ['fork', '/fork_set', (w) => w.mutations.handleForkMessage(prepareMessageAction(w), false),
    (body) => assert.equal(body.pair_index, 0)],
  ['rename-set', '/rename_set', (w) => w.mutations.submitRenameSet('set-A', 'A', 'A renamed', false),
    (body) => assert.equal(body.new_name, 'A renamed')],
  ['delete-set', '/delete_set', (w) => w.mutations.submitDeleteSet('set-A', 'A', false),
    (body) => assert.equal(body.set_name, 'A')],
];

async function scenarioRemainingMutationSwitchFences() {
  const staleConflict = { error: 'version_conflict', set_id: 'set-A', current_version: 8 };
  const staleSuccess = { status: 'success', set_id: 'set-A', version: 6, name: 'A fork' };
  for (const payload of [staleConflict, staleSuccess]) {
    for (const [name, route, invoke, bodyCheck] of MUTATIONS) {
      const w = world();
      invoke(w);
      await flush();
      assert.equal(w.fetchCalls.length, 1, name + ': sends once');
      assert.equal(lastFetch(w).url, route, name + ': posts to ' + route);
      assert.equal(fetchBody(lastFetch(w)).set_id, 'set-A', name + ': wire target is the initiating set');
      assert.equal(fetchBody(lastFetch(w)).expected_version, 5, name + ': wire carries the known version');
      bodyCheck(fetchBody(lastFetch(w)));
      w.switchTo('set-B', 'B', 3);
      lastFetch(w).resolve(okJson(payload));
      await flush();
      assert.equal(w.fetchCalls.length, 1, name + ': stale conflict does not retry against B');
      assert.equal(w.APP_DATA.lastSetId, 'set-B', name + ': stale reply keeps B selected');
      assert.equal(w.APP_DATA.setVersion, 3, name + ': stale reply cannot alter B version');
      assert.equal(w.appended.length, 0, name + ': stale reply does not report status in B');
      assert.equal(w.userFake.calls.remove, 0, name + ': stale reply does not remove the replacement DOM');
      assert.equal(w.aiFake.calls.remove, 0, name + ': stale reply does not remove the replacement DOM');
      assert.equal(w.loads.length, 0, name + ': stale reply does not reload sets');
    }
  }
}

async function scenarioRemainingMutationConflictRetriesStayBound() {
  for (const [name, route, invoke] of MUTATIONS) {
    const w = world();
    invoke(w);
    await flush();
    lastFetch(w).resolve(okJson({ error: 'version_conflict', set_id: 'set-A', current_version: 8 }));
    await flush();
    assert.equal(w.fetchCalls.length, 2, name + ': retries one live conflict');
    assert.equal(lastFetch(w).url, route, name + ': retry hits the same route');
    const retry = fetchBody(lastFetch(w));
    assert.equal(retry.set_id, 'set-A', name + ': retry retains target set');
    assert.equal(retry.expected_version, 8, name + ': retry uses authoritative version');
    assert.equal(w.APP_DATA.setVersion, 8, name + ': the conflict version is adopted');
    lastFetch(w).resolve(okJson({ error: 'version_conflict', set_id: 'set-A', current_version: 9 }));
    await flush();
    assert.equal(w.fetchCalls.filter((c) => c.url === route).length, 2, name + ': a second conflict is not retried');
  }
}

async function scenarioMutationSuccessApplies() {
  const d = world();
  d.mutations.handleDeleteMessage(prepareMessageAction(d), false);
  await flush();
  d.historyWindow.applyPage({ history: [['u', 'a']], history_start: 0, history_total: 1, has_more: false }, 'replace');
  lastFetch(d).resolve(okJson({ status: 'success', set_id: 'set-A', version: 6 }));
  await flush();
  assert.equal(d.userFake.calls.remove, 1, 'delete: removes the user bubble');
  assert.equal(d.aiFake.calls.remove, 1, 'delete: removes the reply bubble');
  assert.equal(d.historyWindow.snapshot().total, 0, 'delete: history total shrinks');
  assert.equal(d.APP_DATA.setVersion, 6, 'delete: adopts the new version');

  const f = world();
  f.mutations.handleForkMessage(prepareMessageAction(f), false);
  await flush();
  lastFetch(f).resolve(okJson({ status: 'success', set_id: 'set-F', name: 'A fork', version: 1 }));
  await flush();
  assert.equal(f.APP_DATA.lastSetId, 'set-F', 'fork: switches to the branch');
  assert.deepEqual(f.$('#set-selector').triggered, ['change'], 'fork: loads the branch');
  assert(f.appended.some((a) => a.message === 'Branched to A fork.'));

  const r = world();
  r.mutations.submitRenameSet('set-A', 'A', 'A renamed', false);
  await flush();
  lastFetch(r).resolve(okJson({ status: 'success', set_id: 'set-A', version: 6 }));
  await flush();
  assert.equal(r.APP_DATA.lastSet, 'A renamed', 'rename: adopts the new name');
  assert(r.appended.some((a) => a.message === 'Renamed set to: A renamed'));
}

async function scenarioBlockedRegenWithoutPolicy() {
  const w = world();
  w.privacy.setLoaded(null);
  w.gen.performRegeneration(w.aiFake, 'q', 0);
  await flush();
  assert.equal(w.fetchCalls.length, 0, 'blocked-regen: no request without a loaded policy');
  assert(w.appended.some((a) => a.className === 'error-message' && /still loading/.test(a.message)),
    'blocked-regen: explains that chat privacy is still loading');
  assert.equal(w.chatRequests.isGenerating(), false, 'blocked-regen: nothing generates');
}

async function scenarioBlockedSendBeforePolicyLoadAfterSwitch() {
  const w = world();
  w.userInput._val = 'hello A';
  w.gen.sendMessage({ message: 'hello A' });
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'switch-load: A sends while its policy is loaded');
  w.switchTo('set-B', 'B', 3);
  // B's policy has not arrived yet: the replacement must wait for it.
  w.privacy.setLoaded(null);
  w.userInput._val = 'hi B';
  w.gen.sendMessage({ message: 'hi B' });
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'switch-load: B replacement waits for its policy');
  assert(w.appended.some((a) => a.className === 'error-message' && /still loading/.test(a.message)),
    'switch-load: explains that chat privacy is still loading');
  // A policy still naming A does not authorize B.
  w.privacy.setLoaded({ setId: 'set-A', level: 'private' });
  w.gen.sendMessage({ message: 'hi B' });
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'switch-load: the previous set policy does not authorize B');
  // Policy arrives: the same draft now sends against B.
  w.privacy.setLoaded({ setId: 'set-B', level: 'private' });
  w.gen.sendMessage({ message: 'hi B' });
  await flush();
  assert.equal(w.fetchCalls.length, 2, 'switch-load: replacement sends once the policy loads');
  assert.equal(fetchBody(lastFetch(w)).set_id, 'set-B', 'switch-load: replacement targets B');
}

// Chat and regenerate admit through the real activity sync: durable mode
// header, idempotency key, and the event stream rendered into the bubble.
async function scenarioDurableAdmission() {
  const w = world({ durable: true });
  w.userInput._val = 'hello';
  w.gen.sendMessage();
  await flush(120);
  assert.equal(w.fetchCalls.length, 1, 'durable: one admission request');
  const chat = w.fetchCalls[0];
  assert.equal(chat.url, '/chat', 'durable: chat admits at /chat');
  assert.equal(chat.init.method, 'POST');
  assert.equal(header(chat, 'X-Generation-Mode'), 'durable', 'durable: chat requests durable mode');
  assert.ok(header(chat, 'Idempotency-Key'), 'durable: chat carries an idempotency key');
  assert.equal(header(chat, 'X-CSRF-Token'), 'csrf-test', 'durable: chat carries the CSRF token');
  assert.deepEqual(
    (({ kind, set_id, message, expected_version, model_name }) => ({ kind, set_id, message, expected_version, model_name }))(fetchBody(chat)),
    { kind: 'chat', set_id: 'set-A', message: 'hello', expected_version: 5, model_name: 'model-a' },
    'durable: chat payload'
  );
  chat.resolve(durableResponse('g1', [{ type: 'delta', text: 'Hi there.' }, { type: 'saved' }]));
  await flush(200);
  assert.equal(w.textFake.calls.html[w.textFake.calls.html.length - 1], 'Hi there.', 'durable: the event stream renders');
  assert.equal(w.aiFake._attrs['data-original'], 'Hi there.', 'durable: the saved reply is the bubble original');
  assert.equal(w.chatRequests.isGenerating(), false, 'durable: saved settles the request');
  assert.equal(w.userInput._val, '', 'durable: admission clears the draft');

  w.gen.performRegeneration(w.aiFake, 'hello', 0);
  await flush(120);
  const regen = lastFetch(w);
  assert.equal(regen.url, '/regenerate', 'durable: regenerate admits at /regenerate');
  assert.equal(header(regen, 'X-Generation-Mode'), 'durable', 'durable: regenerate requests durable mode');
  assert.ok(header(regen, 'Idempotency-Key'), 'durable: regenerate carries an idempotency key');
  assert.notEqual(header(regen, 'Idempotency-Key'), header(chat, 'Idempotency-Key'), 'durable: each admission has its own key');
  assert.deepEqual(
    (({ kind, pair_index, message }) => ({ kind, pair_index, message }))(fetchBody(regen)),
    { kind: 'regenerate', pair_index: 0, message: 'hello' },
    'durable: regenerate payload'
  );
  regen.resolve(durableResponse('g2', [{ type: 'delta', text: 'Again.' }, { type: 'saved' }]));
  await flush(200);
  assert.equal(w.aiFake._attrs['data-original'], 'Again.', 'durable: the regenerated reply renders');
  assert.equal(w.chatRequests.isGenerating(), false);
}

// A durable admission rejected for a stale version replays once with the
// authoritative version, reusing the bubble it already appended.
async function scenarioDurableVersionConflictRetry() {
  for (const kind of ['chat', 'regenerate']) {
    const w = world({ durable: true });
    if (kind === 'chat') w.gen.sendMessage({ message: 'again' });
    else w.gen.performRegeneration(w.aiFake, 'again', 0);
    await flush(120);
    const first = lastFetch(w);
    assert.equal(fetchBody(first).expected_version, 5, kind + ': first admission sends the known version');
    first.resolve(errorResponse(409, { error: 'version_conflict', set_id: 'set-A', current_version: 9 }));
    await flush(200);
    assert.equal(w.fetchCalls.length, 2, kind + ': a version conflict replays once');
    const retry = lastFetch(w);
    assert.equal(retry.url, '/' + kind, kind + ': replay uses the same route');
    assert.equal(header(retry, 'X-Generation-Mode'), 'durable', kind + ': replay stays durable');
    assert.equal(fetchBody(retry).expected_version, 9, kind + ': replay sends the authoritative version');
    assert.equal(fetchBody(retry).message, 'again', kind + ': replay resends the same turn');
    assert.equal(fetchBody(retry).set_id, 'set-A', kind + ': replay keeps the set');
    assert.equal(w.appended.filter((a) => a.className === 'user-message').length, kind === 'chat' ? 1 : 0,
      kind + ': replay reuses the user bubble');
    retry.resolve(errorResponse(409, { error: 'version_conflict', set_id: 'set-A', current_version: 10 }));
    await flush(200);
    assert.equal(w.fetchCalls.length, 2, kind + ': a second conflict is not replayed');
    const reported = kind === 'chat' ? w.paints : [];
    if (kind === 'chat') assert(reported.some((t) => /changed elsewhere/.test(t)), 'chat: second conflict paints the failure');
    assert.equal(w.chatRequests.isGenerating(), false, kind + ': the request settles');
  }
}

async function scenarioVoiceSttReplay() {
  const w = world();
  let uploads = 0;
  const keys = [];
  const sync = units.A.createActivitySync({
    fetch: async (url, init) => {
      assert.equal(url, '/stt');
      keys.push(init.headers['Idempotency-Key']);
      if (++uploads === 1) throw new TypeError('transcript response lost after admission');
      return { ok: true, status: 200, text: async () => '{"text":"one voice turn"}' };
    },
    sleep: async () => {}, refreshSession: async () => true,
    refreshCsrfInit: init => init
  });
  const voiceHttp = units.A.createVoiceHttp(sync);
  w.window.voiceModeActive = true;
  const VoiceMode = require(path.join(staticDir, 'voice-mode.js'));
  const voiceText = require(path.join(staticDir, 'voice-text.js'));
  const voiceMode = VoiceMode.createVoiceMode({
    isActive: () => true,
    isLiveVoiceBinding: () => true,
    getSttAbort: () => null,
    createAbortController: () => new AbortController(),
    now: () => 1000,
    nativeAudio: { NATIVE_MIC_SAMPLE_RATE: 16000,
      encodeAudioForStt: async () => ({ blob: { size: 100 }, filename: 'capture.wav' }) },
    postVoiceSttXhr: (url, build) => voiceHttp.postVoiceSttXhr(url, build),
    createFormData: () => ({ append() {} }),
    appendVoiceSetId() {},
    withCsrf: headers => headers,
    reportVoice() {}, reportVoiceThrottled() {}, log() {},
    appendMessage: (text, className) => w.appended.push({ message: text, className }),
    setTimeout: () => 0,
    lastUserMessage: () => null,
    chatRequests: { isGenerating: () => false },
    isSendButtonGenerating: () => false,
    voiceLifecycle: { hasActiveVoiceSession: () => false, isPausedForBargeIn: () => false },
    voiceText,
    setUserInput: text => { w.userInput._val = text; },
    sendMessage: options => w.gen.sendMessage(options),
    scrollToBottom() {},
  });
  await voiceMode.handleSpeechEnd(new Float32Array([0.1]), {});
  await flush();
  assert.equal(uploads, 2, 'lost transcript response is replayed: ' + JSON.stringify(w.appended));
  assert.ok(keys[0]);
  assert.equal(keys[0], keys[1], 'STT replay keeps the key');
  const chats = w.fetchCalls.filter(call => call.url === '/chat');
  assert.equal(chats.length, 1, 'whole voice flow submits one chat turn');
  assert.equal(fetchBody(chats[0]).message, 'one voice turn');
}

// A burst of streamed chunks renders the bubble's Markdown once per
// animation frame, and the final text is flushed at stream end.
async function streamBurst(w, stream, words) {
  const enc = new TextEncoder();
  for (let i = 0; i < words; i++) {
    stream.pending[i].resolve({ done: false, value: enc.encode('word' + i + ' ') });
    await flush();
  }
  return Array.from({ length: words }, (_, i) => 'word' + i + ' ').join('');
}

function installFrames(w) {
  const frames = [];
  w.env.requestAnimationFrame = (fn) => { frames.push(fn); return frames.length; };
  w.env.cancelAnimationFrame = (id) => { frames[id - 1] = () => {}; };
  return () => frames.splice(0).forEach((fn) => fn());
}

async function scenarioChatRenderCoalescing() {
  const w = world();
  const runFrames = installFrames(w);
  w.userInput._val = 'hi';
  w.gen.sendMessage({ message: 'hi' });
  await flush();
  const call = lastFetch(w);
  const stream = w.makeStream(call);
  call.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  const text = await streamBurst(w, stream, 20);
  assert.equal(w.textFake.calls.html.length, 0, 'chat-render: chunks wait for a frame');
  runFrames();
  assert.deepEqual(w.textFake.calls.html, [text], 'chat-render: one frame renders the burst once');
  stream.pending[20].resolve({ done: false, value: new TextEncoder().encode('tail.') });
  await flush();
  stream.pending[21].resolve({ done: true, value: new TextEncoder().encode('') });
  await flush();
  assert.deepEqual(w.textFake.calls.html, [text, text + 'tail.'], 'chat-render: stream end flushes the pending render');
  runFrames();
  assert.equal(w.textFake.calls.html.length, 2, 'chat-render: a flushed frame never renders again');
}

async function scenarioRegenRenderCoalescing() {
  const w = world();
  const runFrames = installFrames(w);
  w.gen.performRegeneration(w.aiFake, 'q', 0);
  await flush();
  const call = w.fetchCalls[0];
  const stream = w.makeStream(call);
  call.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  const text = await streamBurst(w, stream, 20);
  assert.equal(w.textFake.calls.html.length, 0, 'regen-render: chunks wait for a frame');
  stream.pending[20].resolve({ done: true, value: new TextEncoder().encode('') });
  await flush();
  assert.deepEqual(w.textFake.calls.html, [text], 'regen-render: stream end renders the burst once');
  runFrames();
  assert.equal(w.textFake.calls.html.length, 1, 'regen-render: a flushed frame never renders again');
}

// Stream bookkeeping for the K-chunk coalescing scenarios: data-original
// writes, playback publishes, stick-to-bottom samples (layout reads) and
// bottom pins.
function trackStreamSinks(w) {
  const t = { sticks: 0, pins: 0 };
  w.env.shouldStickChatToBottom = () => { t.sticks++; return true; };
  w.env.scrollToBottom = () => { t.pins++; };
  t.reset = () => {
    t.sticks = 0;
    t.pins = 0;
    w.aiFake.calls.attrSet.length = 0;
    w.playback.publishes.length = 0;
  };
  t.originals = () => w.aiFake.calls.attrSet.filter(([k]) => k === 'data-original').map(([, v]) => v);
  return t;
}

function checkOriginalCoalescing(w, label, words, endStream) {
  const runFrames = installFrames(w);
  const t = trackStreamSinks(w);
  return {
    t,
    async run(stream) {
      t.reset();
      const text = await streamBurst(w, stream, words);
      assert.deepEqual(t.originals(), [], label + ': data-original waits for a frame');
      assert.equal(w.playback.publishes.length, 0, label + ': playback publish waits for a frame');
      assert.equal(t.pins, 0, label + ': no per-chunk bottom pin');
      runFrames();
      assert.deepEqual(t.originals(), [text], label + ': one frame writes data-original once');
      assert.deepEqual(w.playback.publishes, [[text, text]], label + ': one frame publishes once');
      assert.equal(t.sticks, 1, label + ': one frame samples stick-to-bottom once');
      assert.equal(t.pins, 1, label + ': one frame pins once');
      const final = await endStream(text);
      runFrames();
      const originals = t.originals();
      assert.equal(originals[originals.length - 1], final, label + ': final data-original is the whole reply');
      assert.deepEqual(w.playback.publishes[w.playback.publishes.length - 1], [final, final], label + ': final publish is the whole reply');
      assert(w.playback.publishes.length <= 2, label + ': ' + w.playback.publishes.length + ' publishes for ' + words + ' chunks');
      const bytes = originals.reduce((n, v) => n + v.length, 0);
      assert(originals.length <= 3 && bytes <= 3 * final.length,
        label + ': ' + originals.length + ' data-original writes / ' + bytes + ' bytes for ' + words + ' chunks');
      assert(t.sticks <= 2 && t.pins <= 2, label + ': ' + t.sticks + ' stick samples / ' + t.pins + ' pins for ' + words + ' chunks');
    },
  };
}

async function scenarioChatOriginalCoalescing() {
  const w = world();
  w.userInput._val = 'hi';
  w.gen.sendMessage({ message: 'hi' });
  await flush();
  const call = lastFetch(w);
  const stream = w.makeStream(call);
  const c = checkOriginalCoalescing(w, 'chat-original', 20, async (text) => {
    stream.pending[20].resolve({ done: false, value: new TextEncoder().encode('tail.') });
    await flush();
    stream.pending[21].resolve({ done: true, value: new TextEncoder().encode('') });
    await flush();
    return text + 'tail.';
  });
  call.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  await c.run(stream);
  assert.equal(w.playback.finishes.length > 0, true, 'chat-original: stream end settles playback');
}

async function scenarioRegenOriginalCoalescing() {
  const w = world();
  w.gen.performRegeneration(w.aiFake, 'q', 0);
  await flush();
  const call = w.fetchCalls[0];
  const stream = w.makeStream(call);
  const c = checkOriginalCoalescing(w, 'regen-original', 20, async (text) => {
    stream.pending[20].resolve({ done: false, value: new TextEncoder().encode('tail.') });
    await flush();
    stream.pending[21].resolve({ done: true, value: new TextEncoder().encode('') });
    await flush();
    return text + 'tail.';
  });
  call.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  await c.run(stream);
}

// A stream error mid-frame still writes and publishes the pending text plus
// the error suffix before playback settles.
async function scenarioChatOriginalErrorFlush() {
  const w = world();
  installFrames(w);
  const t = trackStreamSinks(w);
  w.userInput._val = 'hi';
  w.gen.sendMessage({ message: 'hi' });
  await flush();
  const call = lastFetch(w);
  const stream = w.makeStream(call);
  call.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  t.reset();
  const text = await streamBurst(w, stream, 3);
  stream.pending[3].reject(new Error('net down'));
  await flush();
  const final = text + '\n[Error] The response stream was interrupted.';
  const originals = t.originals();
  assert.equal(originals[originals.length - 1], final, 'chat-original-error: data-original carries the error suffix');
  assert.deepEqual(w.playback.publishes, [[final, final]], 'chat-original-error: one terminal publish');
  assert(w.playback.finishes.length > 0, 'chat-original-error: playback settles');
}

// A reattach replays many generation events; Markdown renders once per frame
// and terminal events paint the exact final state.
async function scenarioRecoveredActivityCoalescing() {
  const w = world();
  const runFrames = installFrames(w);
  let renders = 0;
  w.env.renderMarkdown = (t) => { renders++; return t; };
  let frames = 0;
  const frameRun = () => { frames++; runFrames(); };
  const ev = (type, text) => w.gen.renderRecoveredActivity({ generation_id: 'g1', type, text });
  let visible = '';
  ev('thinking', 'pondering');
  for (let i = 0; i < 100; i++) {
    ev('delta', 'w' + i + ' ');
    visible += 'w' + i + ' ';
    if (i === 49) frameRun();
  }
  assert.equal(w.appended.filter((a) => a.className === 'ai-message').length, 1, 'recovered: one bubble per generation');
  assert(renders <= frames, 'recovered: replayed deltas render once per frame (' + renders + ' renders / ' + frames + ' frames)');
  ev('saved');
  assert(renders <= frames + 1, 'recovered: ' + renders + ' renders for 100 replayed deltas over ' + frames + ' frames');
  assert.equal(w.textFake.calls.html[w.textFake.calls.html.length - 1], visible, 'recovered: saved paints the whole reply');
  assert.equal(w.aiFake._attrs['data-original'], visible + '<think>pondering</think>', 'recovered: saved writes the final data-original');
  assert.deepEqual(w.$('#set-selector').triggered, ['change'], 'recovered: saved reloads the set');
  const before = renders;
  runFrames();
  assert.equal(renders, before, 'recovered: a terminal paint leaves no pending frame');

  // Error after pending deltas: the bubble keeps the synced data-original
  // and its children become the error chrome.
  const w2 = world();
  installFrames(w2);
  const replaced = [];
  w2.env.replaceChildrenNative = (host, node) => { replaced.push(node); };
  const ev2 = (type, text) => w2.gen.renderRecoveredActivity({ generation_id: 'g2', type, text });
  ev2('delta', 'partial ');
  ev2('delta', 'answer');
  ev2('error', 'boom');
  assert.equal(w2.aiFake._attrs['data-original'], 'partial answer', 'recovered-error: data-original synced before error chrome');
  assert.deepEqual(replaced[replaced.length - 1], { msg: 'boom' }, 'recovered-error: error chrome replaces the bubble');

  // Interrupted with nothing recovered reports in the chat.
  const w3 = world();
  w3.gen.renderInterruptedActivity();
  assert(w3.appended.some((a) => a.className === 'error-message' && /interrupted after server restart/.test(a.message)));
}

// A replace-mode set load builds the page off-DOM and mounts it once: one
// stick sample and one pin, not one per bubble.
async function scenarioHistoryReplaceMount() {
  const w = world();
  const t = trackStreamSinks(w);
  const chatEl = {
    children: [],
    appends: 0,
    appendChild(n) {
      chatEl.appends++;
      if (n && n.isFrag) chatEl.children.push(...n.children.splice(0));
      else chatEl.children.push(n);
      return n;
    },
    insertBefore(n) {
      if (n && n.id === 'load-older-bar') { chatEl.bar = n; return n; }
      return chatEl.appendChild(n);
    },
    firstChild: null,
  };
  const createElement = (tag) => ({
    tag, children: [], addEventListener() {},
    appendChild(c) { this.children.push(c); if (c.tag === 'button') this.btn = c; return c; },
  });
  const $chat = makeFake('#chat-content');
  $chat[0] = chatEl;
  const baseDollar = w.env.$;
  w.env.$ = (sel) => {
    if (sel === '#chat-content') return $chat;
    if (sel === '<div>') { const f = makeFake('div'); f[0] = { tag: 'div' }; return f; }
    return baseDollar(sel);
  };
  w.env.document = {
    getElementById: (id) => (id === 'chat-content' ? chatEl
      : id === 'load-older-bar' ? chatEl.bar || null
        : id === 'load-older-btn' ? (chatEl.bar && chatEl.bar.btn) || null : null),
    createElement,
    createDocumentFragment: () => ({ isFrag: true, children: [], appendChild(n) { this.children.push(n); return n; } }),
    querySelectorAll: () => [],
  };
  w.env.appendMessage = (m, c, p, opts) => {
    const host = { role: c, text: m };
    w.historyView.mountChatMessage(host, opts);
    const f = makeFake('appended'); f[0] = host; return f;
  };
  const sourceFinished = [];
  w.gen.performRegeneration(w.aiFake, 'q', 0);
  w.env.finishLiveStreamSource = () => { sourceFinished.push(true); w.gen.finishLiveStreamSource(); };
  const history = Array.from({ length: 40 }, (_, i) => ['u' + i, 'a' + i]);
  w.historyView.applyHistoryPage({ history, history_start: 0, history_total: 40, has_more: false }, 'replace');
  assert.equal(sourceFinished.length, 1, 'history-replace: the page replacement settles the live stream source');
  assert.deepEqual(w.playback.finishes, ['retargeted'], 'history-replace: the detached stream source is finished');
  assert.equal(chatEl.children.length, 80, 'history-replace: every bubble mounts');
  assert.deepEqual(chatEl.children.filter((n) => n.role === 'user-message').map((n) => n.text), history.map((h) => h[0]),
    'history-replace: user bubbles in order');
  assert.equal(chatEl.children[0].role, 'user-message', 'history-replace: pairs interleave user first');
  assert.equal(chatEl.appends, 1, 'history-replace: ' + chatEl.appends + ' live-container appends for 40 pairs');
  assert(t.sticks <= 1 && t.pins <= 1, 'history-replace: ' + t.sticks + ' stick samples / ' + t.pins + ' pins for 40 pairs');
  assert.equal(w.historyWindow.snapshot().total, 40, 'history-replace: the window accounts the page');
  assert.equal(chatEl.bar.hidden, true, 'history-replace: a complete history hides the load-older bar');
  w.historyView.applyHistoryPage({ history: history.slice(0, 1), history_start: 12, history_total: 13, has_more: true }, 'replace');
  assert.equal(chatEl.bar.hidden, false, 'history-replace: older history shows the load-older bar');
  assert.equal(chatEl.bar.btn.textContent, 'Load older messages (12 earlier)');
  w.fireTimers();
  assert(t.pins >= 1, 'history-replace: the deferred pin still lands');
}

runCases('conversation application', [
  ['durable-admission', scenarioDurableAdmission],
  ['durable-version-conflict-retry', scenarioDurableVersionConflictRetry],
  ['voice-stt-replay', scenarioVoiceSttReplay],
  ['chat-switch', scenarioChatSwitch],
  ['aborted-stream', scenarioAbortedStreamStaysSilent],
  ['chat-queued-headers', scenarioChatQueuedHeaders],
  ['chat-queued-stale', scenarioChatQueuedStale],
  ['chat-autoplay-timer', scenarioChatAutoplayTimer],
  ['regen-autoplay-timer', scenarioRegenAutoplayTimer],
  ['regen-replacement', scenarioRegenReplacement],
  ['chat-render-coalescing', scenarioChatRenderCoalescing],
  ['regen-render-coalescing', scenarioRegenRenderCoalescing],
  ['chat-original-coalescing', scenarioChatOriginalCoalescing],
  ['regen-original-coalescing', scenarioRegenOriginalCoalescing],
  ['chat-original-error-flush', scenarioChatOriginalErrorFlush],
  ['recovered-activity-coalescing', scenarioRecoveredActivityCoalescing],
  ['history-replace-mount', scenarioHistoryReplaceMount],
  ['memory-retry', scenarioMemoryRetry],
  ['prompt-retry', scenarioSystemPromptRetry],
  ['memory-error-ui', scenarioMemoryErrorUi],
  ['pair-preread', scenarioPairPreread],
  ['regen-ignored-while-generating', scenarioRegenIgnoredWhileGenerating],
  ['pagination', scenarioPagination],
  ['blocked-send', scenarioBlockedSendWithoutPolicy],
  ['privacy-controls', scenarioGuestPrivacyControls],
  ['reset-switch-fence', scenarioResetConflictAfterSetSwitch],
  ['remaining-mutation-switch-fences', scenarioRemainingMutationSwitchFences],
  ['remaining-mutation-conflict-retries', scenarioRemainingMutationConflictRetriesStayBound],
  ['mutation-success-applies', scenarioMutationSuccessApplies],
  ['blocked-regen', scenarioBlockedRegenWithoutPolicy],
  ['switch-load', scenarioBlockedSendBeforePolicyLoadAfterSwitch],
]);
