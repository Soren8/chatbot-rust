'use strict';
const assert = require('node:assert/strict');

const modulePath = process.argv[2];
assert(modulePath, 'usage: node thread_state_test.js <static/thread-state.js>');
const reducer = require(modulePath);

function event(seq, type, fields, turnId) {
  return { seq, thread_id: 'thread-1', turn_id: turnId || null, body: Object.assign({ type }, fields || {}) };
}
function apply(state, seq, type, fields, turnId) {
  return reducer.reduce(state, event(seq, type, fields, turnId));
}

function testDuplicateAndSequenceJump() {
  let state = apply(reducer.initialState(), 5, 'thread_status_changed', { status: 'running' });
  const duplicate = apply(state, 5, 'thread_status_changed', { status: 'idle' });
  assert.equal(duplicate.status, 'running');
  assert.equal(duplicate.last_seq, 5);
  const jumped = apply(state, 8, 'thread_status_changed', { status: 'failed' });
  assert.equal(jumped.last_seq, 8);
  assert.equal(jumped.status, 'failed');
  assert.equal(Object.hasOwn(jumped, 'gap'), false);
}

function testThreadTurnAndItems() {
  let state = apply(reducer.initialState(), 1, 'thread_started', { thread: { id: 'thread-1', status: 'idle' } });
  state = apply(state, 2, 'turn_started', { turn: { id: 'turn-1', status: { status: 'in_progress' } } }, 'turn-1');
  state = apply(state, 3, 'item_started', { item: { type: 'agent_message', id: 'item-1', text: '' } }, 'turn-1');
  state = apply(state, 4, 'item_updated', { item: { type: 'plan', id: 'item-1', steps: [] } }, 'turn-1');
  assert.equal(state.items['item-1'].type, 'plan');
  assert.deepEqual(state.turns[0].item_ids, ['item-1']);
  state = apply(state, 5, 'turn_completed', { turn: { id: 'turn-1', status: { status: 'completed' } } }, 'turn-1');
  assert.equal(state.turns[0].summary.status.status, 'completed');
  assert.deepEqual(state.turns[0].item_ids, ['item-1']);
  assert.equal(state.items['item-1'].status, 'completed');
}

function testDeltaFamiliesAndPlaceholder() {
  let state = reducer.initialState();
  state = apply(state, 1, 'turn_started', { turn: { id: 'turn-1' } }, 'turn-1');
  state = apply(state, 2, 'agent_message_delta', { item_id: 'a', delta: 'Hello' }, 'turn-1');
  assert.equal(state.items.a.placeholder, true);
  assert.equal(state.items.a.delta_buffer, 'Hello');
  state = apply(state, 3, 'reasoning_delta', { item_id: 'r', summary_index: 1, delta: 'Think' }, 'turn-1');
  assert.equal(state.items.r.delta_buffers[1], 'Think');
  state = apply(state, 4, 'command_output_delta', { item_id: 'c', stream: 'stdout', chunk: 'b3V0' }, 'turn-1');
  assert.equal(state.items.c.output_buffers.stdout, 'out');
  state = apply(state, 5, 'tool_input_delta', { item_id: 't', delta: 'patch' }, 'turn-1');
  assert.equal(state.items.t.input_buffer, 'patch');
}

function testCompletedReplacesAndClearsDeltas() {
  let state = apply(reducer.initialState(), 1, 'agent_message_delta', { item_id: 'item-1', delta: 'partial' });
  state = apply(state, 2, 'item_completed', { item: { type: 'agent_message', id: 'item-1', text: 'authoritative' } });
  assert.equal(state.items['item-1'].text, 'authoritative');
  assert.equal(state.items['item-1'].status, 'completed');
  assert.equal(Object.hasOwn(state.items['item-1'], 'delta_buffer'), false);
}

function testSplitUtf8CommandOutput() {
  let state = apply(reducer.initialState(), 1, 'command_output_delta', { item_id: 'cmd', stream: 'stdout', chunk: '4g==' });
  assert.equal(state.items.cmd.output_buffers.stdout, '');
  assert.deepEqual(state.items.cmd.output_pending_bytes.stdout, [0xE2]);
  state = apply(state, 2, 'command_output_delta', { item_id: 'cmd', stream: 'stdout', chunk: 'gqw=' });
  assert.equal(state.items.cmd.output_buffers.stdout, '€');
  assert.deepEqual(state.items.cmd.output_pending_bytes.stdout, []);
}

function testProgressClearsStreamError() {
  let state = apply(reducer.initialState(), 1, 'stream_error', { message: 'retry', retrying_in_ms: 50, attempt: 2 });
  assert.ok(state.stream_error);
  state = apply(state, 2, 'agent_message_delta', { item_id: 'item-1', delta: 'ok' });
  assert.equal(state.stream_error, null);
}

function testPendingRequests() {
  let state = apply(reducer.initialState(), 1, 'approval_requested', { request: { id: 'approval-1', kind: { type: 'exec' } } });
  state = apply(state, 2, 'user_input_requested', { request_id: 'input-1', questions: [] });
  state = apply(state, 3, 'client_tool_call', { request_id: 'tool-1', tool: 'lookup', arguments: {} });
  assert.deepEqual(Object.keys(state.pending).sort(), ['approval-1', 'input-1', 'tool-1']);
  state = apply(state, 4, 'approval_resolved', { request_id: 'approval-1', decision: 'approved' });
  state = apply(state, 5, 'user_input_answered', { request_id: 'input-1' });
  assert.deepEqual(Object.keys(state.pending), ['tool-1']);
}

function testSnapshotsAndOtherFamilies() {
  const snapshot = { thread: { id: 't', status: 'running' }, last_seq: 7, turns: [{ id: 'turn-1', item_ids: [] }], items: { x: { id: 'x' } }, pending_requests: { p: { id: 'p' } }, lost_ranges: [{ from_seq: 2, to_seq: 3 }] };
  let state = reducer.fromSnapshot(snapshot);
  assert.equal(state.last_seq, 7);
  assert.equal(state.status, 'running');
  assert.deepEqual(state.pending, { p: { id: 'p' } });
  state = apply(state, 8, 'turn_diff', { unified_diff: 'diff', exact: true });
  assert.deepEqual(state.diff, { unified_diff: 'diff', exact: true });
  state = apply(state, 9, 'token_count', { last: { output: 2 }, total: { output: 4 }, context_window: 100 });
  assert.equal(state.usage.total.output, 4);
  state = apply(state, 10, 'rate_limits', { snapshot: { primary_used_percent: 50 } });
  assert.equal(state.rate_limits.primary_used_percent, 50);
  state = apply(state, 11, 'events_lost', { from_seq: 11, to_seq: 12 });
  assert.deepEqual(state.lost_ranges[1], { from_seq: 11, to_seq: 12 });
  state = apply(state, 12, 'stream_error', { message: 'retry', retrying_in_ms: 50, attempt: 2 });
  assert.equal(state.stream_error.attempt, 2);
  state = apply(state, 13, 'history_append', { items: [] });
  assert.equal(state.last_seq, 13);
  assert.equal(snapshot.last_seq, 7);
}

function testImmutability() {
  const before = reducer.initialState({ id: 'thread-1', settings: { model: 'm' } });
  const original = JSON.stringify(before);
  const after = apply(before, 1, 'thread_settings_changed', { settings: { model: 'new' } });
  assert.equal(JSON.stringify(before), original);
  assert.notEqual(after, before);
  assert.equal(before.thread.settings.model, 'm');
  assert.equal(after.thread.settings.model, 'new');
}

function testRepositoryAndPullRequests() {
  const repository = { connection_id: 'c', owner: 'octo', name: 'repo', base_branch: 'main', branch: 'agent/abc', private: true };
  let state = apply(reducer.initialState(), 1, 'repository_attached', { repository });
  const before = state;
  state = apply(state, 2, 'pull_request_created', { number: 7, url: 'https://github.com/octo/repo/pull/7', head: 'agent/abc', base: 'main' });
  assert.deepEqual(state.repository, repository);
  assert.deepEqual(state.pull_requests, [{ number: 7, url: 'https://github.com/octo/repo/pull/7', head: 'agent/abc', base: 'main' }]);
  assert.deepEqual(before.pull_requests, []);
  const snapshot = reducer.fromSnapshot({ last_seq: 2, repository, pull_requests: state.pull_requests });
  assert.equal(snapshot.repository.branch, 'agent/abc');
  assert.equal(snapshot.pull_requests.length, 1);
}

const cases = [
  ['duplicate and sequence jump', testDuplicateAndSequenceJump],
  ['thread turn and item lifecycle', testThreadTurnAndItems],
  ['delta families and placeholder', testDeltaFamiliesAndPlaceholder],
  ['completed item replaces and clears deltas', testCompletedReplacesAndClearsDeltas],
  ['split UTF-8 command output', testSplitUtf8CommandOutput],
  ['progress clears stream error', testProgressClearsStreamError],
  ['pending requests', testPendingRequests],
  ['snapshot and other event families', testSnapshotsAndOtherFamilies],
  ['input state immutability', testImmutability],
  ['repository and pull requests', testRepositoryAndPullRequests]
];
const failures = [];
for (const [name, fn] of cases) {
  try { fn(); } catch (error) { failures.push(name + ': ' + (error && error.message ? error.message : String(error))); }
}
if (failures.length) {
  console.error('thread state FAILED:\n' + failures.join('\n'));
  process.exitCode = 1;
} else {
  console.error('thread state: all reducer scenarios passed');
}
