'use strict';
// Terminal durable-admission errors through the real page units and the
// real activity sync: the error is shown on the turn, the draft is kept,
// nothing is retried as if it were a generate-lock, and a resend works.
// Transport loss/replay is exercised by activity_sync_test.js.
const assert = require('node:assert/strict');
const {
  loadUnits, flush, makeWorld, lastFetch, fetchBody, header, errorResponse, runCases,
} = require('./conversation_harness.js');

const units = loadUnits(process.argv[2]);

async function rejectedAdmission() {
  const w = makeWorld(units, { durable: true });
  w.userInput._val = 'busy draft';
  w.gen.sendMessage();
  await flush(120);
  assert.equal(header(lastFetch(w), 'X-Generation-Mode'), 'durable');
  lastFetch(w).resolve(errorResponse(429, { error: 'Rate limit exceeded.' }));
  await flush(200);
  assert.equal(w.fetchCalls.length, 1, 'true rate limits are not generate-lock retries');
  assert.deepEqual(w.paints, ['Rate limit exceeded.'], 'the rejection is painted on the turn');
  assert.equal(w.userInput.val(), 'busy draft', 'the draft is kept');
  assert.equal(w.chatRequests.isGenerating(), false, 'the request settles');
  w.gen.sendMessage({ reuseLastUser: true, message: 'busy draft' });
  await flush(120);
  assert.equal(w.fetchCalls.length, 2, 'a resend admits again');
  assert.equal(fetchBody(lastFetch(w)).message, 'busy draft');
  assert.equal(w.appended.filter((a) => a.className === 'user-message').length, 1, 'the resend reuses the turn');
}

async function regenerateRejectedAdmission() {
  const w = makeWorld(units, { durable: true });
  const errors = [];
  w.env.buildAiErrorChildren = (text) => { errors.push(text); return {}; };
  w.gen.performRegeneration(w.aiFake, 'original message', 0);
  await flush(120);
  assert.equal(lastFetch(w).url, '/regenerate');
  lastFetch(w).resolve(errorResponse(403, { error: 'Model unavailable.' }));
  await flush(200);
  assert.deepEqual(errors, ['Model unavailable.'], 'the rejection replaces the reply');
  assert.equal(w.fetchCalls.length, 1);
  assert.equal(w.chatRequests.isGenerating(), false);
}

runCases('generation recovery', [
  ['rejected-admission', rejectedAdmission],
  ['regenerate-rejected-admission', regenerateRejectedAdmission],
]);
