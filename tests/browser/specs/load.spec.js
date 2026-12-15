'use strict';

const { test, expect, signUpAndOpenChat } = require('../fixtures');

// Globals each classic script publishes; chat.js composes them at load, so a
// missing or misordered script surfaces as a missing global or a page error.
const CHAT_PAGE_GLOBALS = [
  'NativeBridge', 'ChatCredentialMetadata', 'ChatCredentialCrypto', 'EncKey', 'NativeAudio', 'ChatVoiceText', 'ChatPlaybackSource', 'ChatStreamDecoder',
  'ChatConversationState', 'ChatSessionClient', 'ChatActivitySync', 'ChatVoiceLifecycle',
  'ChatVoiceEvents', 'ChatRenderer', 'ChatHistoryImages', 'ChatClipboard', 'ChatEncKeyGate', 'ChatTtsPlayback',
  'ChatVoiceCapture', 'ChatVoiceMode', 'ChatScroll', 'ChatPrivacy', 'ChatConversationMutations',
  'ChatHistoryView', 'ChatGeneration',
];

function staticFailures(diag) {
  return diag.badResponses.filter((r) => r.includes('/static/'));
}

test('login and signup pages load without errors', async ({ page, diag }) => {
  for (const path of ['/login', '/signup']) {
    const res = await page.goto(path);
    expect(res.status()).toBe(200);
    await page.waitForLoadState('load');
  }
  expect(diag.pageErrors).toEqual([]);
  expect(diag.consoleErrors).toEqual([]);
  expect(staticFailures(diag)).toEqual([]);
});

test('guest chat page runs every script in order without errors', async ({ page, diag }) => {
  const res = await page.goto('/');
  expect(res.status()).toBe(200);
  await expect(page.locator('body[data-logged-in="false"]')).toHaveCount(1);
  const missing = await page.evaluate((names) => names.filter((n) => typeof window[n] === 'undefined'), CHAT_PAGE_GLOBALS);
  expect(missing).toEqual([]);
  // chat.js reached the end of its ready handler.
  expect(await page.evaluate(() => typeof window.sendMessage)).toBe('function');
  expect(diag.pageErrors).toEqual([]);
  expect(diag.consoleErrors).toEqual([]);
  expect(staticFailures(diag)).toEqual([]);
});

test('signed-in chat page loads its set without errors', async ({ page, diag }) => {
  await signUpAndOpenChat(page, 'load');
  await expect(page.locator('#enc-key-gate')).toBeHidden();
  await expect(page.locator('#chat-privacy-indicator')).toHaveText('Private');
  const missing = await page.evaluate((names) => names.filter((n) => typeof window[n] === 'undefined'), CHAT_PAGE_GLOBALS);
  expect(missing).toEqual([]);
  expect(diag.pageErrors).toEqual([]);
  expect(diag.consoleErrors).toEqual([]);
  expect(staticFailures(diag)).toEqual([]);
});
