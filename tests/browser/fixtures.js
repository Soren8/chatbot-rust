'use strict';

const base = require('@playwright/test');

const { expect } = base;
let userCounter = 0;

const test = base.test.extend({
  baseURL: async ({}, use) => {
    if (!process.env.CHATBOT_BASE_URL) throw new Error('CHATBOT_BASE_URL is not set (global setup did not start a server)');
    await use(process.env.CHATBOT_BASE_URL.replace(/\/$/, ''));
  },

  // Everything the page reports: uncaught errors, console errors, HTTP
  // failures and every request (with headers and body) it sent.
  diag: [async ({ page }, use) => {
    const diag = { pageErrors: [], consoleErrors: [], badResponses: [], requests: [], dialogAnswer: null, dialogs: [] };
    page.on('pageerror', (e) => diag.pageErrors.push(String(e && e.stack || e)));
    page.on('console', (m) => { if (m.type() === 'error') diag.consoleErrors.push(m.text()); });
    page.on('response', (r) => { if (r.status() >= 400) diag.badResponses.push(r.status() + ' ' + r.request().method() + ' ' + r.url()); });
    page.on('request', (r) => diag.requests.push({ method: r.method(), url: r.url(), path: new URL(r.url()).pathname, headers: r.headers(), body: r.postData() || '' }));
    page.on('dialog', (d) => {
      diag.dialogs.push(d.type() + ': ' + d.message());
      if (d.type() === 'prompt') d.accept(diag.dialogAnswer == null ? d.defaultValue() : diag.dialogAnswer);
      else d.accept();
    });
    await use(diag);
  }, { auto: true }],
});

function uniqueUser(prefix) {
  userCounter += 1;
  return (prefix || 'bt') + '_' + Date.now().toString(36) + '_' + process.pid + '_' + userCounter;
}

// Sign up through the real forms, sign in, and wait until the default set
// has loaded and chat privacy is known.
async function signUpAndOpenChat(page, prefix) {
  const username = uniqueUser(prefix);
  const password = 'BrowserSuite123!';
  await page.goto('/signup');
  await page.locator('form[action="/signup"] #username').fill(username);
  await page.locator('form[action="/signup"] #password').fill(password);
  await page.locator('form[action="/signup"] input[type="submit"]').click();
  await page.waitForURL(/\/login$/);
  await page.locator('form[action="/login"] #username').fill(username);
  await page.locator('form[action="/login"] #password').fill(password);
  await page.locator('form[action="/login"] input[type="submit"]').click();
  await page.waitForURL((url) => url.pathname === '/');
  await expect(page.locator('body[data-logged-in="true"]')).toHaveCount(1);
  await waitForSetLoaded(page);
  return { username, password };
}

async function waitForSetLoaded(page) {
  await expect(page.locator('#chat-content .system-message', { hasText: 'Loaded set' }).last()).toBeVisible();
  await expect(page.locator('#privacy-select')).toBeEnabled();
}

function apiRequests(diag, path, method) {
  return diag.requests.filter((r) => r.path === path && (!method || r.method === method));
}

async function mockRequests() {
  const res = await fetch(process.env.MOCK_UPSTREAM_URL + '/__requests');
  return res.json();
}

async function mockReset() {
  await fetch(process.env.MOCK_UPSTREAM_URL + '/__reset', { method: 'POST' });
}

async function sendAndWaitForReply(page, text) {
  const before = await page.locator('#chat-content .ai-message').count();
  await page.locator('#user-input').fill(text);
  await page.locator('#send-button').click();
  await expect(page.locator('#chat-content .ai-message')).toHaveCount(before + 1);
  await expect(page.locator('#send-button')).toHaveText('Send');
  return page.locator('#chat-content .ai-message').last();
}

// Minimal Capacitor bridge: records every native call in window.__nativeCalls.
const CAPACITOR_STUB = `
  window.__nativeCalls = [];
  window.Capacitor = {
    isNativePlatform: function () { return true; },
    nativePromise: function (plugin, method, args) {
      window.__nativeCalls.push([plugin, method, args || {}]);
      return Promise.resolve({});
    },
    addListener: function () { return { remove: function () {} }; },
    Plugins: { Logger: { log: function () {} } }
  };
`;
const ANDROID_UA = 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36';

module.exports = {
  test, expect, uniqueUser, signUpAndOpenChat, waitForSetLoaded, apiRequests,
  mockRequests, mockReset, sendAndWaitForReply, CAPACITOR_STUB, ANDROID_UA,
};
