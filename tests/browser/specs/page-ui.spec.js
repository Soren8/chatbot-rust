'use strict';

const { test, expect, signUpAndOpenChat, apiRequests } = require('../fixtures');

test('settings panel toggles and its cards keep usable height on desktop', async ({ page }) => {
  await signUpAndOpenChat(page, 'settings');
  const panel = page.locator('#settingsCollapse');
  await expect(panel).toBeVisible();
  await page.locator('#settings-toggle').click();
  await expect(panel).toBeHidden();
  await expect(page.locator('#chat-area')).toHaveClass(/col-md-12/);
  await page.locator('#settings-toggle').click();
  await expect(panel).toBeVisible();
  await expect(page.locator('#chat-area')).toHaveClass(/col-md-8/);
  for (const id of ['#user-system-prompt', '#user-memory']) {
    const box = await page.locator(id).boundingBox();
    expect(box.height).toBeGreaterThan(100);
  }
  const cards = await page.locator('.settings-cards .card').evaluateAll((els) => els.map((e) => e.getBoundingClientRect().height));
  expect(cards.length).toBe(2);
  for (const h of cards) expect(h).toBeGreaterThan(150);
});

test('privacy change is confirmed, saved and survives a reload', async ({ page, diag }) => {
  await signUpAndOpenChat(page, 'privacy');
  const select = page.locator('#privacy-select');
  await expect(select).toHaveValue('private');
  expect(await select.locator('option').evaluateAll((os) => os.map((o) => o.value)))
    .toEqual(['private', 'standard', 'non_private']);
  await select.selectOption('standard');
  await expect(page.locator('#privacy-status')).toHaveText('Chat privacy saved.');
  await expect(select).toHaveValue('standard');
  await expect(page.locator('#chat-privacy-indicator')).toHaveText('Standard');
  expect(diag.dialogs.some((d) => d.startsWith('confirm: Standard services'))).toBe(true);
  const write = apiRequests(diag, '/set_privacy', 'POST');
  expect(write.length).toBe(1);
  expect(JSON.parse(write[0].body).privacy_level).toBe('standard');

  await page.reload();
  await expect(page.locator('#chat-content .system-message', { hasText: 'Loaded set' })).toBeVisible();
  await expect(page.locator('#privacy-select')).toHaveValue('standard');
});

test('account dropdown renders above the page content', async ({ page }) => {
  await signUpAndOpenChat(page, 'zorder');
  await page.locator('nav .dropdown-toggle').click();
  const items = page.locator('nav .dropdown-menu .dropdown-item');
  await expect(items.first()).toBeVisible();
  for (let i = 0; i < await items.count(); i++) {
    const box = await items.nth(i).boundingBox();
    const hit = await page.evaluate(([x, y]) => {
      const el = document.elementFromPoint(x, y);
      return el && el.closest('.dropdown-menu') ? 'menu' : (el ? el.tagName + '#' + el.id + '.' + el.className : 'none');
    }, [box.x + box.width / 2, box.y + box.height / 2]);
    expect(hit).toBe('menu');
  }
});

test('chat scroll sticks to the bottom until the user scrolls up', async ({ page }) => {
  await signUpAndOpenChat(page, 'scroll');
  await page.evaluate(() => {
    for (let i = 0; i < 40; i++) appendMessage('filler ' + i + ' ' + 'lorem ipsum '.repeat(20), 'system-message');
    scrollToBottom();
  });
  await expect.poll(() => page.evaluate(() => isAtBottom())).toBe(true);
  await page.evaluate(() => appendMessage('arrives while pinned', 'system-message'));
  await expect.poll(() => page.evaluate(() => isAtBottom())).toBe(true);

  await page.locator('#chat-content').hover();
  await page.mouse.wheel(0, -800);
  await expect.poll(() => page.evaluate(() => shouldStickChatToBottom())).toBe(false);
  await expect(page.locator('#scroll-to-bottom')).toBeVisible();
  // A streamed-frame pin queued before the upward scroll must not yank back.
  await page.evaluate(() => { appendMessage('arrives while reading', 'system-message'); });
  await page.waitForTimeout(200);
  expect(await page.evaluate(() => isAtBottom())).toBe(false);

  await page.locator('#scroll-to-bottom').click();
  await expect.poll(() => page.evaluate(() => isAtBottom())).toBe(true);
  await expect(page.locator('#scroll-to-bottom')).toBeHidden();
});

test('code copy button copies and shows copy-failed when the clipboard refuses', async ({ page, context, baseURL }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: baseURL });
  await signUpAndOpenChat(page, 'copy');
  await page.evaluate(() => appendAiHistoryMessage(formatAiMessage('Code:\n\n```js\nconst copied = 1;\n```')));
  const btn = page.locator('#chat-content .copy-code-button').last();
  await btn.click();
  await expect(btn).toHaveClass(/copied/);
  expect((await page.evaluate(() => navigator.clipboard.readText())).trim()).toBe('const copied = 1;');

  await expect(btn).not.toHaveClass(/copied/, { timeout: 5000 });
  await page.evaluate(() => {
    navigator.clipboard.writeText = () => Promise.reject(new Error('denied'));
    document.execCommand = () => false;
  });
  await btn.click();
  await expect(btn).toHaveClass(/copy-failed/);
  await expect(btn).toHaveAttribute('title', /Copy failed/);
});

test('debug log dialog shows reported voice lines and copies them', async ({ page, context, baseURL }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: baseURL });
  await signUpAndOpenChat(page, 'debuglog');
  await page.evaluate(() => window.reportVoice('VOICE', 'x-test-line'));
  await page.locator('#debug-log-open').click();
  const log = page.locator('#debug-log-text');
  await expect(page.locator('#debug-log-modal')).toBeVisible();
  await expect(log).toContainText(/\d\d:\d\d:\d\d\.\d{3} VOICE voice: x-test-line/);
  await expect.poll(() => log.evaluate((el) => el.scrollTop + el.clientHeight >= el.scrollHeight - 1)).toBe(true);

  const copy = page.locator('#debug-log-copy');
  await copy.click();
  await expect(copy).toHaveClass(/copied/);
  expect(await page.evaluate(() => navigator.clipboard.readText())).toMatch(/\d\d:\d\d:\d\d\.\d{3} VOICE voice: x-test-line/);

  await page.locator('#debug-log-clear').click();
  await expect(log).toHaveText('No log lines yet.');
  await page.locator('#debug-log-modal [data-bs-dismiss="modal"]').last().click();
  await expect(page.locator('#debug-log-modal')).toBeHidden();
});

test('page never writes hist_enc_key nor sends X-Enc-Key', async ({ page, context, diag }) => {
  await signUpAndOpenChat(page, 'enckey');
  await page.locator('#new-set').click();
  await expect(page.locator('#chat-content .system-message', { hasText: /Loaded set: New Chat/ })).toBeVisible();
  const cookies = (await context.cookies()).map((c) => c.name);
  expect(cookies).not.toContain('hist_enc_key');
  expect(await page.evaluate(() => document.cookie)).not.toContain('enc_key');
  const withHeader = diag.requests.filter((r) => Object.keys(r.headers).some((h) => h.toLowerCase() === 'x-enc-key'));
  expect(withHeader).toEqual([]);
});

test('log out of this computer clears credential cookies and session key', async ({ page, context, diag }) => {
  const { username } = await signUpAndOpenChat(page, 'logout');
  const before = (await context.cookies()).map((c) => c.name);
  expect(before).toEqual(expect.arrayContaining(['enc_key', 'remember']));
  await page.locator('nav .dropdown-toggle').click();
  await page.locator('nav .dropdown-menu .logout-this-computer').click();
  await page.waitForURL(/\/login/);
  expect(diag.dialogs.some((d) => d.includes('Forget ' + username))).toBe(true);
  expect(apiRequests(diag, '/login/forget', 'POST').length).toBe(1);
  const after = (await context.cookies()).map((c) => c.name);
  expect(after.filter((n) => n.startsWith('enc_key') || n.startsWith('remember'))).toEqual([]);
  expect(await page.evaluate(() => sessionStorage.getItem('chatbot_enc_key'))).toBeNull();
  await page.goto('/');
  await expect(page.locator('body[data-logged-in="false"]')).toHaveCount(1);
});
