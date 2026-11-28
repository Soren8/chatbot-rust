'use strict';

// Every test here needs the mock upstream started by global setup.

const {
  test, expect, signUpAndOpenChat, apiRequests, mockRequests, mockReset, sendAndWaitForReply,
} = require('../fixtures');

test.beforeEach(async () => { await mockReset(); });

test('send streams the reply, then regenerate replaces it @upstream', async ({ page, diag }) => {
  await signUpAndOpenChat(page, 'send');
  const ai = await sendAndWaitForReply(page, 'hello browser');
  await expect(ai.locator('.ai-message-text')).toHaveText('Echo: hello browser. Second sentence here.');
  await expect(page.locator('#user-input')).toHaveValue('');
  await expect(page.locator('#chat-content .user-message').last()).not.toHaveAttribute('data-local-only', '1');

  await ai.locator('.regenerate-button').click();
  await expect.poll(() => apiRequests(diag, '/regenerate', 'POST').length).toBe(1);
  await expect(page.locator('#send-button')).toHaveText('Send');
  await expect(page.locator('#chat-content .ai-message')).toHaveCount(1);
  await expect(page.locator('#chat-content .ai-message .ai-message-text')).toHaveText('Echo: hello browser. Second sentence here.');
  const upstream = (await mockRequests()).filter((r) => r.path.endsWith('/chat/completions'));
  expect(upstream.length).toBe(2);
  expect(diag.pageErrors).toEqual([]);
});

test('chat send uses durable admission and sends the page settings @upstream', async ({ page, diag }) => {
  await signUpAndOpenChat(page, 'body');
  await page.locator('#web-search-toggle').click();
  await expect(page.locator('#web-search-toggle')).toHaveClass(/btn-primary/);
  await page.locator('#check-send-thoughts').check();
  await page.locator('#user-system-prompt').fill('Custom system prompt.');
  await sendAndWaitForReply(page, 'request body check');

  const posts = apiRequests(diag, '/chat', 'POST');
  expect(posts.length).toBe(1);
  const headers = posts[0].headers;
  expect(headers['x-generation-mode']).toBe('durable');
  expect(headers['idempotency-key']).toMatch(/\S+/);
  expect(headers['x-csrf-token']).toMatch(/\S+/);
  const body = JSON.parse(posts[0].body);
  expect(body).toMatchObject({
    kind: 'chat',
    message: 'request body check',
    model_name: 'Mock LLM',
    web_search: true,
    send_thoughts: true,
    system_prompt: 'Custom system prompt.',
  });
  expect(typeof body.set_id).toBe('string');
  expect(body.set_id.length).toBeGreaterThan(0);
  expect(Number.isInteger(body.expected_version)).toBe(true);
  // The reply streamed on the admission response; no legacy non-durable path.
  expect(diag.requests.some((r) => r.path === '/chat' && r.headers['x-generation-mode'] !== 'durable')).toBe(false);
  expect(diag.requests.some((r) => Object.keys(r.headers).includes('x-enc-key'))).toBe(false);
});

test('Stop aborts a streaming generation @upstream', async ({ page, diag }) => {
  await signUpAndOpenChat(page, 'stop');
  await page.locator('#user-input').fill('[slow] please stream');
  await page.locator('#send-button').click();
  const ai = page.locator('#chat-content .ai-message').last();
  await expect(ai.locator('.ai-message-text')).toContainText('tick2');
  await expect(page.locator('#send-button')).toHaveText('Stop');
  await page.locator('#send-button').click();
  await expect(page.locator('#send-button')).toHaveText('Send');
  await expect.poll(() => diag.requests.filter((r) => /^\/generations\/[^/]+\/stop$/.test(r.path)).length).toBe(1);
  const frozen = await ai.locator('.ai-message-text').textContent();
  await page.waitForTimeout(1500);
  expect(await ai.locator('.ai-message-text').textContent()).toBe(frozen);
  expect(frozen).not.toContain('tick100');
  await expect(ai.locator('.regenerate-button')).toBeEnabled();
});

test('failed turn stays local and regenerate resends it @upstream', async ({ page, diag }) => {
  await signUpAndOpenChat(page, 'failed');
  await page.locator('#user-input').fill('[fail-once:t1] fragile');
  await page.locator('#send-button').click();
  const user = page.locator('#chat-content .user-message').last();
  const ai = page.locator('#chat-content .ai-message').last();
  await expect(user).toHaveAttribute('data-local-only', '1');
  await expect(ai).toHaveAttribute('data-local-only', '1');
  await expect(page.locator('#send-button')).toHaveText('Send');

  await ai.locator('.regenerate-button').click();
  await expect(page.locator('#chat-content .ai-message').last().locator('.ai-message-text'))
    .toHaveText('Echo: [fail-once:t1] fragile. Second sentence here.');
  await expect(page.locator('#chat-content .user-message')).toHaveCount(1);
  await expect(page.locator('#chat-content .user-message').last()).not.toHaveAttribute('data-local-only', '1');
  expect(apiRequests(diag, '/chat', 'POST').length + apiRequests(diag, '/regenerate', 'POST').length).toBe(2);

  // The saved turn survives a reload; the failure left nothing behind.
  await page.reload();
  await expect(page.locator('#chat-content .system-message', { hasText: 'Loaded set' })).toBeVisible();
  await expect(page.locator('#chat-content .user-message')).toHaveCount(1);
  await expect(page.locator('#chat-content .ai-message .ai-message-text')).toHaveText('Echo: [fail-once:t1] fragile. Second sentence here.');
});

test('edit opens a textarea and saving regenerates the reply @upstream', async ({ page, diag }) => {
  await signUpAndOpenChat(page, 'edit');
  await sendAndWaitForReply(page, 'original text');
  await page.locator('#chat-content .user-message .edit-button').last().click();
  const textarea = page.locator('#chat-content .edit-textarea');
  await expect(textarea).toBeVisible();
  await expect(textarea).toHaveValue('original text');
  expect((await textarea.boundingBox()).height).toBeGreaterThan(40);
  await textarea.fill('edited text');
  await page.locator('#chat-content .save-edit').click();
  await expect(page.locator('#chat-content .edit-textarea')).toHaveCount(0);
  await expect(page.locator('#chat-content .user-message .user-message-text').last()).toContainText('edited text');
  await expect(page.locator('#chat-content .ai-message .ai-message-text').last()).toHaveText('Echo: edited text. Second sentence here.');
  expect(apiRequests(diag, '/regenerate', 'POST').length).toBe(1);
});

test('history paging renders older pairs on demand @upstream', async ({ page }) => {
  test.setTimeout(240000);
  await signUpAndOpenChat(page, 'paging');
  const total = 42;
  for (let i = 0; i < total; i++) await sendAndWaitForReply(page, 'turn ' + i);
  await page.reload();
  await expect(page.locator('#chat-content .system-message', { hasText: 'Loaded set' })).toBeVisible();
  await expect(page.locator('#chat-content .user-message')).toHaveCount(40);
  await expect(page.locator('#chat-content .user-message').first()).toContainText('turn 2');
  await expect(page.locator('#load-older-btn')).toHaveText('Load older messages (2 earlier)');
  await page.locator('#load-older-btn').click();
  await expect(page.locator('#chat-content .user-message')).toHaveCount(total);
  await expect(page.locator('#chat-content .user-message').first()).toContainText('turn 0');
  await expect(page.locator('#load-older-bar')).toBeHidden();
});

test('copy button copies a streamed code block @upstream', async ({ page, context, baseURL }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: baseURL });
  await signUpAndOpenChat(page, 'copycode');
  const ai = await sendAndWaitForReply(page, '[code] please');
  await ai.locator('.copy-code-button').click();
  await expect(ai.locator('.copy-code-button')).toHaveClass(/copied/);
  expect((await page.evaluate(() => navigator.clipboard.readText())).trim()).toBe('const answer = 42;');
});
