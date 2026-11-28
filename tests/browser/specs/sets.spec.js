'use strict';

const { test, expect, signUpAndOpenChat, apiRequests, sendAndWaitForReply } = require('../fixtures');

async function setNames(page) {
  return page.locator('#set-selector option').allTextContents();
}

test('create, rename and delete a set refresh the list without errors', async ({ page, diag }) => {
  await signUpAndOpenChat(page, 'sets');

  await page.locator('#new-set').click();
  // "Created new set" is wiped when the new set's history replaces the chat.
  await expect(page.locator('#chat-content .system-message', { hasText: /Loaded set: New Chat/ })).toBeVisible();
  const created = await page.locator('#set-selector option:checked').textContent();
  expect(created).toMatch(/^New Chat/);

  diag.dialogAnswer = 'Renamed Browser Set';
  await page.locator('#rename-set').click();
  await expect(page.locator('#chat-content .system-message', { hasText: 'Renamed set to: Renamed Browser Set' })).toBeVisible();
  await expect.poll(() => setNames(page)).toContain('Renamed Browser Set');
  expect(await setNames(page)).not.toContain(created);
  await expect(page.locator('#set-selector option:checked')).toHaveText('Renamed Browser Set');

  // The "Deleted set" notice is replaced within milliseconds by the reload of
  // the remaining set, so assert the settled outcome instead.
  await page.locator('#delete-set').click();
  await expect.poll(() => setNames(page)).not.toContain('Renamed Browser Set');
  await expect(page.locator('#chat-content .system-message', { hasText: 'Loaded set: default' })).toBeVisible();

  await expect(page.locator('#chat-content .error-message')).toHaveCount(0);
  expect(diag.pageErrors).toEqual([]);
  expect(apiRequests(diag, '/rename_set', 'POST').length).toBeGreaterThan(0);
  expect(apiRequests(diag, '/delete_set', 'POST').length).toBeGreaterThan(0);
});

test('fork from a message creates a new set holding the conversation @upstream', async ({ page, diag }) => {
  await signUpAndOpenChat(page, 'fork');
  await sendAndWaitForReply(page, 'fork source message');
  const before = await setNames(page);
  await page.locator('#chat-content .user-message .branch-button').last().click();
  await expect.poll(() => apiRequests(diag, '/fork_set', 'POST').length).toBe(1);
  await expect(page.locator('#chat-content .system-message', { hasText: 'Branched to' })).toBeVisible();
  await expect.poll(async () => (await setNames(page)).length).toBe(before.length + 1);
  const fork = await page.locator('#set-selector option:checked').textContent();
  expect(before).not.toContain(fork);
  await expect(page.locator('#chat-content .system-message', { hasText: 'Loaded set: ' + fork })).toBeVisible();
  await expect(page.locator('#chat-content .user-message', { hasText: 'fork source message' })).toBeVisible();
  await expect(page.locator('#chat-content .error-message')).toHaveCount(0);
  expect(diag.pageErrors).toEqual([]);
});
