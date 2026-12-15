'use strict';

// TTS goes through the server's /tts and /tts_stream to the mock /audio/speech.

const {
  test, expect, signUpAndOpenChat, apiRequests, mockRequests, mockReset, sendAndWaitForReply,
} = require('../fixtures');

test.beforeEach(async () => { await mockReset(); });

function speechRequests() {
  return mockRequests().then((all) => all.filter((r) => r.path.endsWith('/audio/speech')));
}

test('clicking a sentence speaks from that sentence through /tts @upstream', async ({ page, diag }) => {
  await signUpAndOpenChat(page, 'speak');
  const ai = await sendAndWaitForReply(page, 'speak me');
  const text = ai.locator('.ai-message-text');
  await expect(text).toHaveText('Echo: speak me. Second sentence here.');
  // Click inside "Second sentence here."
  const box = await text.boundingBox();
  const offset = await text.evaluate((el) => {
    const range = document.createRange();
    const node = el.querySelector('p') ? el.querySelector('p').firstChild : el.firstChild;
    const at = node.textContent.indexOf('Second') + 2;
    range.setStart(node, at);
    range.setEnd(node, at + 1);
    const r = range.getBoundingClientRect();
    return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
  });
  expect(offset.x).toBeGreaterThan(box.x);
  await page.mouse.click(offset.x, offset.y);

  await expect.poll(() => apiRequests(diag, '/tts', 'POST').length).toBeGreaterThan(0);
  const first = JSON.parse(apiRequests(diag, '/tts', 'POST')[0].body);
  expect(first.text).toBe('Second sentence here.');
  await expect.poll(() => diag.requests.filter((r) => r.path.startsWith('/tts_stream/')).length).toBeGreaterThan(0);
  await expect.poll(async () => (await speechRequests()).length).toBeGreaterThan(0);
  await expect(ai.locator('.play-button')).toHaveClass(/playing/);
  expect(diag.pageErrors).toEqual([]);
});

test('voice-mode Stop halts TTS playback @upstream', async ({ page, diag }) => {
  await signUpAndOpenChat(page, 'voicestop');
  const voiceBtn = page.locator('#voice-mode-btn');
  await expect(voiceBtn).toBeVisible();
  await expect(voiceBtn).toBeEnabled();
  await voiceBtn.click();
  await expect.poll(() => page.evaluate(() => window.voiceModeActive === true)).toBe(true);

  // Voice mode auto-plays the reply.
  await page.locator('#user-input').fill('talk to me. And keep talking for a while.');
  await page.locator('#send-button').click();
  await expect.poll(() => apiRequests(diag, '/tts', 'POST').length, { timeout: 30000 }).toBeGreaterThan(0);
  const ai = page.locator('#chat-content .ai-message').last();
  await expect(ai.locator('.play-button')).toHaveClass(/playing/);
  // While voice TTS speaks, the send button is the Stop control.
  await expect(page.locator('#send-button')).toHaveText('Stop');

  await page.locator('#send-button').click();
  await expect(page.locator('#send-button')).toHaveText('Send');
  await expect(ai.locator('.play-button')).not.toHaveClass(/playing/);
  await expect(page.locator('#chat-content .tts-is-playing')).toHaveCount(0);
  const ttsAfterStop = apiRequests(diag, '/tts', 'POST').length;
  await page.waitForTimeout(4000);
  expect(apiRequests(diag, '/tts', 'POST').length).toBe(ttsAfterStop);
  expect(await page.evaluate(() => {
    const audios = Array.from(document.querySelectorAll('audio'));
    return audios.every((a) => a.paused);
  })).toBe(true);
});
