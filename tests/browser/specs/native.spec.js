'use strict';

const { test, expect, CAPACITOR_STUB, ANDROID_UA } = require('../fixtures');

test('Server settings entry stays hidden in a normal browser', async ({ page }) => {
  await page.goto('/');
  await page.locator('#settingsCollapse.show').waitFor({ state: 'attached' });
  await expect(page.locator('#native-server-card')).toBeHidden();
  expect(await page.evaluate(() => typeof window.NativeVoiceTts)).toBe('undefined');
  await page.goto('/login');
  await expect(page.locator('#native-server-settings-wrap')).toBeHidden();
});

test.describe('with a stubbed Capacitor bridge', () => {
  test.use({ userAgent: ANDROID_UA });
  test.beforeEach(async ({ context }) => { await context.addInitScript(CAPACITOR_STUB); });

  test('Server settings entry is revealed and opens the native plugin', async ({ page, diag }) => {
    await page.goto('/');
    await expect(page.locator('#native-server-card')).toBeVisible();
    await page.locator('#native-server-settings').click();
    await expect.poll(() => page.evaluate(() => window.__nativeCalls.filter((c) => c[0] === 'ServerSettings' && c[1] === 'open').length)).toBe(1);
    await page.goto('/login');
    await expect(page.locator('#native-server-settings-wrap')).toBeVisible();
    expect(diag.pageErrors).toEqual([]);
  });

  test('playMessageTts routes to NativeVoiceTts', async ({ page }) => {
    await page.goto('/');
    expect(await page.evaluate(() => window.nativeVoiceTtsAvailable === true && !!window.NativeVoiceTts)).toBe(true);
    await page.evaluate(() => appendAiHistoryMessage(formatAiMessage('Native speech test. Second sentence.')));
    await page.evaluate(() => {
      window.__nativeCalls.length = 0;
      playMessageTts($('#chat-content .ai-message .play-button').last()[0]);
    });
    await expect.poll(() => page.evaluate(() => window.__nativeCalls.some((c) => c[0] === 'NativeVoiceTts' && c[1] === 'beginSession'))).toBe(true);
  });

  test('debug log shows page lines when the app never answers Logger.recent', async ({ page }) => {
    await page.addInitScript(() => {
      const answer = window.Capacitor.nativePromise;
      window.Capacitor.nativePromise = function (plugin, method, args) {
        if (plugin === 'Logger' && (method === 'recent' || method === 'clear')) {
          window.__nativeCalls.push([plugin, method, args || {}]);
          return new Promise(() => {});
        }
        return answer(plugin, method, args);
      };
    });
    await page.goto('/');
    await page.evaluate(() => window.reportVoice('VOICE', 'x-old-apk-line'));
    await page.locator('#debug-log-open').click();
    const log = page.locator('#debug-log-text');
    await expect(log).toContainText(/\d\d:\d\d:\d\d\.\d{3} VOICE voice: x-old-apk-line/);
    expect(await page.evaluate(() => window.__nativeCalls.some((c) => c[0] === 'Logger' && c[1] === 'recent'))).toBe(true);
    await page.locator('#debug-log-clear').click();
    await expect(log).toHaveText('No log lines yet.');
  });

  test('uncaught page errors are reported through Logger.report', async ({ page }) => {
    await page.goto('/');
    await page.evaluate(() => {
      window.__nativeCalls.length = 0;
      setTimeout(() => { throw new Error('browser-suite injected error'); }, 0);
      Promise.reject(new Error('browser-suite injected rejection'));
    });
    const reports = () => page.evaluate(() => window.__nativeCalls
      .filter((c) => c[0] === 'Logger' && c[1] === 'report').map((c) => c[2].message));
    await expect.poll(reports).toEqual(expect.arrayContaining([
      expect.stringContaining('window.onerror: Uncaught Error: browser-suite injected error'),
      expect.stringContaining('unhandledrejection: browser-suite injected rejection'),
    ]));
  });
});
