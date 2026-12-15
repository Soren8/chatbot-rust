'use strict';

const path = require('path');
const { defineConfig } = require('@playwright/test');

const chromiumPath = process.env.PLAYWRIGHT_CHROMIUM_PATH || undefined;

module.exports = defineConfig({
  testDir: path.join(__dirname, 'specs'),
  outputDir: path.join(__dirname, '..', '..', 'temp', 'browser-test-results'),
  globalSetup: require.resolve('./global-setup'),
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: 90000,
  expect: { timeout: 15000 },
  reporter: [['list']],
  use: {
    viewport: { width: 1440, height: 900 },
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    launchOptions: {
      executablePath: chromiumPath,
      args: [
        '--autoplay-policy=no-user-gesture-required',
        '--use-fake-ui-for-media-stream',
        '--use-fake-device-for-media-stream',
      ].concat(process.env.CHATBOT_BASE_URL
        ? ['--unsafely-treat-insecure-origin-as-secure=' + process.env.CHATBOT_BASE_URL.replace(/\/$/, '')]
        : []),
    },
  },
});
