'use strict';
// Page-facing helpers of the real static/native-bridge.js: uncaught-error
// reporting to the Android Logger plugin and the native-only Server entry.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const [bridgePath, group] = process.argv.slice(2);
assert(bridgePath && ['errors', 'server-entry'].includes(group),
  'usage: node page_native_bridge_test.js <native-bridge.js> errors|server-entry');
const bridgeSrc = fs.readFileSync(bridgePath, 'utf8');

function loadBridge(capacitor) {
  const listeners = {};
  const ctx = {
    addEventListener(type, fn) { listeners[type] = fn; },
  };
  ctx.window = ctx;
  if (capacitor) ctx.Capacitor = capacitor;
  vm.createContext(ctx);
  vm.runInContext(bridgeSrc, ctx, { filename: bridgePath });
  return { bridge: ctx.NativeBridge, listeners, ctx };
}

function element() {
  const listeners = {};
  return { style: { display: 'none' }, listeners, addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); } };
}

const flush = () => new Promise(resolve => setImmediate(resolve));

const cases = [];
const test = (caseGroup, name, fn) => { if (caseGroup === group) cases.push([name, fn]); };

test('errors', 'uncaught errors and rejections reach the native Logger', async () => {
  const reports = [];
  const { bridge, listeners } = loadBridge({
    nativePromise: (plugin, method, args) => { reports.push([plugin, method, JSON.parse(JSON.stringify(args))]); return Promise.resolve(); },
  });
  bridge.installErrorReporting({ addEventListener: (type, fn) => { listeners[type] = fn; } });
  listeners.error({ message: 'boom', filename: 'https://chat/static/chat.js', lineno: 12 });
  listeners.unhandledrejection({ reason: new Error('lost') });
  listeners.unhandledrejection({ reason: 'plain' });
  assert.deepEqual(reports, [
    ['Logger', 'report', { level: 'ERROR', message: 'window.onerror: boom @https://chat/static/chat.js:12' }],
    ['Logger', 'report', { level: 'ERROR', message: 'unhandledrejection: lost' }],
    ['Logger', 'report', { level: 'ERROR', message: 'unhandledrejection: plain' }],
  ]);
});

test('errors', 'reports are bounded and a failing bridge never throws into the page', async () => {
  const reports = [];
  const { bridge } = loadBridge({
    nativePromise: (plugin, method, args) => { reports.push(args.message.length); return Promise.reject(new Error('no plugin')); },
  });
  bridge.reportClientError('WARN', 'x'.repeat(5000));
  assert.deepEqual(reports, [4000]);
  const throwing = loadBridge({ nativePromise: () => { throw new Error('bridge gone'); } });
  assert.doesNotThrow(() => throwing.bridge.reportClientError('ERROR', 'y'));
  await flush();
});

test('errors', 'browsers without Capacitor report nothing', async () => {
  const { bridge } = loadBridge(null);
  const listeners = {};
  bridge.installErrorReporting({ addEventListener: (type, fn) => { listeners[type] = fn; } });
  assert.doesNotThrow(() => listeners.error({ message: 'boom' }));
  assert.doesNotThrow(() => listeners.unhandledrejection({}));
});

test('server-entry', 'the Server entry is revealed and wired only on the native platform', async () => {
  const card = element();
  const button = element();
  const doc = { getElementById: id => ({ 'native-server-card': card, 'native-server-settings': button })[id] || null };
  const web = loadBridge({ isNativePlatform: () => false });
  assert.equal(web.bridge.revealServerSettingsEntry(doc, 'native-server-card'), false);
  assert.equal(card.style.display, 'none');
  assert.equal(button.listeners.click, undefined);

  let opened = 0;
  const app = loadBridge({
    isNativePlatform: () => true,
    registerPlugin(name) {
      assert.equal(name, 'ServerSettings');
      return { open: () => { opened++; return Promise.reject(new Error('dismissed')); } };
    },
  });
  assert.equal(app.bridge.revealServerSettingsEntry(doc, 'native-server-card'), true);
  assert.equal(card.style.display, '', 'container is shown');
  assert.equal(button.style.display, 'none', 'the button shows through its container');
  button.listeners.click.forEach(fn => fn({}));
  await flush();
  assert.equal(opened, 1, 'click opens the native server settings');

  const lone = element();
  app.bridge.revealServerSettingsEntry({ getElementById: id => (id === 'native-server-settings' ? lone : null) }, 'missing');
  assert.equal(lone.style.display, '', 'without a container the button itself is shown');
});

(async () => {
  const failures = [];
  assert(cases.length > 0, 'no cases in group ' + group);
  for (const [name, fn] of cases) {
    try { await fn(); console.log('PASS ' + name); } catch (error) { failures.push(name + ': ' + (error && error.stack || error)); }
  }
  if (failures.length) {
    console.error('native bridge FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
  }
})();
