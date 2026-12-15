'use strict';
const done = require('./lib/settle_guard.js')('page_native_bridge_test');
// Page-facing helpers of the real static/native-bridge.js: uncaught-error
// reporting to the Android Logger plugin and the native-only Server entry.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const [bridgePath, group] = process.argv.slice(2);
assert(bridgePath && ['errors', 'server-entry', 'client-log'].includes(group),
  'usage: node page_native_bridge_test.js <native-bridge.js> errors|server-entry|client-log');
const bridgeSrc = fs.readFileSync(bridgePath, 'utf8');

function loadBridge(capacitor) {
  const listeners = {};
  const ctx = {
    addEventListener(type, fn) { listeners[type] = fn; },
    setTimeout(fn) { setImmediate(fn); },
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

const plain = value => JSON.parse(JSON.stringify(value));

test('client-log', 'browsers keep the last 300 reported lines, oldest first, as a copy', async () => {
  const { bridge } = loadBridge(null);
  for (let i = 0; i < 305; i++) bridge.reportClientError('VOICE', 'line ' + i);
  bridge.reportClientError('ERROR', 'z'.repeat(5000));
  const lines = await bridge.recentClientLog();
  assert.equal(lines.length, 300);
  assert.equal(lines[0].message, 'line 6');
  assert.equal(lines[298].message, 'line 304');
  assert.deepEqual([lines[299].level, lines[299].message.length], ['ERROR', 4000]);
  assert.equal(typeof lines[0].t, 'number');
  lines.length = 0;
  assert.equal((await bridge.recentClientLog()).length, 300, 'callers get a copy');
  await bridge.clearClientLog();
  assert.deepEqual(plain(await bridge.recentClientLog()), []);
});

test('client-log', 'the native app reads and clears the native buffer without merging the JS copy', async () => {
  const calls = [];
  const nativeLines = [{ t: 1, level: 'VOICE', message: 'native' }];
  const { bridge } = loadBridge({
    isNativePlatform: () => true,
    nativePromise: () => Promise.resolve(),
    registerPlugin(name) {
      assert.equal(name, 'Logger');
      return {
        recent: () => { calls.push('recent'); return Promise.resolve({ lines: nativeLines }); },
        clear: () => { calls.push('clear'); return Promise.resolve(); },
      };
    },
  });
  bridge.reportClientError('VOICE', 'js');
  assert.deepEqual(plain(await bridge.recentClientLog()), nativeLines);
  await bridge.clearClientLog();
  assert.deepEqual(calls, ['recent', 'clear']);
});

test('client-log', 'an older APK without Logger.recent falls back to the JS buffer', async () => {
  for (const plugin of [
    { recent: () => Promise.reject(new Error('not implemented')), clear: () => Promise.reject(new Error('not implemented')) },
    { recent: () => { throw new Error('gone'); } },
    { recent: () => Promise.resolve({}) },
  ]) {
    const { bridge } = loadBridge({
      isNativePlatform: () => true,
      nativePromise: () => Promise.resolve(),
      registerPlugin: () => plugin,
    });
    bridge.reportClientError('VOICE', 'voice: js only');
    const lines = await bridge.recentClientLog();
    assert.deepEqual(plain(lines).map(l => [l.level, l.message]), [['VOICE', 'voice: js only']]);
    await bridge.clearClientLog();
  }
});

test('client-log', 'a native read that never answers or comes back empty shows the JS buffer', async () => {
  for (const capacitor of [
    { registerPlugin: () => ({ recent: () => new Promise(() => {}) }) },
    { nativePromise: (plugin, method) => (method === 'recent' ? new Promise(() => {}) : Promise.resolve()) },
    { registerPlugin: () => ({ recent: () => Promise.resolve({ lines: [] }) }) },
  ]) {
    const { bridge } = loadBridge(Object.assign({
      isNativePlatform: () => true,
      nativePromise: () => Promise.resolve(),
    }, capacitor));
    bridge.reportClientError('VOICE', 'voice: js only');
    const lines = await bridge.recentClientLog();
    assert.deepEqual(plain(lines).map(l => [l.level, l.message]), [['VOICE', 'voice: js only']]);
  }
});

test('client-log', 'lines format as local HH:MM:SS.mmm LEVEL message', async () => {
  const { bridge } = loadBridge(null);
  const t1 = new Date(2026, 0, 2, 9, 5, 7, 42).getTime();
  const t2 = new Date(2026, 0, 2, 23, 59, 59, 999).getTime();
  assert.equal(bridge.formatClientLog([
    { t: t1, level: 'VOICE', message: 'voice: a' },
    { t: t2, level: 'VOICE-ERROR', message: 'b' },
  ]), '09:05:07.042 VOICE voice: a\n23:59:59.999 VOICE-ERROR b');
  assert.equal(bridge.formatClientLog([]), '');
});

(async () => {
  const failures = [];
  assert(cases.length > 0, 'no cases in group ' + group);
  let running = null;
  process.on('exit', () => {
    if (running === null) return;
    console.error('native bridge FAILED:\n' + running + ': never finished');
    process.exitCode = 1;
  });
  for (const [name, fn] of cases) {
    running = name;
    try { await fn(); console.log('PASS ' + name); } catch (error) { failures.push(name + ': ' + (error && error.stack || error)); }
  }
  running = null;
  if (failures.length) {
    console.error('native bridge FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
  }
})().then(done);
