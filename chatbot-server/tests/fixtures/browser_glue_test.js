'use strict';
const done = require('./lib/settle_guard.js')('browser_glue_test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

function load(path, globals) {
  const context = vm.createContext(globals);
  vm.runInContext(fs.readFileSync(path, 'utf8'), context, { filename: path });
  return context;
}

function testTrustedTypes(path) {
  const calls = [];
  const context = load(path, {
    window: {},
    trustedTypes: { createPolicy(name, rules) { calls.push(name); return rules; } }
  });
  assert.deepEqual(calls, ['default', 'chatbot']);
  assert.equal(context.window.__chatbotTt.createHTML('<b>input</b>'), '<b>input</b>');
  const withoutTrustedTypes = load(path, { window: {} });
  assert.equal(withoutTrustedTypes.window.__chatbotTt, undefined);
  console.log('PASS tt.js policy creation and absent Trusted Types');
}

async function testNativeBridge(path) {
  const context = load(path, { window: {} });
  const bridge = context.window.NativeBridge;
  assert.equal(bridge.isNativePlatform(), false);
  await assert.rejects(bridge.callNativePlugin('Example', 'run', {}), /Not a native platform/);
  context.window.Capacitor = { isNativePlatform: () => false };
  assert.equal(bridge.isNativePlatform(), false);
  await assert.rejects(bridge.callNativePlugin('Example', 'run', {}), /Not a native platform/);

  let lookups = 0;
  const calls = [];
  const plugin = { run: (...args) => { calls.push(args); return Promise.resolve('ok'); },
    fail: () => Promise.reject(new Error('plugin failed')) };
  context.window.Capacitor = { isNativePlatform: () => true, registerPlugin(name) { lookups++; assert.equal(name, 'Example'); return plugin; } };
  assert.equal(await bridge.callNativePlugin('Example', 'run', { value: 7 }), 'ok');
  assert.equal(await bridge.callNativePlugin('Example', 'run', { value: 8 }), 'ok');
  assert.equal(lookups, 1);
  assert.deepEqual(calls, [[{ value: 7 }], [{ value: 8 }]]);
  await assert.rejects(bridge.callNativePlugin('Example', 'fail', {}), /plugin failed/);
  let opened = 0;
  context.window.Capacitor.registerPlugin = name => {
    lookups++;
    assert.equal(name, 'ServerSettings');
    return { open: () => { opened++; return Promise.resolve('opened'); } };
  };
  assert.equal(await bridge.openServerSettings(), 'opened');
  assert.equal(opened, 1);
  console.log('PASS native-bridge.js detection, fallback, caching, forwarding and settings');
}

(async () => {
  testTrustedTypes(process.argv[2]);
  await testNativeBridge(process.argv[3]);
})().then(done).catch(error => { console.error(error); process.exitCode = 1; });
