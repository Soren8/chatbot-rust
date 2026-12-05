'use strict';
const done = require('./lib/settle_guard.js')('page_agent_connections_test');
// The real static/agent-connections.js stays inert unless the server enabled
// connections for this account: no DOM wiring and no requests.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const modPath = process.argv[2];
assert(modPath, 'usage: node page_agent_connections_test.js <static/agent-connections.js>');
const src = fs.readFileSync(modPath, 'utf8');

function run(appData) {
  const touched = { dom: 0, requests: 0 };
  const window = {
    activitySync: { request: async () => { touched.requests++; return { ok: true, status: 200, json: async () => [] }; } },
    CSRF_TOKEN: 'csrf',
  };
  if (appData !== undefined) window.APP_DATA = appData;
  const node = () => ({ textContent: '', value: '', style: {}, children: [], addEventListener() {}, replaceChildren() {}, appendChild() {}, setAttribute() {}, reset() {}, focus() {} });
  const document = {
    getElementById: () => { touched.dom++; return node(); },
    createElement: () => { touched.dom++; return node(); },
  };
  vm.runInNewContext(src, { window, document, confirm: () => true, Date, console }, { filename: modPath });
  return touched;
}

(async () => {
  for (const appData of [undefined, {}, { agentConnectionsEnabled: false }, { agentConnectionsEnabled: 'true' }, { agentConnectionsEnabled: 1 }]) {
    const touched = run(appData);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(touched, { dom: 0, requests: 0 }, 'disabled for APP_DATA ' + JSON.stringify(appData));
  }
  const enabled = run({ agentConnectionsEnabled: true });
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(enabled.dom > 0 && enabled.requests > 0, 'enabled accounts wire the panel and load connections');
  console.log('PASS connections client stays inert until explicitly enabled');
})().then(done).catch(error => { console.error(error); process.exitCode = 1; });
