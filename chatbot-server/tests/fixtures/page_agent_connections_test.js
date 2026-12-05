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

  const checkedAt = 1700000000;
  const stamp = ' · checked ' + new Date(checkedAt * 1000).toLocaleString();
  const health = await renderHealth([
    { id: 'a', name: 'A', base_url: 'https://a.example', username: 'u', revision: 1 },
    { id: 'b', name: 'B', base_url: 'https://b.example', username: 'u', revision: 1, last_check: { status: 'reachable', version: '1.2.3', checked_at: checkedAt } },
    { id: 'c', name: 'C', base_url: 'https://c.example', username: 'u', revision: 1, last_check: { status: 'unreachable', checked_at: checkedAt } },
  ]);
  assert.equal(health[0], 'Not checked', 'absent last_check');
  assert.equal(health[1], 'Reachable (version 1.2.3)' + stamp, 'reachable check');
  assert.equal(health[2], 'Last check failed' + stamp, 'failed check is not shown as never checked');
  console.log('PASS connection health distinguishes failed checks from never checked');
})().then(done).catch(error => { console.error(error); process.exitCode = 1; });

// Renders the connections list for `records` and returns each card's health line.
async function renderHealth(records) {
  const node = () => ({
    textContent: '', value: '', className: '', style: {}, children: [],
    addEventListener() {}, setAttribute() {}, reset() {}, focus() {},
    appendChild(child) { this.children.push(child); },
    replaceChildren() { this.children = []; },
  });
  const byId = {};
  const window = {
    APP_DATA: { agentConnectionsEnabled: true },
    activitySync: { request: async () => ({ ok: true, status: 200, json: async () => records }) },
    CSRF_TOKEN: 'csrf',
  };
  const document = {
    getElementById: id => (byId[id] = byId[id] || node()),
    createElement: () => node(),
  };
  vm.runInNewContext(src, { window, document, confirm: () => true, Date, console }, { filename: modPath });
  for (let i = 0; i < 10; i++) await new Promise(resolve => setImmediate(resolve));
  const cards = byId['connections-list'].children;
  assert.equal(cards.length, records.length, 'one card per connection');
  return cards.map(card => card.children[1].textContent);
}
