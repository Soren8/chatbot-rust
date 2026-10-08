'use strict';
const assert = require('node:assert/strict');
const modulePath = process.argv[2];
assert(modulePath, 'usage: node agent_panel_test.js <agent-panel.js> <thread-view.js>');
const Panel = require(modulePath);
const ThreadView = require(process.argv[3]);
function node(tag) {
  return { tagName: tag, children: [], listeners: {}, attributes: {}, hidden: false, value: '',
    get firstChild() { return this.children[0] || null; },
    appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
    removeChild(child) { this.children.splice(this.children.indexOf(child), 1); child.parentNode = null; },
    insertBefore(child, before) { const i = before ? this.children.indexOf(before) : -1; child.parentNode = this; this.children.splice(i < 0 ? this.children.length : i, 0, child); return child; },
    dispatch(name) { (this.listeners[name] || []).forEach(fn => fn({})); },
    addEventListener(name, fn) { (this.listeners[name] || (this.listeners[name] = [])).push(fn); },
    click() { (this.listeners.click || []).forEach(fn => fn({})); },
    setAttribute(name, value) { this.attributes[name] = String(value); },
    getAttribute(name) { return this.attributes[name] || null; }
  };
}
const ids = ['agents-toggle', 'agent-area', 'chat-area', 'agent-thread-list', 'agent-timeline', 'agent-approvals', 'agent-metadata', 'agent-status', 'agent-message', 'agent-send', 'agent-stop', 'agent-new-thread', 'agent-new-thread-form', 'agent-model', 'agent-terminal-button', 'agent-terminal', 'agent-runtime', 'agent-repository'];
const elements = Object.fromEntries(ids.map(id => [id, node('div')]));
elements.modelSelect = { options: [{ value: 'gpt', textContent: 'GPT' }] };
const doc = {
  readyState: 'complete',
  getElementById(id) { return elements[id] || null; },
  createElement: node,
  createTextNode(value) { return { textContent: String(value), parentNode: null }; },
  querySelector() { return null; }
};
const win = { crypto: { randomUUID: () => 'uuid' }, confirm: () => true, WebSocket: function () {}, Terminal: function () {}, FitAddon: {}, WebLinksAddon: {}, location: { protocol: 'https:', host: 'example.test' }, EncKey: { getKeyForRequestSync: () => 'enc' } };
let terminalCreates = 0;
global.ChatTerminalView = { createTerminalView() { return { create(target, id) { terminalCreates++; return Promise.resolve({ terminal_id: id }); } }; } };
let gets = 0, builds = 0;
const storageData = {};
const storage = { getItem(key) { return storageData[key] || null; }, setItem(key, value) { storageData[key] = value; } };
global.ChatThreadState = { reduce: state => state };
let syncOptions = null;
global.ChatThreadSync = { createThreadSync(options) { syncOptions = options; return { close() {}, open() { return {}; } }; } };
const repositoryRenders = [];
global.ChatRepositoryPanel = { createRepositoryPanel(options) {
  assert.equal(options.container, elements['agent-repository']);
  return { render(id, state) { repositoryRenders.push([id, state]); } };
} };
global.ChatThreadRenderer = { createThreadRenderer() { return { render() {} }; } };
global.ChatApprovals = { createApprovals() { return { renderBanner() {} }; } };
global.ChatThreadView = { createThreadView(options) {
  builds++;
  return ThreadView.createThreadView(options);
} };
const fetcher = (url, options) => {
  if (url === '/threads' && options.method === 'GET') { gets++; return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve([{ id: 'thread-7', title: 'Thread' }]) }); }
  return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ thread: { id: 'thread-7' } }) });
};
async function main() {
  const panel = Panel.createAgentPanel({ document: doc, window: win, fetch: fetcher, storage });
  assert.equal(elements['agent-area'].hidden, true);
  elements['agents-toggle'].click();
  assert.equal(panel.state(), true);
  assert.equal(elements['agent-area'].hidden, false);
  assert.equal(elements['chat-area'].hidden, true);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(gets, 1, 'first open loads the thread list exactly once');
  elements['agent-thread-list'].children[0].click();
  await new Promise(resolve => setImmediate(resolve));
  elements['agent-terminal-button'].click();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(terminalCreates, 1, 'terminal button creates a terminal for the selected thread');
  const streamed = { repository: { owner: 'octo' }, pull_requests: [] };
  syncOptions.onState(streamed);
  assert.deepEqual(repositoryRenders[repositoryRenders.length - 1], ['thread-7', streamed], 'thread state renders the repository panel');
  const model = elements['agent-model'];
  assert.equal(model.value, '');
  model.value = 'gpt';
  elements['agent-runtime'].value = 'claude';
  elements['agent-runtime'].dispatch('change');
  assert.equal(model.children[0].value, '', 'harness runtimes offer the harness default model');
  assert.equal(model.value, '');
  elements['agent-runtime'].value = 'native';
  elements['agent-runtime'].dispatch('change');
  assert.deepEqual(model.children.map(option => option.value), ['gpt']);
  assert.equal(model.value, 'gpt');
  const built = builds;
  elements['agents-toggle'].click();
  assert.deepEqual(repositoryRenders[repositoryRenders.length - 1], [null, null], 'closing clears the repository panel');
  elements['agents-toggle'].click();
  assert.equal(builds, built, 'reopening does not rebuild view');
  assert.equal(storageData.agentPanelOpen, 'true');
  const throwingStorage = { getItem() { throw new Error('blocked'); }, setItem() { throw new Error('blocked'); } };
  const other = Panel.createAgentPanel({ document: doc, window: win, fetch: fetcher, storage: throwingStorage });
  assert.doesNotThrow(() => elements['agents-toggle'].click());
  assert.equal(other.state(), true);
  console.log('agent panel: toggle, persistence, lazy build, and storage exceptions passed');
}
main().catch(error => { console.error(error); process.exitCode = 1; });
