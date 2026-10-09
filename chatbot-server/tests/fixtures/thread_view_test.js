'use strict';
const assert = require('node:assert/strict');
const modulePath = process.argv[2];
assert(modulePath, 'usage: bun thread_view_test.js <absolute static/thread-view.js>');
const View = require(modulePath);
function makeNode(tag) {
  return { tagName: tag, nodeType: 1, children: [], attributes: {}, listeners: {}, className: '', value: '', disabled: false,
    get firstChild() { return this.children[0] || null; },
    get textContent() { return this._text || '' + this.children.map(child => child.textContent).join(''); },
    set textContent(value) { this._text = String(value); this.children = []; },
    appendChild(child) { if (child.parentNode) child.parentNode.removeChild(child); child.parentNode = this; this.children.push(child); return child; },
    removeChild(child) { const i = this.children.indexOf(child); this.children.splice(i, 1); child.parentNode = null; return child; },
    addEventListener(name, fn) { this.listeners[name] = fn; }, setAttribute(name, value) { this.attributes[name] = String(value); },
    removeAttribute(name) { delete this.attributes[name]; }, getAttribute(name) { return this.attributes[name] || null; }, click() { if (this.listeners.click) this.listeners.click({}); }
  };
}
const doc = { createElement: makeNode, createTextNode(value) { return { nodeType: 3, data: String(value), get textContent() { return this.data; }, parentNode: null }; } };
function all(node, predicate, out = []) { if (predicate(node)) out.push(node); (node.children || []).forEach(child => all(child, predicate, out)); return out; }
const tick = () => new Promise(resolve => setImmediate(resolve));
async function main() {
  const tree = View.buildThreadTree([
    { id: 'child', parent_thread_id: 'parent', agent_path: '/root/research', status: 'running' },
    { id: 'parent', status: 'idle' },
    { id: 'grandchild', parent_thread_id: 'child', agent_path: '/root/research/check', status: 'completed' }
  ]);
  assert.deepEqual(tree.map(entry => entry.thread.id), ['parent'], 'children are not top-level threads');
  assert.equal(tree[0].children[0].thread.agent_path, '/root/research');
  assert.equal(tree[0].children[0].children[0].thread.id, 'grandchild');
  assert.equal(View.isReadOnlyThread({ parent_thread_id: 'parent' }), true);
  assert.equal(View.isReadOnlyThread({ parent_thread_id: null }), false);
  const childComposer = makeNode('textarea'), childSend = makeNode('button'), childStop = makeNode('button');
  childComposer.parentNode = makeNode('div');
  const childView = View.createThreadView({ document: doc, composer: childComposer, composerContainer: childComposer.parentNode, sendButton: childSend, stopButton: childStop,
    fetch: url => Promise.resolve({ ok: true, json: () => Promise.resolve(url === '/threads' ? [] : { thread: { id: 'child', parent_thread_id: 'parent' } }) }) });
  childView.open('child', { status: 'idle', turns: [], items: {}, pending: {} });
  await tick(); await tick();
  childComposer.value = 'must not send';
  assert.equal(await childView.send('StartOrSteer'), false);
  assert.equal(childComposer.parentNode.hidden, true, 'child composer is hidden');
  assert.equal(childSend.hidden, true, 'child send control is hidden');
  assert.equal(childStop.hidden, true, 'child stop control is hidden');
  const status = makeNode('p'), composer = makeNode('textarea');
  let call, confirms = 0;
  const ui = View.createThreadView({ document: doc, fetch: (url, options) => {
    call = { url, options };
    if (options.method === 'GET' && url === '/threads') return Promise.resolve({ ok: true, json: () => Promise.resolve([]) });
    return Promise.resolve({ ok: true, status: 202, json: () => Promise.resolve({ queued: url.endsWith('/turns') && JSON.parse(options.body).mode === 'StartOrQueue' }) });
  }, idempotencyKey: () => 'key', status, composer, confirm: () => { confirms++; return false; } });
  ui.open('thread-1', { status: 'idle', turns: [], items: {}, pending: {} });
  await tick(); await tick();
  composer.value = 'hello';
  await ui.send('StartOrQueue');
  assert.equal(call.url, '/threads/thread-1/turns');
  assert.equal(JSON.parse(call.options.body).input[0].text, 'hello');
  assert.equal(call.options.credentials, 'same-origin');
  assert.equal(call.options.headers['Idempotency-Key'], 'key');
  ui.state({ status: 'running', turns: [{ id: 'turn 1' }], items: {}, pending: {} });
  composer.value = 'steer';
  await ui.send('StartOrSteer');
  assert.equal(call.url, '/threads/thread-1/turns/turn%201/steer');
  assert.equal(JSON.parse(call.options.body).input[0].text, 'steer');
  composer.value = 'queue';
  await ui.send('StartOrQueue');
  assert.equal(JSON.parse(call.options.body).mode, 'StartOrQueue');
  await ui.stop();
  assert.equal(call.url, '/threads/thread-1/turns/turn%201/interrupt');
  ui.state({ status: 'idle', turns: [{ id: 'turn 2', summary: { status: 'in_progress' } }], items: {}, pending: {} });
  composer.value = 'steer by turn status';
  await ui.send('StartOrSteer');
  assert.equal(call.url, '/threads/thread-1/turns/turn%202/steer');
  composer.value = '/compact';
  await ui.send('StartOrSteer');
  assert.equal(call.url, '/threads/thread-1/compact');
  assert.equal(await ui.createThread({ preset: 'Full access' }), false);
  assert.equal(confirms, 1);
  let bad = true;
  const errorStatus = makeNode('p'), errorComposer = makeNode('textarea');
  const failing = View.createThreadView({ document: doc, fetch: (url, options) => url === '/threads' ? Promise.resolve({ ok: true, json: () => Promise.resolve([]) }) : Promise.resolve({ ok: false, status: 403, json: () => Promise.resolve({ error: 'denied' }) }), status: errorStatus, composer: errorComposer, idempotencyKey: () => 'key' });
  failing.open('denied', { status: 'idle', turns: [], items: {}, pending: {} });
  await tick(); await tick();
  errorComposer.value = 'rejected message';
  await failing.send('StartOrSteer');
  assert.equal(errorStatus.textContent, 'denied');
  const syncCalls = [];
  let syncCallbacks = null;
  const syncStatus = makeNode('p');
  const synced = View.createThreadView({ document: doc, status: syncStatus, idempotencyKey: () => 'key',
    fetch: () => Promise.resolve({ ok: true, json: () => Promise.resolve([]) }),
    createSync(callbacks) {
      syncCallbacks = callbacks;
      return { open(id, initial) { syncCalls.push('open ' + id); return initial || { status: 'idle' }; }, close() { syncCalls.push('close'); } };
    } });
  synced.open('live');
  assert.deepEqual(syncCalls, ['open live'], 'createSync alone streams the opened thread');
  syncCallbacks.onState({ status: 'running', turns: [], items: {}, pending: {} });
  assert.equal(syncStatus.textContent, 'running');
  synced.open('next');
  assert.deepEqual(syncCalls, ['open live', 'close', 'open next']);
  synced.close();
  assert.equal(syncCalls[syncCalls.length - 1], 'close');
  const creates = [];
  const creating = View.createThreadView({ document: doc, idempotencyKey: () => 'key',
    fetch: (url, options) => {
      creates.push({ url, options });
      return Promise.resolve({ ok: true, status: 202, json: () => Promise.resolve({ thread: { id: 'workspace-thread' } }) });
    } });
  await creating.createThread({ workspace_id: 'ws-1', privacy: 'standard' });
  const post = creates.find(request => request.options.method === 'POST');
  assert.equal(post.url, '/threads');
  assert.deepEqual(JSON.parse(post.options.body), { runtime: 'native', privacy: 'standard', custody: 'attended', settings: { model: '' }, workspace_id: 'ws-1' });
  console.error('thread view: send, steer, queue, stop, compact, confirmation, sync, workspace creation, and error scenarios passed');
}
main().catch(error => { console.error(error); process.exitCode = 1; });
