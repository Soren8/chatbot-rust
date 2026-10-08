'use strict';
const assert = require('node:assert/strict');
const modulePath = process.argv[2];
assert(modulePath, 'usage: node workspace_panel_test.js <static/workspace-panel.js>');
const Panel = require(modulePath);

function node(tag) {
  return { tagName: tag, children: [], listeners: {}, attributes: {}, value: '', textContent: '',
    get firstChild() { return this.children[0] || null; },
    appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
    removeChild(child) { this.children.splice(this.children.indexOf(child), 1); child.parentNode = null; },
    addEventListener(name, fn) { (this.listeners[name] || (this.listeners[name] = [])).push(fn); },
    click() { (this.listeners.click || []).forEach(fn => fn({})); },
    setAttribute(name, value) { this.attributes[name] = String(value); },
    getAttribute(name) { return this.attributes[name] || null; }
  };
}
const doc = { createElement: node, createTextNode(value) { return { textContent: String(value), children: [] }; } };
function walk(el, out = []) { out.push(el); (el.children || []).forEach(child => walk(child, out)); return out; }
function textOf(el) { return walk(el).filter(n => !n.tagName).map(n => n.textContent).join(''); }
function find(container, predicate) { return walk(container).find(predicate); }
function named(container, tag, content) {
  const found = find(container, n => n.tagName === tag && (content === undefined || textOf(n) === content));
  assert(found, 'missing ' + tag + ' ' + content);
  return found;
}
function inputNamed(container, placeholder) {
  const found = find(container, n => n.placeholder === placeholder);
  assert(found, 'missing input ' + placeholder);
  return found;
}
const tick = () => new Promise(resolve => setImmediate(resolve));
const requests = [], replies = [];
function fetcher(url, options) {
  requests.push({ url, method: options.method, headers: options.headers, body: options.body ? JSON.parse(options.body) : undefined });
  const reply = replies.shift() || { status: 200, body: {} };
  return Promise.resolve({ ok: reply.status < 400, status: reply.status, json: () => Promise.resolve(reply.body) });
}
const workspaces = [
  { id: 'ws-1', revision: 3, name: 'Private work', privacy: 'private', created_at_ms: 1 },
  { id: 'ws-2', revision: 7, name: 'Shared work', privacy: 'standard', created_at_ms: 2 }
];
async function main() {
  const container = node('div'), picker = node('select');
  let promptAnswer = 'Private work';
  const panel = Panel.createWorkspacePanel({ document: doc, fetch: fetcher, container, picker,
    idempotencyKey: () => 'idem', csrfToken: () => 'csrf', encKey: () => 'enc', prompt: () => promptAnswer });
  replies.push({ status: 200, body: { workspaces } });
  await panel.load();
  assert.deepEqual(requests[0].url, '/workspaces');
  assert.equal(requests[0].headers['X-Enc-Key'], 'enc');
  assert.match(textOf(container), /Private work · private/);
  assert.match(textOf(container), /Shared work · standard/);
  assert.deepEqual(picker.children.map(option => option.value), ['', 'ws-1', 'ws-2']);
  assert.equal(textOf(picker.children[0]), 'No workspace');
  assert.equal(picker.children[1].getAttribute('data-privacy'), 'private');
  assert.equal(picker.children[2].getAttribute('data-privacy'), 'standard');
  assert.equal(panel.selected(), null);
  let changed = null;
  panel.onChange(workspace => { changed = workspace; });
  picker.value = 'ws-2';
  picker.listeners.change.forEach(fn => fn({}));
  assert.equal(panel.selected().privacy, 'standard');
  assert.equal(changed.id, 'ws-2');

  inputNamed(container, 'Workspace name').value = ' New space ';
  const privacy = named(container, 'select');
  assert.deepEqual(privacy.children.map(option => option.value), ['private', 'standard', 'non_private']);
  privacy.value = 'standard';
  replies.push({ status: 201, body: { workspace: { id: 'ws-3', revision: 1, name: 'New space', privacy: 'standard', created_at_ms: 3 } } });
  replies.push({ status: 200, body: { workspaces: [...workspaces, { id: 'ws-3', revision: 1, name: 'New space', privacy: 'standard', created_at_ms: 3 }] } });
  named(container, 'button', 'Create workspace').click();
  await tick(); await tick();
  assert.equal(requests[1].url, '/workspaces');
  assert.deepEqual(requests[1].body, { name: 'New space', privacy: 'standard' });
  assert.equal(requests[1].headers['X-CSRF-Token'], 'csrf');
  assert.equal(requests[1].headers['Idempotency-Key'], 'idem');
  assert.equal(requests[2].method, 'GET');
  assert.equal(picker.children.length, 4);

  inputNamed(container, 'Workspace name').value = 'Limit';
  replies.push({ status: 409, body: { error: 'workspace_limit' } });
  named(container, 'button', 'Create workspace').click();
  await tick();
  assert.match(textOf(container), /workspace limit/i);

  promptAnswer = null;
  const beforeCancel = requests.length;
  named(container, 'button', 'Delete').click();
  await tick();
  assert.equal(requests.length, beforeCancel, 'cancelled prompt skips delete');

  promptAnswer = 'Private work';
  replies.push({ status: 204, body: {} });
  replies.push({ status: 200, body: { workspaces: [workspaces[1]] } });
  named(container, 'button', 'Delete').click();
  await tick(); await tick();
  const deletion = requests[requests.length - 2];
  assert.equal(deletion.method, 'DELETE');
  assert.equal(deletion.url, '/workspaces/ws-1');
  assert.deepEqual(deletion.body, { expected_revision: 3, confirm_name: 'Private work' });
  assert.equal(deletion.headers['X-CSRF-Token'], 'csrf');
  console.log('workspace panel: list, picker, create, errors and delete passed');
}
main().catch(error => { console.error(error); process.exitCode = 1; });
