'use strict';
const assert = require('node:assert/strict');
const modulePath = process.argv[2];
assert(modulePath, 'usage: bun approvals_test.js <absolute static/approvals.js>');
const Approvals = require(modulePath);
function makeNode(tag) {
  return { tagName: tag, nodeType: 1, children: [], attributes: {}, className: '', _text: '', disabled: false,
    get firstChild() { return this.children[0] || null; },
    get textContent() { return this._text + this.children.map(child => child.textContent).join(''); },
    set textContent(value) { this._text = String(value); this.children.forEach(child => { child.parentNode = null; }); this.children = []; },
    appendChild(child) { if (child.parentNode) child.parentNode.removeChild(child); child.parentNode = this; this.children.push(child); return child; },
    removeChild(child) { const index = this.children.indexOf(child); if (index < 0) throw new Error('not a child'); this.children.splice(index, 1); child.parentNode = null; return child; },
    setAttribute(key, value) { this.attributes[key] = String(value); },
    addEventListener(key, callback) { this[key] = callback; },
    click() { if (!this.disabled && this.click) this.click(); }
  };
}
const doc = { createElement: makeNode, createTextNode(text) { const value = String(text); return { nodeType: 3, data: value, get textContent() { return this.data; }, get text() { return this.data; }, parentNode: null }; }, querySelector() { return null; } };
function all(node, predicate, out) { out = out || []; if (predicate(node)) out.push(node); (node.children || []).forEach(child => all(child, predicate, out)); return out; }
function txt(node) { return node.nodeType === 3 ? node.text : (node.children || []).map(txt).join(''); }
function run(name, fn) { try { fn(); } catch (error) { console.error(name + ': ' + error.message); process.exitCode = 1; } }

run('renders safe approval details and supported actions', () => {
  const root = makeNode('main');
  const ui = Approvals.createApprovals({ document: doc, fetch: () => Promise.resolve({ ok: true }), idempotencyKey: () => 'key' });
  ui.renderBanner(root, 'thread/one', { pending: { a: { id: 'a', kind: { type: 'exec', argv: ['echo', '<img>'], cwd: '/work', reason: '<script>' } } } });
  assert(txt(root).includes('<script>'));
  assert.equal(all(root, item => item.tagName === 'img').length, 0);
  assert.equal(all(root, item => item.tagName === 'button').length, 4);
  assert.equal(all(root, item => typeof item.innerHTML === 'string').length, 0);
});
run('renders tool approvals with their arguments and actions', () => {
  const root = makeNode('main');
  const ui = Approvals.createApprovals({ document: doc, fetch: () => Promise.resolve({ ok: true }), idempotencyKey: () => 'key' });
  ui.renderBanner(root, 'thread-1', { pending: { a: { id: 'a', kind: { type: 'mcp_tool', server: 'docs', tool: 'fetch', args: { url: 'https://example.com' } } } } });
  assert(txt(root).includes('docs · fetch'));
  assert(txt(root).includes('https://example.com'));
  assert.deepEqual(all(root, item => item.tagName === 'button').map(txt), ['Approve', 'Approve for session', 'Deny']);
});
run('renders inbox oldest first and displays per-thread pending counts', () => {
  const root = makeNode('main');
  const ui = Approvals.createApprovals({ document: doc });
  ui.renderInbox(root, [
    { id: 'newer', title: 'New', created_at_ms: 20, pending: { a: {}, b: {} } },
    { id: 'older', title: 'Old', created_at_ms: 10, pending: { c: {} } }
  ]);
  assert.equal(root.children[0].attributes['data-thread-id'], 'older');
  assert(txt(root.children[0]).includes('1 pending'));
  assert(txt(root.children[1]).includes('2 pending'));
});
run('posts decision with idempotency and same-origin credentials', async () => {
  const root = makeNode('main'); let call;
  const ui = Approvals.createApprovals({ document: doc, fetch: (url, options) => { call = { url, options }; return Promise.resolve({ ok: true }); }, idempotencyKey: () => 'once' });
  ui.renderBanner(root, 'thread-1', { pending: { a: { id: 'request/1', kind: { type: 'patch', changes: [] } } } });
  all(root, item => item.tagName === 'button')[0].click();
  await Promise.resolve(); await Promise.resolve();
  assert.equal(call.url, '/threads/thread-1/approvals/request%2F1');
  assert.equal(call.options.credentials, 'same-origin');
  assert.equal(call.options.headers['Idempotency-Key'], 'once');
  assert.equal(JSON.parse(call.options.body).decision, 'approved');
});
if (!process.exitCode) console.error('approvals: rendering, inbox, and decision scenarios passed');
