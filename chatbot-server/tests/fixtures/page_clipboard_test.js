'use strict';
const done = require('./lib/settle_guard.js')('page_clipboard_test');
// Code-block copy through the real static/clipboard.js in secure and insecure
// contexts.
const assert = require('node:assert/strict');

const modPath = process.argv[2];
assert(modPath, 'usage: node page_clipboard_test.js <static/clipboard.js>');
const { copyText } = require(modPath);

function fakeDocument(execResult) {
  const doc = {
    body: { children: [], appendChild(node) { this.children.push(node); node.parentNode = this; }, removeChild(node) { this.children.splice(this.children.indexOf(node), 1); node.parentNode = null; } },
    copied: [],
    restored: [],
    selection: { rangeCount: 1, getRangeAt: () => 'user-range', removeAllRanges() {}, addRange(range) { doc.restored.push(range); } },
    createElement(tag) {
      assert.equal(tag, 'textarea');
      return { style: {}, attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, focus() {}, select() { doc.selected = this.value; } };
    },
    getSelection() { return doc.selection; },
    execCommand(command) {
      assert.equal(command, 'copy');
      if (execResult instanceof Error) throw execResult;
      doc.copied.push(doc.selected);
      return execResult;
    },
  };
  return doc;
}

const cases = [];
const test = (name, fn) => cases.push([name, fn]);

test('secure contexts write through the async Clipboard API', async () => {
  const written = [];
  const doc = fakeDocument(true);
  await copyText('let x = 1;', { navigator: { clipboard: { writeText: async t => { written.push(t); } } }, document: doc, isSecureContext: true });
  assert.deepEqual(written, ['let x = 1;']);
  assert.deepEqual(doc.copied, []);
});

test('insecure contexts without navigator.clipboard copy through a hidden textarea', async () => {
  const doc = fakeDocument(true);
  await copyText('plain http', { navigator: {}, document: doc, isSecureContext: false });
  assert.deepEqual(doc.copied, ['plain http']);
  assert.deepEqual(doc.body.children, [], 'the helper textarea is removed');
  assert.deepEqual(doc.restored, ['user-range'], 'the user selection is restored');
});

test('a clipboard API on an insecure origin is not trusted', async () => {
  const doc = fakeDocument(true);
  const used = [];
  await copyText('x', { navigator: { clipboard: { writeText: async t => { used.push(t); } } }, document: doc, isSecureContext: false });
  assert.deepEqual(used, []);
  assert.deepEqual(doc.copied, ['x']);
});

test('a synchronously throwing writeText falls back and keeps the original error on failure', async () => {
  const original = new Error('NotAllowedError');
  const ok = fakeDocument(true);
  await copyText('y', { navigator: { clipboard: { writeText: () => { throw original; } } }, document: ok, isSecureContext: true });
  assert.deepEqual(ok.copied, ['y']);
  const failing = fakeDocument(false);
  await assert.rejects(copyText('z', { navigator: { clipboard: { writeText: () => { throw original; } } }, document: failing, isSecureContext: true }), error => error === original);
});

test('a refused copy rejects so the button can show the failure', async () => {
  await assert.rejects(copyText('q', { navigator: {}, document: fakeDocument(false), isSecureContext: false }), /returned false/);
  const thrown = new Error('exec blocked');
  const doc = fakeDocument(thrown);
  await assert.rejects(copyText('q', { navigator: {}, document: doc, isSecureContext: false }), error => error === thrown);
  assert.deepEqual(doc.body.children, [], 'the helper textarea is removed after a throw');
});

(async () => {
  const failures = [];
  for (const [name, fn] of cases) {
    try { await fn(); console.log('PASS ' + name); } catch (error) { failures.push(name + ': ' + (error && error.stack || error)); }
  }
  if (failures.length) {
    console.error('clipboard FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
  }
})().then(done);
