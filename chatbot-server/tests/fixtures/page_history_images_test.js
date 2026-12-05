'use strict';
const done = require('./lib/settle_guard.js')('page_history_images_test');
// Chat image sinks through the real static/history-images.js, wired the way
// the page wires it: requests go through the real activity-sync retry owner
// and sources are sanitized by the real chat renderer.
const assert = require('node:assert/strict');

const [imagesPath, syncPath, rendererPath] = process.argv.slice(2);
assert(imagesPath && syncPath && rendererPath,
  'usage: node page_history_images_test.js <history-images.js> <activity-sync.js> <chat-renderer.js>');
const Images = require(imagesPath);
const Sync = require(syncPath);
const Renderer = require(rendererPath);

const flush = async () => { for (let i = 0; i < 40; i++) await new Promise(resolve => setImmediate(resolve)); };

function image(attrs) {
  const node = {
    isConnected: true, attrs: Object.assign({}, attrs), srcWrites: [],
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; },
    setAttribute(k, v) { if (k === 'src') this.srcWrites.push(v); this.attrs[k] = v; },
    removeAttribute(k) { delete this.attrs[k]; },
  };
  return node;
}

function page(fetchImpl) {
  const requested = [];
  const revoked = [];
  let gen = 1;
  let blobs = 0;
  const sync = Sync.createActivitySync({
    fetch: async (url, init) => { requested.push(url); return fetchImpl(url, init); },
    rng: () => 0.5, sleep: async () => {}, clock: () => 0,
    setTimeout: () => ({}), clearTimeout: () => {},
    refreshSession: async () => true, refreshCsrfInit: init => init,
    onState() {}, onEvent() {}, reconcile: async () => {},
  });
  const renderer = Renderer.createChatRenderer({
    document: {}, getMarked: () => undefined, getHljs: () => undefined,
    createTrustedHtml: html => html, isMarkdownEnabled: () => true,
    getLocation: () => ({ href: 'https://chat.example/', origin: 'https://chat.example' }),
    getStreamDecoder: () => null,
  });
  const loader = Images.createHistoryImageLoader({
    request: url => sync.request(url),
    currentGen: () => gen,
    isLiveGen: g => g === gen,
    dataImageObjectUrl: src => renderer.dataImageObjectUrl(src),
    sanitizeSrc: src => renderer.sanitizeLightboxSrc(src),
    createObjectURL: () => 'blob:history-' + (++blobs),
    revokeObjectURL: url => revoked.push(url),
  });
  return { loader, requested, revoked, switchSet: () => { gen += 1; } };
}

const ok = () => ({ ok: true, status: 200, blob: async () => ({ size: 3 }) });

const cases = [];
const test = (name, fn) => cases.push([name, fn]);

test('a history image fetch that fails once is retried and rendered as a blob URL', async () => {
  let attempts = 0;
  const p = page(async () => { if (++attempts === 1) throw new TypeError('offline'); return ok(); });
  const img = image();
  p.loader.load(img, '/history_image/s/1/0/0');
  await flush();
  assert.equal(attempts, 2);
  assert.deepEqual(img.srcWrites, ['blob:history-1']);
  img.onload();
  assert.deepEqual(p.revoked, ['blob:history-1'], 'object URL is released once loaded');
  assert.equal(p.loader.sourceOf(img), '/history_image/s/1/0/0', 'the lightbox reads the recorded source');
});

test('a set switch while the image loads drops the stale result', async () => {
  let release;
  const p = page(() => new Promise(resolve => { release = () => resolve(ok()); }));
  const img = image();
  p.loader.load(img, '/history_image/s/1/0/0');
  await flush();
  p.switchSet();
  release();
  await flush();
  assert.deepEqual(img.srcWrites, []);
});

test('detached images and missing images are not rendered', async () => {
  const p = page(async url => (url.endsWith('/1') ? { ok: false, status: 404 } : ok()));
  const detached = image();
  detached.isConnected = false;
  p.loader.load(detached, '/history_image/s/1/0/0');
  const missing = image();
  p.loader.load(missing, '/history_image/s/1/0/1');
  await flush();
  assert.deepEqual(detached.srcWrites, []);
  assert.deepEqual(missing.srcWrites, []);
});

test('inline data images reach the sink as object URLs, never as source text', async () => {
  const p = page(async () => { throw new Error('data images must not be fetched'); });
  const img = image();
  p.loader.load(img, 'data:image/png;base64,aGk=');
  assert.equal(img.srcWrites.length, 1);
  assert.match(img.srcWrites[0], /^blob:/);
  const evil = image();
  p.loader.load(evil, 'javascript:alert(1)');
  assert.deepEqual(evil.srcWrites, []);
  assert.deepEqual(p.requested, []);
});

test('deferred thumbnails only load sanitized same-origin sources, newest first', async () => {
  const p = page(async () => ok());
  const older = image({ class: 'chat-image', 'data-pending-src': '/history_image/s/1/0/0?size=thumb' });
  const newer = image({ class: 'chat-image', 'data-pending-src': '/history_image/s/1/1/0?size=thumb' });
  const hostile = image({ class: 'chat-image', 'data-pending-src': 'https://evil.example/history_image/s/1/2/0' });
  const script = image({ class: 'chat-image', 'data-pending-src': 'javascript:alert(1)' });
  const forged = image({ class: 'chat-image', 'data-pending-src': '/history_image/s/1/3/0?size=full&x=1' });
  const scope = { querySelectorAll(sel) { assert.equal(sel, 'img.chat-image[data-pending-src]'); return [forged, hostile, script, older, newer]; } };
  p.loader.startDeferred(scope, true);
  await flush();
  assert.deepEqual(p.requested, ['/history_image/s/1/1/0?size=thumb', '/history_image/s/1/0/0?size=thumb']);
  assert.equal(newer.getAttribute('fetchpriority'), 'high');
  for (const img of [older, newer, hostile, script, forged]) {
    assert.equal(img.getAttribute('data-pending-src'), null, 'pending source is consumed');
    img.srcWrites.forEach(src => assert.match(src, /^blob:/));
  }
  assert.deepEqual(hostile.srcWrites, []);
  assert.deepEqual(script.srcWrites, []);
});

(async () => {
  const failures = [];
  for (const [name, fn] of cases) {
    try { await fn(); console.log('PASS ' + name); } catch (error) { failures.push(name + ': ' + (error && error.stack || error)); }
  }
  if (failures.length) {
    console.error('history images FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
  }
})().then(done);
