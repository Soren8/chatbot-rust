'use strict';
// Runs the real static/chat.js (with the real conversation-state.js and
// chat-renderer.js) in a VM page: a small tree DOM and jQuery double back the
// chat template's elements; every other page unit is an inert stub, and the
// units chat.js hands work to (activity sync, generation) are recorded.
//
// MUTATE=1,2,3,4 (or all), set by hand only, reverts the matching chat.js fix
// in memory before evaluation so each case can be seen failing.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const staticDir = process.argv[2];
assert(staticDir, 'usage: node page_chat_test.js <static dir>');
const read = (name) => fs.readFileSync(path.join(staticDir, name), 'utf8');
const stateSrc = read('conversation-state.js');
const rendererSrc = read('chat-renderer.js');
const remotePartsSrc = read('remote-parts.js');

const MUTATIONS = {
  1: ["$('#chat-area .image-preview-container').remove();", "$('#image-preview').remove();"],
  2: ['      if (chatRequests.isGenerating()) return;\n      const $messageElement = $(saveEditBtn)',
    '      const $messageElement = $(saveEditBtn)'],
  3: ['set_id: setId, limit: 1, thumbnails: true', 'set_id: setId, limit: historyWindow.getPageSize(), thumbnails: true'],
  4: ["const cfg = JSON.parse(rawText || '{}');",
    "console.debug('Raw app-data text:', rawText);\n      const cfg = JSON.parse(rawText || '{}');\n      console.debug('Parsed config object:', cfg);"],
};
const mutate = (process.env.MUTATE || '').trim();
const active = mutate === 'all' ? Object.keys(MUTATIONS) : mutate.split(',').filter(Boolean);
let chatSrc = read('chat.js');
for (const n of active) {
  const [from, to] = MUTATIONS[n] || assert.fail('unknown mutation ' + n);
  assert.equal(chatSrc.split(from).length, 2, 'mutation ' + n + ' must match chat.js exactly once');
  chatSrc = chatSrc.replace(from, () => to);
  console.log('page_chat: mutation ' + n + ' applied');
}

// ── Tree DOM ────────────────────────────────────────────────────────────────
function parseSelector(sel) {
  if (typeof sel !== 'string' || !/^[\w\s.#-]+$/.test(sel)) return null;
  const comps = sel.trim().split(/\s+/).map((s) => {
    const m = /^([a-zA-Z][\w-]*)?((?:[#.][\w-]+)*)$/.exec(s);
    if (!m || !s) return null;
    const parts = m[2].match(/[#.][\w-]+/g) || [];
    return {
      tag: m[1] ? m[1].toUpperCase() : null,
      id: (parts.find((p) => p[0] === '#') || '#').slice(1) || null,
      classes: parts.filter((p) => p[0] === '.').map((p) => p.slice(1)),
    };
  });
  return comps.some((c) => !c) ? null : comps;
}
function matchCompound(n, c) {
  if (!(n instanceof El)) return false;
  if (c.tag && n.tagName !== c.tag) return false;
  if (c.id && n.id !== c.id) return false;
  return c.classes.every((x) => n.classes.has(x));
}
function matches(n, sel) {
  const comps = parseSelector(sel);
  if (!comps || !matchCompound(n, comps[comps.length - 1])) return false;
  let i = comps.length - 2;
  for (let p = n.parentNode; i >= 0 && p; p = p.parentNode) if (matchCompound(p, comps[i])) i--;
  return i < 0;
}

class El {
  constructor(tag, doc) {
    this.tagName = tag.toUpperCase();
    this.ownerDocument = doc;
    this.attrs = {};
    this.classes = new Set();
    this.children = [];
    this.parentNode = null;
    this.style = {};
    this.dataset = {};
    this.jqData = {};
    this.value = '';
    this._text = '';
    const self = this;
    this.classList = {
      add: (...c) => c.forEach((x) => self.classes.add(x)),
      remove: (...c) => c.forEach((x) => self.classes.delete(x)),
      contains: (c) => self.classes.has(c),
    };
  }
  get id() { return this.attrs.id || ''; }
  set id(v) { this.attrs.id = String(v); }
  get className() { return [...this.classes].join(' '); }
  set className(v) { this.classes = new Set(String(v).split(/\s+/).filter(Boolean)); }
  setAttribute(k, v) { if (k === 'class') this.className = v; else this.attrs[k] = String(v); }
  getAttribute(k) {
    if (k === 'class') return this.className;
    return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
  }
  removeAttribute(k) { delete this.attrs[k]; }
  get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join('') : this._text; }
  set textContent(v) { this.children.forEach((c) => { c.parentNode = null; }); this.children = []; this._text = String(v); }
  appendChild(c) { return this.insertBefore(c, null); }
  insertBefore(c, ref) {
    if (c.parentNode) c.parentNode.removeChild(c);
    const i = ref ? this.children.indexOf(ref) : -1;
    c.parentNode = this;
    if (i < 0) this.children.push(c); else this.children.splice(i, 0, c);
    return c;
  }
  removeChild(c) {
    const i = this.children.indexOf(c);
    if (i >= 0) this.children.splice(i, 1);
    c.parentNode = null;
    return c;
  }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  closest(sel) {
    this.ownerDocument.closestLog.push(sel);
    for (let n = this; n instanceof El; n = n.parentNode) if (matches(n, sel)) return n;
    return null;
  }
  matches(sel) { return matches(this, sel); }
  descendants() {
    const out = [];
    const walk = (n) => n.children.forEach((c) => { out.push(c); walk(c); });
    walk(this);
    return out;
  }
  querySelectorAll(sel) { return this.descendants().filter((n) => matches(n, sel)); }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  addEventListener() {}
  removeEventListener() {}
}

function makeDocument() {
  const doc = new El('#document', null);
  doc.ownerDocument = doc;
  doc.closestLog = [];
  doc.hidden = false;
  doc.createElement = (tag) => new El(tag, doc);
  doc.createTextNode = (text) => { const t = new El('#text', doc); t._text = String(text); return t; };
  doc.getElementById = (id) => doc.descendants().find((n) => n.id === id) || null;
  doc.body = doc.appendChild(doc.createElement('body'));
  return doc;
}

// ── jQuery double ───────────────────────────────────────────────────────────
function makeJquery(doc, readyQueue) {
  function parseHtml(s) {
    const m = /^<([a-zA-Z][\w-]*)([^>]*)>([\s\S]*?)(?:<\/\1>)?$/.exec(s);
    assert(m, 'unsupported html ' + s);
    const el = doc.createElement(m[1]);
    for (const a of m[2].matchAll(/([\w-]+)="([^"]*)"/g)) el.setAttribute(a[1], a[2]);
    if (m[3]) el.textContent = m[3];
    return el;
  }
  function toNodes(x) {
    if (x && x.jquery) return x.nodes.slice();
    if (x instanceof El) return [x];
    if (typeof x === 'string') return x.trim()[0] === '<' ? [parseHtml(x.trim())] : [doc.createTextNode(x)];
    return [];
  }
  function wrap(list) {
    const nodes = [...new Set(list.filter((n) => n != null))];
    const els = () => nodes.filter((n) => n instanceof El);
    const each = (fn) => { els().forEach(fn); return proxy; };
    const first = () => nodes[0];
    const api = {
      jquery: 'page-chat-fixture',
      nodes,
      get length() { return nodes.length; },
      each(fn) { nodes.forEach((n, i) => fn.call(n, i, n)); return proxy; },
      find: (sel) => wrap(els().flatMap((n) => n.querySelectorAll(sel))),
      closest: (sel) => wrap(els().map((n) => n.closest(sel))),
      filter: (f) => wrap(nodes.filter((n, i) => (typeof f === 'function' ? f.call(n, i, n) : matches(n, f)))),
      first: () => wrap(nodes.slice(0, 1)),
      last: () => wrap(nodes.slice(-1)),
      next: (sel) => wrap(els().map((n) => {
        const sib = n.parentNode && n.parentNode.children[n.parentNode.children.indexOf(n) + 1];
        return sib && (!sel || matches(sib, sel)) ? sib : null;
      })),
      remove: () => each((n) => n.remove()),
      append(...xs) { const t = first(); if (t) xs.forEach((x) => toNodes(x).forEach((c) => t.appendChild(c))); return proxy; },
      prepend(x) { const t = first(); if (t) toNodes(x).reverse().forEach((c) => t.insertBefore(c, t.children[0] || null)); return proxy; },
      before(x) { const t = first(); if (t && t.parentNode) toNodes(x).forEach((c) => t.parentNode.insertBefore(c, t)); return proxy; },
      replaceWith(x) {
        const t = first();
        if (t && t.parentNode) { const p = t.parentNode; toNodes(x).forEach((c) => p.insertBefore(c, t)); p.removeChild(t); }
        return proxy;
      },
      attr(k, v) {
        if (typeof k === 'object') return each((n) => Object.entries(k).forEach(([a, b]) => n.setAttribute(a, b)));
        if (v === undefined) { const n = els()[0]; const r = n ? n.getAttribute(k) : null; return r == null ? undefined : r; }
        return each((n) => n.setAttribute(k, v));
      },
      data(k, v) {
        if (v === undefined) { const n = els()[0]; return n && Object.prototype.hasOwnProperty.call(n.jqData, k) ? n.jqData[k] : undefined; }
        return each((n) => { n.jqData[k] = v; });
      },
      removeData: (k) => each((n) => { delete n.jqData[k]; }),
      val(v) { if (v === undefined) return els()[0] ? els()[0].value : undefined; return each((n) => { n.value = v == null ? '' : String(v); }); },
      text(t) { if (t === undefined) return els().map((n) => n.textContent).join(''); return each((n) => { n.textContent = t; }); },
      html(h) { if (h === undefined) return ''; return each((n) => { n.textContent = String(h); }); },
      prop(k, v) { if (v === undefined) return first() ? first()[k] : undefined; nodes.forEach((n) => { n[k] = v; }); return proxy; },
      css(k, v) {
        if (typeof k === 'object') return each((n) => Object.assign(n.style, k));
        if (v === undefined) return els()[0] ? els()[0].style[k] : undefined;
        return each((n) => { n.style[k] = v; });
      },
      hide: () => each((n) => { n.style.display = 'none'; }),
      show: () => each((n) => { n.style.display = ''; }),
      addClass: (c) => each((n) => n.classList.add(...String(c).split(/\s+/).filter(Boolean))),
      removeClass: (c) => each((n) => n.classList.remove(...String(c).split(/\s+/).filter(Boolean))),
      toggleClass: (c, on) => (on ? api.addClass(c) : api.removeClass(c)),
      hasClass: (c) => els().some((n) => n.classes.has(c)),
      is(sel) {
        const n = els()[0];
        if (!n) return false;
        if (sel === ':checked') return !!n.checked;
        if (sel === ':hidden') return n.style.display === 'none';
        if (sel === ':visible') return n.style.display !== 'none';
        return matches(n, sel);
      },
      on(types, sel, fn) {
        if (typeof sel === 'function') { fn = sel; sel = null; }
        nodes.forEach((n) => { (n.__jq = n.__jq || []).push({ types: types.split(/\s+/), selector: sel, fn }); });
        return proxy;
      },
      trigger(type) { nodes.forEach((n) => dispatch(n, type, { target: n })); return proxy; },
      ready(fn) { readyQueue.push(fn); return proxy; },
    };
    // Methods the cases do not depend on (focus, fadeIn, ...) are chainable no-ops.
    const proxy = new Proxy(api, {
      get(t, p) {
        if (p in t) return t[p];
        if (typeof p === 'symbol') return p === Symbol.iterator ? () => nodes[Symbol.iterator]() : undefined;
        if (/^\d+$/.test(p)) return nodes[Number(p)];
        if (p === 'then') return undefined;
        return () => proxy;
      },
    });
    return proxy;
  }
  function $(sel) {
    if (typeof sel === 'function') { readyQueue.push(sel); return undefined; }
    if (sel && sel.jquery) return sel;
    if (typeof sel === 'string') {
      const s = sel.trim();
      return wrap(s[0] === '<' ? [parseHtml(s)] : doc.querySelectorAll(s));
    }
    return wrap(sel == null ? [] : [sel]);
  }
  $.each = (obj, fn) => { Object.keys(obj || {}).forEach((k) => fn.call(obj[k], k, obj[k])); return obj; };
  return $;
}

// Undelegated jQuery handlers of `type` on `node` (delegated ones are not
// needed by these cases).
function dispatch(node, type, init) {
  const event = Object.assign({ type, preventDefault() {}, stopPropagation() {} }, init);
  (node.__jq || []).filter((h) => !h.selector && h.types.includes(type)).forEach((h) => h.fn.call(node, event));
  return event;
}

// Inert stand-in for page units the cases do not exercise: every property is
// another stub, every call returns one, and it is never a thenable.
function inert() {
  const cache = new Map();
  return new Proxy(function () {}, {
    get(_, p) {
      if (p === Symbol.toPrimitive) return (hint) => (hint === 'number' ? 0 : '');
      if (p === Symbol.iterator) return function* () {};
      if (typeof p === 'symbol' || p === 'then') return undefined;
      if (p === 'length') return 0;
      if (!cache.has(p)) cache.set(p, inert());
      return cache.get(p);
    },
    apply: () => inert(),
    construct: () => inert(),
  });
}
function recorder(log, overrides) {
  return new Proxy({}, {
    get(_, p) {
      if (Object.prototype.hasOwnProperty.call(overrides, p)) return overrides[p];
      if (typeof p === 'symbol' || p === 'then') return undefined;
      return (...args) => { log.push({ method: p, args }); return inert(); };
    },
  });
}

const STUB_UNITS = [
  'ChatClipboard', 'ChatConversationMutations', 'ChatEncKeyGate', 'ChatHistoryImages', 'ChatHistoryView',
  'ChatPlaybackSource', 'ChatPrivacy', 'ChatScroll', 'ChatSessionClient', 'ChatStreamDecoder', 'ChatTtsPlayback',
  'ChatVoiceCapture', 'ChatVoiceEvents', 'ChatVoiceLifecycle', 'ChatVoiceMode', 'ChatVoiceStream', 'ChatVoiceText',
  'NativeAudio', 'NativeBridge', 'bootstrap',
];

const APP_SECRET = 'page-chat-app-data-7f3e';
const APP_DATA_TEXT = JSON.stringify({
  userTier: 'free', availableModels: [], loggedIn: false, defaultSystemPrompt: APP_SECRET,
});

function loadPage() {
  const doc = makeDocument();
  const el = (parent, tag, attrs) => {
    const n = doc.createElement(tag);
    Object.entries(attrs || {}).forEach(([k, v]) => n.setAttribute(k, v));
    return parent.appendChild(n);
  };
  el(doc.body, 'script', { id: 'app-data', type: 'application/json' }).textContent = APP_DATA_TEXT;
  const chatArea = el(doc.body, 'div', { id: 'chat-area' });
  const chatContent = el(chatArea, 'div', { id: 'chat-content' });
  const user = el(chatContent, 'div', { class: 'message user-message', 'data-original': 'hello' });
  el(user, 'span', { class: 'user-message-text' }).textContent = 'You: hello';
  el(user, 'button', { class: 'edit-button' });
  const ai = el(chatContent, 'div', { class: 'message ai-message' });
  el(chatArea, 'div', { class: 'input-group' });
  el(doc.body, 'input', { id: 'image-input', type: 'file' });

  const readyQueue = [];
  const consoleCalls = [];
  const fetches = [];
  const requests = [];
  const generation = [];
  const capture = {};
  const con = {};
  ['log', 'debug', 'info', 'warn', 'error', 'trace'].forEach((m) => {
    con[m] = (...args) => { consoleCalls.push({ method: m, args }); };
  });
  const ctx = {
    console: con,
    document: doc,
    navigator: { userAgent: 'Mozilla/5.0 (X11; Linux x86_64) page-chat-fixture' },
    location: { href: 'https://chat.example/', origin: 'https://chat.example', reload() {} },
    isSecureContext: true,
    setTimeout, clearTimeout, setInterval, clearInterval, queueMicrotask,
    requestAnimationFrame: (fn) => setTimeout(fn, 0),
    cancelAnimationFrame: clearTimeout,
    URL, URLSearchParams, AbortController, TextEncoder, TextDecoder, Blob, FormData,
    FileReader: class { readAsDataURL(file) { setImmediate(() => this.onload({ target: { result: file.dataUrl } })); } },
    fetch: (url, init) => { fetches.push({ url, init }); return new Promise(() => {}); },
    alert() {}, confirm: () => false, prompt: () => null,
    addEventListener() {}, removeEventListener() {},
    ChatActivitySync: {
      createActivitySync(opts) {
        capture.activityOpts = opts;
        return recorder([], {
          request(url, init) {
            requests.push({ url, init });
            return Promise.resolve({ ok: true, status: 200, json: async () => ({ set_id: 'set-7', version: 5 }) });
          },
        });
      },
      createVoiceHttp: () => inert(),
    },
    ChatGeneration: { createChatGeneration: () => recorder(generation, {}) },
  };
  STUB_UNITS.forEach((name) => { ctx[name] = inert(); });
  ctx.window = ctx;
  ctx.$ = ctx.jQuery = makeJquery(doc, readyQueue);
  vm.createContext(ctx);
  vm.runInContext(stateSrc, ctx, { filename: 'conversation-state.js' });
  vm.runInContext(rendererSrc, ctx, { filename: 'chat-renderer.js' });
  vm.runInContext(remotePartsSrc, ctx, { filename: 'remote-parts.js' });
  vm.runInContext(chatSrc, ctx, { filename: 'chat.js' });
  while (readyQueue.length) readyQueue.shift().call(doc);
  const clickDocument = (target) => dispatch(doc, 'click', { target });
  return { ctx, doc, user, ai, consoleCalls, fetches, requests, generation, capture, clickDocument };
}

const tick = () => new Promise((r) => setImmediate(r));
const calls = (page, method) => page.generation.filter((c) => c.method === method);

// 1. A second attachment replaces the first preview.
async function attachingASecondImageReplacesThePreview() {
  const page = loadPage();
  const input = page.doc.getElementById('image-input');
  for (const name of ['first.png', 'second.png']) {
    input.files = [{ name, type: 'image/png', dataUrl: 'data:image/png;base64,iVBORw0KGgo=' }];
    dispatch(input, 'change', { target: input });
    await tick();
    await tick();
  }
  const pending = calls(page, 'setPendingImage');
  assert.equal(pending.length, 2, 'both attachments reached the preview path');
  const previews = page.doc.querySelectorAll('#chat-area .image-preview-container');
  assert.equal(previews.length, 1, 'exactly one image preview after two attachments, got ' + previews.length);
  assert.equal(previews[0], pending[1].args[1][0], 'the remaining preview is the second attachment');
  const area = page.doc.getElementById('chat-area');
  assert(area.children[area.children.indexOf(previews[0]) + 1].classes.has('input-group'), 'preview sits before the input group');
}

// 2. Saving an edit is ignored while a reply is generating, and applies after.
async function saveEditWaitsForGeneration() {
  const page = loadPage();
  const chatRequests = page.ctx.chatRequests;
  page.clickDocument(page.user.querySelector('.edit-button'));
  const container = page.user.querySelector('.edit-message-container');
  assert(container, 'edit button opened the editor');
  const textarea = container.querySelector('.edit-textarea');
  assert.equal(textarea.value, 'hello', 'editor holds the original text');
  textarea.value = 'edited text';
  const saveBtn = container.querySelector('.save-edit');

  const seq = chatRequests.begin();
  assert.equal(chatRequests.isGenerating(), true, 'tracker reports generating');
  page.doc.closestLog.length = 0;
  page.clickDocument(saveBtn);
  assert(page.doc.closestLog.includes('.save-edit'), 'the click reached the save-edit branch');
  assert.equal(calls(page, 'performRegeneration').length, 0, 'no regeneration sent while generating');
  assert.equal(page.fetches.length + page.requests.length, 0, 'no request sent while generating');
  assert.equal(page.user.querySelector('.edit-message-container'), container, 'editor stays open while generating');
  assert.equal(textarea.value, 'edited text', 'edited text kept while generating');
  assert.equal(page.user.getAttribute('data-original'), 'hello', 'message text untouched while generating');
  assert.equal(page.user.querySelector('.user-message-text').style.display, 'none', 'message text stays hidden behind the editor');

  assert.equal(chatRequests.finish(seq), true);
  page.clickDocument(saveBtn);
  const regen = calls(page, 'performRegeneration');
  assert.equal(regen.length, 1, 'save after generation regenerates once');
  assert.equal(regen[0].args[0], page.ai, 'regenerates the following AI message');
  assert.equal(regen[0].args[1], 'edited text');
  assert.equal(regen[0].args[2], 0, 'pair index of the edited turn');
  assert.equal(page.user.querySelector('.edit-message-container'), null, 'editor closed after save');
  assert.equal(page.user.getAttribute('data-original'), 'edited text');
  assert.equal(page.user.querySelector('.user-message-text').textContent, 'You: edited text');
}

// 3. Activity reconcile reads only the newest pair.
async function reconcileRequestsOnePair() {
  const page = loadPage();
  const reconcile = page.capture.activityOpts && page.capture.activityOpts.reconcile;
  assert.equal(typeof reconcile, 'function', 'chat.js wires a reconcile callback into activity sync');
  page.ctx.APP_DATA.lastSetId = 'set-7';
  await reconcile('set-7');
  assert.equal(page.requests.length, 1, 'reconcile sends one request');
  const { url, init } = page.requests[0];
  assert.equal(url, '/load_set');
  assert.equal(init.method, 'POST');
  const body = JSON.parse(init.body);
  assert.equal(body.set_id, 'set-7');
  assert.equal(body.thumbnails, true);
  assert.equal(body.limit, 1, 'reconcile requests limit 1, got ' + body.limit);
}

// 4. Startup never logs the app-data text or the parsed config.
async function startupDoesNotLogAppData() {
  const page = loadPage();
  assert.equal(page.ctx.DEFAULT_SYSTEM_PROMPT, APP_SECRET, 'startup parsed the app-data template');
  const leaks = page.consoleCalls.filter(({ args }) => args.some((a) => {
    if (a === APP_DATA_TEXT) return true;
    if (typeof a === 'string') return a.includes(APP_SECRET);
    if (a && typeof a === 'object') {
      try { return String(JSON.stringify(a)).includes(APP_SECRET); } catch (_) { return false; }
    }
    return false;
  }));
  assert.deepEqual(leaks.map((c) => c.method + ': ' + String(c.args[0])), [], 'startup logged app-data');
}

const CASES = [
  attachingASecondImageReplacesThePreview,
  saveEditWaitsForGeneration,
  reconcileRequestsOnePair,
  startupDoesNotLogAppData,
];
let casesRun = 0;
let finished = false;
const failures = [];
process.on('unhandledRejection', (e) => { failures.push('unhandledRejection: ' + ((e && e.stack) || e)); });
process.on('exit', () => {
  if (!finished || casesRun !== CASES.length || failures.length) {
    console.error('page_chat: ' + casesRun + '/' + CASES.length + ' cases passed, finished=' + finished);
    failures.forEach((f) => console.error('FAIL ' + f));
    process.exit(1);
  }
});

(async () => {
  for (const [i, run] of CASES.entries()) {
    try {
      await run();
      casesRun += 1;
    } catch (e) {
      failures.push('case ' + (i + 1) + ' ' + run.name + ': ' + ((e && e.message) || e));
    }
  }
  await tick();
  finished = true;
  if (!failures.length) console.log('page_chat: all ' + casesRun + ' cases ran');
})();
