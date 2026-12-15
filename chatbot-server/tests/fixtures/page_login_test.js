'use strict';
const done = require('./lib/settle_guard.js')('page_login_test');
// Runs the real static/login.js (with the real static/native-bridge.js) in a
// VM page: a small jQuery/DOM double backs the login template's elements, and
// fetch, EncKey and the Capacitor bridge are recorded fakes.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const nodeCrypto = require('node:crypto');

const [bridgePath, loginPath] = process.argv.slice(2);
assert(bridgePath && loginPath, 'usage: node page_login_test.js <native-bridge.js> <login.js>');
const bridgeSrc = fs.readFileSync(bridgePath, 'utf8');
const loginSrc = fs.readFileSync(loginPath, 'utf8');

const SALT = Buffer.from('server-salt').toString('base64');

function makeElement(id, init) {
  return Object.assign({
    id, value: '', checked: false, disabled: false, required: false, text: '',
    classes: new Set(), style: {}, listeners: {}, options: [], appended: [],
    addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); },
  }, init || {});
}

function makePage(options) {
  const opts = options || {};
  const els = {};
  const el = (id, init) => (els[id] = makeElement(id, init));
  el('saved-account-section', { classes: new Set(['d-none']) });
  el('saved-account-select');
  el('username-section');
  el('username', { value: opts.username || '' });
  el('password-fields');
  el('password', { value: '', required: true });
  el('remember_me', { checked: !!opts.remember });
  el('forget-account', { classes: new Set(['d-none']) });
  el('login-notice', { classes: new Set(['d-none']) });
  el('native-server-settings-wrap', { style: { display: 'none' } });
  el('native-server-settings');
  const csrf = makeElement('csrf_token', { name: 'csrf_token', value: 'csrf-0' });
  const form = makeElement('form', {
    querySelector(selector) {
      assert.equal(selector, 'input[name="storage_key"]');
      const idx = this.appended.findIndex(input => input.attrs.name === 'storage_key');
      if (idx === -1) return null;
      return { remove: () => { this.appended.splice(idx, 1); } };
    },
    fields() {
      const out = [['csrf_token', csrf.value]];
      if (!els.username.disabled) out.push(['username', els.username.value]);
      out.push(['password', els.password.value]);
      if (els['remember_me'].checked) out.push(['remember_me', 'on']);
      this.appended.forEach(input => out.push([input.attrs.name, input.attrs.value]));
      return out;
    },
  });

  const ready = [];
  function wrap(nodes) {
    const w = {
      nodes, length: nodes.length,
      val(v) {
        if (v === undefined) return nodes[0] ? (nodes[0].value === undefined ? '' : nodes[0].value) : undefined;
        nodes.forEach(n => { n.value = v; });
        return w;
      },
      prop(name, v) {
        if (v === undefined) return nodes[0] && nodes[0][name];
        nodes.forEach(n => { n[name] = v; });
        return w;
      },
      is(sel) { assert.equal(sel, ':checked'); return !!(nodes[0] && nodes[0].checked); },
      hasClass(c) { return !!(nodes[0] && nodes[0].classes.has(c)); },
      addClass(c) { nodes.forEach(n => c.split(' ').filter(Boolean).forEach(x => n.classes.add(x))); return w; },
      removeClass(c) { nodes.forEach(n => c.split(' ').filter(Boolean).forEach(x => n.classes.delete(x))); return w; },
      toggleClass(c, state) { return state ? w.addClass(c) : w.removeClass(c); },
      text(t) {
        if (t === undefined) return nodes[0] && nodes[0].text;
        nodes.forEach(n => { n.text = t; });
        return w;
      },
      on(type, fn) { nodes.forEach(n => n.addEventListener(type, fn)); return w; },
      trigger(type) { nodes.forEach(n => (n.listeners[type] || []).forEach(fn => fn.call(n, {}))); return w; },
      first() { return wrap(nodes.slice(0, 1)); },
      find(sel) {
        assert.equal(sel, 'input[name="csrf_token"]');
        return wrap(nodes.includes(form) ? [csrf] : []);
      },
      empty() { nodes.forEach(n => { n.options = []; n.value = ''; }); return w; },
      append(child) {
        nodes.forEach(n => {
          n.options.push(child.nodes[0]);
          if (!n.value) n.value = child.nodes[0].attrs.value;
        });
        return w;
      },
      attr(attrs) { nodes.forEach(n => Object.assign(n.attrs, attrs)); return w; },
      appendTo(target) { target.appended.push(nodes[0]); return w; },
    };
    return w;
  }
  function $(selector, attrs) {
    if (typeof selector === 'function') { ready.push(selector); return undefined; }
    if (selector && typeof selector === 'object') return wrap([selector]);
    if (selector === 'form') return wrap([form]);
    if (selector === 'input[name="csrf_token"]') return wrap([csrf]);
    if (selector === '<option>' || selector === '<input>') {
      return wrap([makeElement(selector, { attrs: Object.assign({}, attrs) })]);
    }
    assert.match(selector, /^#[\w-]+$/, 'unexpected selector ' + selector);
    const node = els[selector.slice(1)];
    return wrap(node ? [node] : []);
  }

  const fetches = [];
  const cookieWrites = [];
  const plugins = {};
  const ctx = {
    $, console: { debug() {}, log() {}, info() {}, warn() {}, error() {} },
    URL, URLSearchParams, TextEncoder, Uint8Array, atob, btoa, encodeURIComponent,
    alerts: [], alert(msg) { ctx.alerts.push(msg); },
    location: { href: 'https://chat.example/login' },
    isSecureContext: true,
    crypto: nodeCrypto.webcrypto,
    confirm: () => true,
    FormData: class { constructor(f) { this.entries = f.fields(); } [Symbol.iterator]() { return this.entries[Symbol.iterator](); } },
    fetch: async (url, init) => {
      fetches.push({ url, init: init || {} });
      return opts.route(url, init || {}, fetches);
    },
  };
  ctx.document = {
    getElementById: id => els[id] || null,
    get cookie() { return ''; },
    set cookie(v) { cookieWrites.push(v); },
  };
  ctx.window = ctx;
  if (opts.native) {
    ctx.Capacitor = {
      isNativePlatform: () => true,
      registerPlugin(name) {
        return plugins[name] || (plugins[name] = new Proxy({}, {
          get: (_, method) => async (args) => {
            fetches.push({ url: 'native:' + name + '.' + String(method), init: args });
            const impl = opts.native[name + '.' + String(method)];
            return impl ? impl(args) : {};
          },
        }));
      },
    };
  }
  ctx.EncKey = {
    stored: [],
    purgeNonRememberedSlots: async () => {},
    listCachedAccounts: async () => opts.cached || [],
    touchSlot: async () => {},
    storeFromLogin: async (key, mode, username, remembered) => { ctx.EncKey.stored.push({ key, mode, username, remembered }); },
    verifyStoredKey: async () => true,
  };
  vm.createContext(ctx);
  vm.runInContext(bridgeSrc, ctx, { filename: bridgePath });
  vm.runInContext(loginSrc, ctx, { filename: loginPath });
  return { ctx, els, form, csrf, fetches, cookieWrites, ready };
}

async function flush() {
  for (let i = 0; i < 40; i++) await new Promise(resolve => setImmediate(resolve));
}

async function load(options) {
  const page = makePage(options);
  page.ready.forEach(fn => fn());
  await flush();
  return page;
}

async function submit(page) {
  const handlers = page.form.listeners.submit;
  assert.equal(handlers.length, 1, 'login form has one submit handler');
  await handlers[0].call(page.form, { preventDefault() {} });
  await flush();
}

function response(status, extra) {
  return Object.assign({
    status, ok: status >= 200 && status < 300, url: 'https://chat.example/',
    json: async () => ({}), text: async () => '',
  }, extra);
}

function body(call) {
  return new URLSearchParams(call.init.body);
}

function assertNoKeyLeak(page) {
  for (const call of page.fetches) {
    const headers = call.init && call.init.headers ? call.init.headers : {};
    assert.equal(Object.keys(headers).some(h => h.toLowerCase() === 'x-enc-key'), false,
      'login never sends the data key header: ' + call.url);
    assert.notEqual(call.url, '/login/keyauth', 'the data key never mints a session');
  }
  assert.deepEqual(page.cookieWrites, [], 'login never writes document.cookie');
}

const cases = [];
const test = (name, fn) => cases.push([name, fn]);

test('remembered account signs in through the remember cookie without a password', async () => {
  const page = await load({ cached: ['alice'], route: () => response(200, { json: async () => ({ ok: true, username: 'alice' }) }) });
  assert.equal(page.els['saved-account-section'].classes.has('d-none'), false, 'cached accounts are offered');
  assert.equal(page.els['password-fields'].classes.has('d-none'), true, 'password is hidden for a cached account');
  assert.equal(page.els.password.required, false, 'hidden password is not HTML-required');
  await submit(page);
  assert.deepEqual(page.fetches.map(c => c.url), ['/login/remember']);
  const sent = body(page.fetches[0]);
  assert.equal(sent.get('username'), 'alice');
  assert.equal(sent.get('csrf_token'), 'csrf-0');
  assert.equal(page.ctx.location.href, '/');
  assertNoKeyLeak(page);
});

test('choosing another account restores the password field', async () => {
  const page = await load({ cached: ['alice'], route: () => response(200) });
  page.els['saved-account-select'].value = '__other__';
  (page.els['saved-account-select'].listeners.change || []).forEach(fn => fn({}));
  assert.equal(page.els['password-fields'].classes.has('d-none'), false);
  assert.equal(page.els.password.required, true);
});

test('a typed password with a cached account posts the password login', async () => {
  const page = await load({
    cached: ['alice'], remember: true,
    route: url => url.startsWith('/auth/salt/') ? response(200, { json: async () => ({ salt: SALT }) }) : response(200),
  });
  page.els.password.value = 'hunter2';
  await submit(page);
  assert.deepEqual(page.fetches.map(c => c.url), ['/auth/salt/alice', '/login']);
  const sent = body(page.fetches[1]);
  assert.equal(sent.get('username'), 'alice', 'username is submitted, not dropped as a disabled field');
  assert.equal(sent.get('password'), 'hunter2');
  const expected = nodeCrypto.pbkdf2Sync('hunter2', Buffer.from(SALT, 'base64'), 100000, 32, 'sha256').toString('base64');
  assert.equal(sent.get('storage_key'), expected, 'client derives the PBKDF2 storage key');
  assert.notEqual(page.fetches[1].init.redirect, 'manual', 'redirect must be followed, not opaque');
  assert.equal(page.ctx.location.href, '/');
  assert.deepEqual(page.ctx.EncKey.stored.map(s => [s.username, s.remembered]), [['alice', true]]);
  assertNoKeyLeak(page);
});

test('server-side derivation still records the account for the login picker', async () => {
  // Plain-HTTP LAN origin: no Web Crypto, the server derives the key.
  const insecure = await load({
    username: 'carol', remember: true,
    route: url => url.startsWith('/auth/salt/') ? response(200, { json: async () => ({ salt: SALT }) }) : response(200),
  });
  insecure.ctx.isSecureContext = false;
  insecure.els.password.value = 'pw';
  await submit(insecure);
  assert.deepEqual(insecure.fetches.map(c => c.url), ['/auth/salt/carol', '/login']);
  assert.equal(body(insecure.fetches[1]).get('storage_key'), null, 'no client-derived key is sent');
  assert.equal(insecure.ctx.location.href, '/');
  assert.deepEqual(insecure.ctx.EncKey.stored.map(s => [s.username, s.remembered]), [['carol', true]],
    'a remembered server-derived login is listed in the picker');

  // Salt fetch failure falls back to server derivation the same way.
  const noSalt = await load({
    username: 'dave',
    route: url => url.startsWith('/auth/salt/') ? response(500) : response(200),
  });
  noSalt.els.password.value = 'pw';
  await submit(noSalt);
  assert.deepEqual(noSalt.fetches.map(c => c.url), ['/auth/salt/dave', '/login']);
  assert.deepEqual(noSalt.ctx.EncKey.stored.map(s => [s.username, s.remembered]), [['dave', false]],
    'the fallback login records the account like a derived login');
});

test('rejected credentials stay on the page with the server error', async () => {
  const page = await load({
    username: 'bob',
    route: url => url.startsWith('/auth/salt/')
      ? response(200, { json: async () => ({ salt: SALT }) })
      : response(401, { url: 'https://chat.example/login', json: async () => ({ error: 'Invalid credentials' }) }),
  });
  page.els.password.value = 'wrong';
  await submit(page);
  assert.equal(page.ctx.location.href, 'https://chat.example/login');
  assert.equal(page.els['login-notice'].text, 'Invalid credentials');
  assert.equal(page.els['login-notice'].classes.has('alert-danger'), true);
  assert.deepEqual(page.ctx.EncKey.stored, [], 'a failed login never caches the key');
});

test('a stale CSRF token retries once with the fresh token, then asks to sign in again', async () => {
  let posts = 0;
  const page = await load({
    username: 'bob',
    route: url => {
      if (url.startsWith('/auth/salt/')) return response(200, { json: async () => ({ salt: SALT }) });
      posts++;
      return response(200, { url: 'https://chat.example/login', text: async () => '<input type="hidden" name="csrf_token" value="fresh-' + posts + '">' });
    },
  });
  page.els.password.value = 'pw';
  await submit(page);
  const logins = page.fetches.filter(c => c.url === '/login');
  assert.equal(logins.length, 2, 'one automatic retry');
  assert.equal(body(logins[1]).get('csrf_token'), 'fresh-1', 'retry carries the refreshed token');
  assert.equal(page.els['login-notice'].text, 'Session expired. Please try signing in again.');
  assert.doesNotMatch(page.els['login-notice'].text, /reload/i, 'apps have no reload button');
});

test('native cached login requires the biometric unlock before the remember cookie', async () => {
  const locked = await load({
    cached: ['alice'],
    native: { 'NativeSecureKey.unlockCachedLogin': () => ({ unlocked: false }) },
    route: () => response(200, { json: async () => ({ ok: true }) }),
  });
  await submit(locked);
  const lockedCalls = locked.fetches.map(c => c.url);
  assert.ok(lockedCalls.includes('native:NativeSecureKey.unlockCachedLogin'));
  assert.equal(lockedCalls.includes('/login/remember'), false, 'no remember sign-in without unlock');
  assert.equal(locked.els['login-notice'].text, 'Enter the password to sign in to this account.');
  assert.equal(locked.els['password-fields'].classes.has('d-none'), false);

  const unlocked = await load({
    cached: ['alice'],
    native: { 'NativeSecureKey.unlockCachedLogin': () => ({ unlocked: true }) },
    route: () => response(200, { json: async () => ({ ok: true, username: 'alice' }) }),
  });
  await submit(unlocked);
  const calls = unlocked.fetches.map(c => c.url);
  assert.ok(calls.indexOf('native:NativeSecureKey.unlockCachedLogin') < calls.indexOf('/login/remember'));
  assert.equal(unlocked.ctx.location.href, '/');
});

test('the Server entry stays hidden in browsers and opens native settings in the app', async () => {
  const web = await load({ route: () => response(200) });
  assert.equal(web.els['native-server-settings-wrap'].style.display, 'none');
  assert.equal((web.els['native-server-settings'].listeners.click || []).length, 0);

  const app = await load({ native: {}, route: () => response(200) });
  assert.equal(app.els['native-server-settings-wrap'].style.display, '');
  app.els['native-server-settings'].listeners.click.forEach(fn => fn({}));
  await flush();
  assert.ok(app.fetches.some(c => c.url === 'native:ServerSettings.open'));
});

(async () => {
  const failures = [];
  for (const [name, fn] of cases) {
    try { await fn(); console.log('PASS ' + name); } catch (error) { failures.push(name + ': ' + (error && error.stack || error)); }
  }
  if (failures.length) {
    console.error('login page FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
  }
})().then(done);
