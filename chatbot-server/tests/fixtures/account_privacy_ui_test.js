'use strict';
// Account and privacy actions as the page runs them: login.js runs whole in
// a fake page; logout and privacy changes run the real chat-privacy unit.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const [caseName, loginPath, privacyPath] = process.argv.slice(2);
const tick = () => new Promise(resolve => setImmediate(resolve));

function loginHarness(fetchMock) {
  const loginSource = fs.readFileSync(loginPath, 'utf8');
  const handlers = {};
  const fields = { username: 'alice', password: 'password', 'saved-account-select': '__other__' };
  const notices = [];
  const removed = [];
  const form = {
    storageKey: null,
    querySelector(selector) {
      assert.equal(selector, 'input[name="storage_key"]');
      return this.storageKey && { remove: () => { this.storageKey = null; } };
    }
  };
  function $(selector, attrs) {
    if (typeof selector === 'function') { selector(); return; }
    if (selector === '<input>') return {
      attr(values) { form.storageKey = values.value; return this; }, appendTo() { return this; }
    };
    const key = selector === form ? 'form' : selector;
    const wrapper = {
      length: 1,
      on(event, fn) { handlers[`${key}:${event}`] = fn; return this; },
      val(value) {
        if (value !== undefined) { fields[key.replace(/^#/, '')] = value; return this; }
        return fields[key.replace(/^#/, '')] || '';
      },
      first() { return this; },
      find() { return this; },
      prop() { return this; }, trigger() { return this; }, toggleClass() { return this; },
      hasClass(name) { return key === '#saved-account-section' && name === 'd-none'; },
      removeClass() { return this; }, addClass() { return this; },
      text(value) { notices.push(value); return this; }
    };
    return wrapper;
  }
  const context = {
    $, window: { isSecureContext: true, crypto: { subtle: {
      importKey: async () => ({}), deriveBits: async () => new Uint8Array(32).buffer
    } }, location: { href: '/login' }, confirm: () => true,
      EncKey: { purgeNonRememberedSlots: () => Promise.resolve(),
        listCachedAccounts: () => Promise.resolve([]), removeSlot: async username => { removed.push(username); } } },
    console: { debug() {}, log() {}, warn() {}, error() {}, info() {} },
    fetch: fetchMock, FormData: class { constructor() { this.entries = [['username', fields.username], ['password', fields.password]]; if (form.storageKey) this.entries.push(['storage_key', form.storageKey]); } [Symbol.iterator]() { return this.entries[Symbol.iterator](); } },
    URL, URLSearchParams, TextEncoder, Uint8Array, btoa, atob, encodeURIComponent,
    document: {}, alert() {}
  };
  vm.runInNewContext(loginSource, context, { filename: loginPath });
  return { handlers, fields, form, notices, removed, context };
}

async function loginCase() {
  const bodies = [];
  let saltAttempts = 0;
  const h = loginHarness(async (url, init) => {
    if (url.startsWith('/auth/salt/')) return ++saltAttempts === 1
      ? { ok: true, json: async () => ({ salt: 'c2FsdA==' }) } : { ok: false };
    if (url === '/login') {
      bodies.push(init.body);
      return { ok: false, url: '/login', json: async () => ({ error: 'Invalid credentials' }) };
    }
    throw Error(`unexpected URL ${url}`);
  });
  await h.handlers['form:submit'].call(h.form, { preventDefault() {} });
  assert.match(bodies[0], /storage_key=/, 'first attempt must submit a derived key');
  await h.handlers['form:submit'].call(h.form, { preventDefault() {} });
  assert.equal(bodies.length, 2);
  assert.equal(new URLSearchParams(bodies[1]).has('storage_key'), false,
    'fallback POST after a derived attempt must omit the stale key');
}

async function forgetCase() {
  const h = loginHarness(async url => {
    assert.equal(url, '/login/forget');
    return { ok: false };
  });
  h.fields['saved-account-select'] = 'alice';
  await h.handlers['#forget-account:click'].call({}, {});
  assert.deepEqual(h.removed, [], 'a failed revoke must preserve the cached slot');
  assert.equal(h.notices.some(text => text.startsWith('Removed')), false);
  assert.equal(h.notices.at(-1), 'Could not forget this account. Please try again.');
  assert.equal(h.context.window.location.href, '/login');
}

function privacyUnit() {
  const unit = require(privacyPath);
  assert.equal(typeof unit.createChatPrivacy, 'function', 'createChatPrivacy must be exported');
  assert.equal(typeof unit.createAccountActions, 'function', 'createAccountActions must be exported');
  return unit;
}

function accountRig(response) {
  const r = { requests: [], removed: [], alerts: [], prompts: [], navigations: [], username: 'alice', accept: true };
  r.actions = privacyUnit().createAccountActions({
    getAppData: () => ({ username: r.username }),
    getCsrfToken: () => 'csrf&1',
    request: async (url, init) => { r.requests.push({ url, init }); return response; },
    confirm: (message) => { r.prompts.push(message); return r.accept; },
    alert: (message) => r.alerts.push(message),
    navigate: (href) => r.navigations.push(href),
    getEncKey: () => ({ removeSlot: async (username) => { r.removed.push(username); } }),
    console: { debug() {} },
  });
  return r;
}

async function logoutCase() {
  const failed = accountRig({ ok: false });
  await failed.actions.logoutThisComputer();
  await tick();
  assert.match(failed.prompts[0], /^Forget alice on this computer\?/);
  assert.equal(failed.requests.length, 1);
  assert.equal(failed.requests[0].url, '/login/forget');
  assert.equal(failed.requests[0].init.body, 'csrf_token=csrf%261&username=alice');
  assert.deepEqual(failed.removed, [], 'a failed revoke must preserve the cached slot');
  assert.deepEqual(failed.navigations, [], 'a failed revoke must not navigate to logout');
  assert.deepEqual(failed.alerts, ['Could not forget this account. Please try again.']);

  const ok = accountRig({ ok: true });
  await ok.actions.logoutThisComputer();
  await tick();
  assert.deepEqual(ok.removed, ['alice'], 'a confirmed revoke drops the cached slot');
  assert.deepEqual(ok.navigations, ['/logout'], 'then logs out');

  const declined = accountRig({ ok: true });
  declined.accept = false;
  await declined.actions.logoutThisComputer();
  assert.equal(declined.requests.length, 0, 'a declined confirmation changes nothing');
  assert.deepEqual(declined.navigations, []);

  const anonymous = accountRig({ ok: true });
  anonymous.username = null;
  await anonymous.actions.logoutThisComputer();
  assert.equal(anonymous.requests.length, 0, 'without a remembered username there is nothing to revoke');
  assert.deepEqual(anonymous.navigations, ['/logout']);
}

function privacyRig() {
  const r = { prompts: [], posts: [], stops: 0, accept: false, live: true, reply: null, controls: {} };
  r.app = { loggedIn: true, setVersion: 1 };
  const $ = (selector) => {
    const control = r.controls[selector] || (r.controls[selector] = { text: '', triggered: [] });
    const fake = {
      length: 1,
      text(value) { if (value === undefined) return control.text; control.text = value; return fake; },
      prop() { return fake; }, val() { return fake; }, hasClass() { return false; },
      each() { return fake; }, trigger(name) { control.triggered.push(name); return fake; },
    };
    return fake;
  };
  r.privacy = privacyUnit().createChatPrivacy({
    $,
    getAppData: () => r.app,
    currentSetId: () => 'set-1',
    isVoiceModeActive: () => false,
    confirm: (message) => { r.prompts.push(message); return r.accept; },
    captureBinding: () => ({ setId: 'set-1', setGen: 1 }),
    isLiveBinding: () => r.live,
    request: async (url, init) => { r.posts.push({ url, payload: JSON.parse(init.body) }); return r.reply; },
    withCsrf: (headers) => headers,
    noteSetVersionFromResponse: (data) => { r.app.setVersion = data.version; },
    stopVoiceAndTts: () => { r.stops++; },
  });
  r.privacy.setLoaded({ setId: 'set-1', level: 'private' });
  r.change = async (value) => {
    const select = { value };
    await r.privacy.changePrivacy(select);
    return select;
  };
  r.status = () => r.controls['#privacy-status'] ? r.controls['#privacy-status'].text : '';
  return r;
}

async function privacyCase() {
  const r = privacyRig();
  const select = await r.change('standard');
  assert.equal(select.value, 'private', 'the selector snaps back to the loaded level until saved');
  assert.equal(r.posts.length, 0, 'declined Standard confirmation does not POST');
  assert.match(r.prompts[0], /Standard.*limited or anonymized retention/i);
  assert.match(r.prompts[0], /Earlier transmissions cannot be undone/i);
  await r.change('non_private');
  assert.equal(r.posts.length, 0, 'declined Non-private confirmation does not POST');
  assert.match(r.prompts[1], /Non-private.*retain data or train/i);
  await r.change('secret');
  assert.equal(r.prompts.length, 2, 'an unknown level is ignored without a prompt');

  r.accept = true;
  r.reply = { ok: false, json: async () => ({ error: 'privacy_busy' }) };
  await r.change('standard');
  assert.equal(r.posts.length, 1, 'accepted Standard transition submits a mode change');
  assert.equal(r.posts[0].url, '/set_privacy');
  assert.deepEqual(r.posts[0].payload, { set_id: 'set-1', expected_version: 1, privacy_level: 'standard' });
  assert.match(r.status(), /cannot change while this chat is in use/);
  assert.equal(r.privacy.loaded().level, 'private', 'a busy chat keeps its level');
  assert.equal(r.privacy.chatPolicyReady(), true, 'the gate reopens after the attempt');

  r.reply = { ok: true, json: async () => ({ status: 'success', set_id: 'set-1', privacy_level: 'standard', version: 2 }) };
  await r.change('standard');
  assert.equal(r.privacy.loaded().level, 'standard', 'a saved change becomes the loaded policy');
  assert.equal(r.app.setVersion, 2, 'the saved version is adopted');
  assert.equal(r.stops, 1, 'voice and playback stop on a policy change');
  assert.equal(r.status(), 'Chat privacy saved.');

  // Narrowing needs no confirmation.
  r.prompts.length = 0;
  r.reply = { ok: true, json: async () => ({ status: 'success', set_id: 'set-1', privacy_level: 'private', version: 3 }) };
  await r.change('private');
  assert.equal(r.prompts.length, 0, 'narrowing privacy does not prompt');
  assert.equal(r.privacy.loaded().level, 'private');

  // A switch while saving keeps the reply off the new selection.
  r.accept = true;
  r.live = false;
  r.reply = { ok: true, json: async () => ({ status: 'success', set_id: 'set-1', privacy_level: 'standard', version: 4 }) };
  await r.change('standard');
  assert.equal(r.privacy.loaded().level, 'private', 'a stale reply never changes the loaded policy');
  assert.equal(r.app.setVersion, 3);

  // A version that moved while saving reloads instead of claiming success.
  r.live = true;
  r.app.setVersion = 3;
  r.reply = { ok: true, json: async () => { r.app.setVersion = 5; return { status: 'success', set_id: 'set-1', privacy_level: 'standard', version: 6 }; } };
  await r.change('standard');
  assert.equal(r.privacy.loaded().level, 'private');
  assert.match(r.status(), /Chat changed while saving privacy/);
  assert.deepEqual(r.controls['#set-selector'].triggered, ['change'], 'the chat reloads');
}

const cases = { login: loginCase, forget: forgetCase, logout: logoutCase, privacy: privacyCase };
assert.equal(typeof cases[caseName], 'function', 'unknown case ' + caseName);
let settled = false;
process.on('exit', () => {
  if (!settled) {
    console.error(caseName + ': never settled');
    process.exitCode = 1;
  }
});
cases[caseName]()
  .then(() => { settled = true; })
  .catch(err => { settled = true; console.error(err); process.exitCode = 1; });
