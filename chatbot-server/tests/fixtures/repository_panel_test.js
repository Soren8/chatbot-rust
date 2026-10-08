'use strict';
const assert = require('node:assert/strict');
const modulePath = process.argv[2];
assert(modulePath, 'usage: node repository_panel_test.js <static/repository-panel.js>');
const Panel = require(modulePath);

function node(tag) {
  return { tagName: tag, children: [], listeners: {}, attributes: {}, hidden: false, value: '', checked: false, textContent: '',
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
function buttonNamed(container, label) {
  const found = find(container, n => n.tagName === 'button' && textOf(n) === label);
  assert(found, 'missing button ' + label);
  return found;
}
function inputNamed(container, placeholder) {
  const found = find(container, n => n.placeholder === placeholder);
  assert(found, 'missing input ' + placeholder);
  return found;
}
const tick = () => new Promise(resolve => setImmediate(resolve));

const requests = [];
const replies = [];
function fetcher(url, options) {
  requests.push({ url, method: options.method, headers: options.headers, body: options.body ? JSON.parse(options.body) : undefined });
  const reply = replies.shift() || { status: 200, body: {} };
  return Promise.resolve({ ok: reply.status < 400, status: reply.status, json: () => Promise.resolve(reply.body) });
}
const repository = { connection_id: 'conn-1', owner: 'octo', name: 'repo', base_branch: 'main', branch: 'agent/abc', private: true };

async function main() {
  const container = node('div');
  const panel = Panel.createRepositoryPanel({ document: doc, fetch: fetcher, container, idempotencyKey: () => 'idem', csrfToken: () => 'csrf', encKey: () => 'enc' });
  assert.equal(container.hidden, true, 'hidden without a thread');

  replies.push({ status: 200, body: [{ id: 'conn-1', name: 'Work', account_login: 'octo' }] });
  panel.render('t1', { repository: null, pull_requests: [] });
  await tick();
  assert.equal(container.hidden, false);
  assert.deepEqual(requests.map(r => r.method + ' ' + r.url), ['GET /github_connections']);
  const select = find(container, n => n.tagName === 'select');
  assert.equal(select.children.length, 1, 'connections populate the select');
  select.value = 'conn-1';

  inputNamed(container, 'Owner').value = ' octo ';
  inputNamed(container, 'Repository').value = 'repo';
  replies.push({ status: 201, body: { repository } });
  buttonNamed(container, 'Attach repository').click();
  await tick();
  const attach = requests[1];
  assert.equal(attach.url, '/threads/t1/repository');
  assert.deepEqual(attach.body, { connection_id: 'conn-1', owner: 'octo', name: 'repo' });
  assert.equal(attach.headers['X-CSRF-Token'], 'csrf');
  assert.equal(attach.headers['Idempotency-Key'], 'idem');
  assert.equal(attach.headers['X-Enc-Key'], 'enc');
  assert.match(textOf(container), /octo\/repo · agent\/abc → main · private/);

  replies.push({ status: 200, body: { branch: 'agent/abc' } });
  buttonNamed(container, 'Push branch').click();
  await tick();
  assert.equal(requests[2].url, '/threads/t1/push');
  assert.match(textOf(container), /Pushed agent\/abc/);

  const before = requests.length;
  buttonNamed(container, 'Open pull request').click();
  await tick();
  assert.equal(requests.length, before, 'empty title sends nothing');
  inputNamed(container, 'Pull request title').value = 'Fix';
  replies.push({ status: 201, body: { number: 7, url: 'https://github.com/octo/repo/pull/7' } });
  buttonNamed(container, 'Open pull request').click();
  await tick();
  assert.equal(requests[3].url, '/threads/t1/pull_request');
  assert.deepEqual(requests[3].body, { title: 'Fix', body: '', draft: false });
  assert.match(textOf(container), /Opened pull request #7/);

  panel.render('t1', { repository, pull_requests: [
    { number: 7, url: 'https://github.com/octo/repo/pull/7' },
    { number: 8, url: 'javascript:alert(1)' }
  ] });
  const links = walk(container).filter(n => n.tagName === 'a');
  assert.equal(links.length, 2);
  assert.equal(links[0].href, 'https://github.com/octo/repo/pull/7');
  assert.equal(links[1].href, undefined, 'non-https links get no href');

  replies.push({ status: 403, body: { error: 'privacy_denied' } });
  buttonNamed(container, 'Push branch').click();
  await tick();
  assert.match(textOf(container), /Private threads cannot publish/);

  replies.push({ status: 502, body: { error: 'git_failed', message: 'remote rejected' } });
  buttonNamed(container, 'Push branch').click();
  await tick();
  assert.match(textOf(container), /remote rejected/);

  panel.render('t2', { repository: null, pull_requests: [] });
  assert.doesNotMatch(textOf(container), /remote rejected/, 'status does not carry across threads');
  const sent = requests.length;
  inputNamed(container, 'Connection name').value = 'Home';
  inputNamed(container, 'Account login').value = 'me';
  inputNamed(container, 'Token').value = 'secret';
  replies.push({ status: 201, body: { id: 'conn-2' } });
  replies.push({ status: 200, body: [{ id: 'conn-1', name: 'Work', account_login: 'octo' }, { id: 'conn-2', name: 'Home', account_login: 'me' }] });
  buttonNamed(container, 'Save connection').click();
  await tick(); await tick();
  assert.deepEqual(requests[sent].body, { name: 'Home', kind: 'token', account_login: 'me', token: 'secret' });
  assert.equal(requests[sent + 1].url, '/github_connections');
  assert.equal(find(container, n => n.tagName === 'select').children.length, 2);

  panel.render('t1', { repository, pull_requests: [] });
  replies.push({ status: 200, body: { repository, status: { branch: 'main', ahead: 2, behind: 1, changed: 3 } } });
  buttonNamed(container, 'Refresh status').click();
  await tick();
  const statusRequest = requests[requests.length - 1];
  assert.equal(statusRequest.method + ' ' + statusRequest.url, 'GET /threads/t1/repository');
  assert.equal(statusRequest.headers['X-CSRF-Token'], undefined);
  assert.match(textOf(container), /main · 2 ahead · 1 behind · 3 changed/);
  replies.push({ status: 200, body: { repository, status: { branch: null, ahead: null, behind: null, changed: 0 } } });
  buttonNamed(container, 'Refresh status').click();
  await tick();
  assert.match(textOf(container), /detached HEAD · base not fetched · clean/);

  panel.render(null, null);
  assert.equal(container.hidden, true);
  console.log('repository panel: attach, push, pull request, links, errors, status and connections passed');
}
main().catch(error => { console.error(error); process.exitCode = 1; });
