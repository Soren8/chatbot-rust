'use strict';
const assert = require('node:assert/strict');
const TerminalView = require(process.argv[2]);

function node(tag) {
  return { tagName: tag, children: [], listeners: {}, attributes: {}, _text: '', className: '',
    get firstChild() { return this.children[0] || null; },
    get textContent() { return this._text + this.children.map(child => child.textContent).join(''); },
    set textContent(value) { this._text = String(value); this.children = []; },
    appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
    removeChild(child) { this.children.splice(this.children.indexOf(child), 1); child.parentNode = null; },
    addEventListener(name, fn) { (this.listeners[name] || (this.listeners[name] = [])).push(fn); },
    click() { (this.listeners.click || []).forEach(fn => fn({})); },
    setAttribute(name, value) { this.attributes[name] = String(value); },
    getAttribute(name) { return this.attributes[name] || null; }
  };
}
const doc = { createElement: node, createTextNode(value) { return { textContent: String(value), parentNode: null }; }, querySelector() { return null; } };
function all(root, predicate, out = []) { if (predicate(root)) out.push(root); (root.children || []).forEach(child => all(child, predicate, out)); return out; }
class FakeTerminal {
  constructor() { this.cols = 80; this.rows = 24; this.addons = []; this.writes = []; FakeTerminal.last = this; }
  loadAddon(addon) { this.addons.push(addon); }
  open(host) { this.host = host; }
  onData(callback) { this.data = callback; }
  write(data) { this.writes.push(data); }
  dispose() {}
}
class FakeFitAddon { fit() { this.fits = (this.fits || 0) + 1; } }
class FakeWebLinksAddon {}
class FakeSocket {
  static instances = [];
  constructor(url) { this.url = url; this.readyState = 0; this.listeners = {}; this.sent = []; FakeSocket.instances.push(this); }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  send(data) { this.sent.push(data); }
  close() { this.readyState = 3; }
  open() { this.readyState = 1; this.listeners.open(); }
  message(data) { this.listeners.message({ data }); }
}
const timers = new Map(); let nextTimer = 0;
const setTimeoutFake = (fn, ms) => { const id = ++nextTimer; timers.set(id, { fn, ms }); return id; };
const clearTimeoutFake = id => timers.delete(id);
function fireTimers() { const pending = [...timers.values()]; timers.clear(); pending.forEach(timer => timer.fn()); }
function makeView(extra = {}) {
  return TerminalView.createTerminalView(Object.assign({ document: doc, WebSocket: FakeSocket, Terminal: FakeTerminal,
    FitAddon: { FitAddon: FakeFitAddon }, WebLinksAddon: { WebLinksAddon: FakeWebLinksAddon },
    location: { protocol: 'https:', host: 'example.test' }, csrfToken: () => 'csrf', encKey: () => 'enc',
    setTimeout: setTimeoutFake, clearTimeout: clearTimeoutFake }, extra));
}
async function main() {
  const root = node('main');
  const view = makeView();
  assert.equal(view.open(root, 'thread/1', 'term/2'), true);
  const socket = FakeSocket.instances.at(-1);
  const terminal = root.children[1];
  socket.open();
  assert.equal(socket.sent[0], JSON.stringify({ csrf: 'csrf', key: 'enc' }));
  socket.message(new Uint8Array([65, 66]).buffer);
  const terminalInstance = FakeTerminal.last;
  assert(terminalInstance.writes[0] instanceof Uint8Array);
  assert.deepEqual([...terminalInstance.writes[0]], [65, 66]);
  terminalInstance.data('hello');
  assert(socket.sent[1] instanceof Uint8Array);
  assert.equal(new TextDecoder().decode(socket.sent[1]), 'hello');
  terminalInstance.cols = 90;
  terminalInstance.rows = 30;
  terminalInstance.addons[0].fit();
  terminalInstance.addons[0].fit();
  fireTimers();
  assert.equal(socket.sent.filter(frame => typeof frame === 'string' && frame.includes('resize')).length, 1);
  socket.message(JSON.stringify({ type: 'lease', holder: 'other' }));
  const take = all(root, item => item.tagName === 'button').find(item => item.textContent === 'Take control');
  assert(take);
  take.click();
  assert.equal(socket.sent.at(-1), JSON.stringify({ take_control: true }));
  socket.message(JSON.stringify({ type: 'exited', code: 7 }));
  assert(root.textContent.includes('process exited (7)'));
  const ctrl = all(root, item => item.tagName === 'button').find(item => item.textContent === 'Ctrl');
  ctrl.click(); terminalInstance.data('c');
  assert.equal(new TextDecoder().decode(socket.sent.at(-1)), '\x03');
  const createRoot = node('section'); let call;
  const createView = makeView({ fetch: (url, options) => { call = { url, options }; return Promise.resolve({ ok: true, status: 201, json: () => Promise.resolve({ terminal_id: 'new-id' }) }); } });
  await createView.create(createRoot, 'thread-new');
  assert.equal(call.url, '/threads/thread-new/terminals');
  assert.equal(call.options.method, 'POST');
  assert.equal(JSON.parse(call.options.body).kind, 'shell');
  assert.equal(FakeSocket.instances.at(-1).url, 'wss://example.test/threads/thread-new/terminals/new-id');
  console.log('terminal view: auth, binary IO, resize, lease, exit, accessories, and create passed');
}
FakeTerminal.last = null;
main().catch(error => { console.error(error); process.exitCode = 1; });
