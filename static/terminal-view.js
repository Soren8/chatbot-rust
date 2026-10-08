(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) module.exports = factory();
  else root.ChatTerminalView = factory();
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  function createTerminalView(options) {
    options = options || {};
    var doc = options.document || (typeof document !== 'undefined' ? document : null);
    var WebSocketImpl = options.WebSocket || (typeof WebSocket !== 'undefined' ? WebSocket : null);
    var TerminalImpl = options.Terminal || (typeof Terminal !== 'undefined' ? Terminal : null);
    var FitAddonImpl = options.FitAddon || (typeof FitAddon !== 'undefined' ? FitAddon : null);
    var WebLinksAddonImpl = options.WebLinksAddon || (typeof WebLinksAddon !== 'undefined' ? WebLinksAddon : null);
    var loc = options.location || (typeof location !== 'undefined' ? location : null);
    var fetcher = options.fetch || (typeof fetch === 'function' ? fetch : null);
    var setTimer = options.setTimeout || setTimeout;
    var clearTimer = options.clearTimeout || clearTimeout;
    var container = null, socket = null, terminal = null, fitAddon = null;
    var resizeTimer = null, controlPressed = false;

    function node(tag, className) {
      var el = doc.createElement(tag);
      if (className) el.className = className;
      return el;
    }
    function text(parent, value) { parent.appendChild(doc.createTextNode(String(value == null ? '' : value))); }
    function clear(parent) { while (parent.firstChild) parent.removeChild(parent.firstChild); parent.textContent = ''; }
    function button(parent, label, action) {
      var el = node('button');
      el.type = 'button';
      text(el, label);
      el.addEventListener('click', action);
      parent.appendChild(el);
      return el;
    }
    function note(value) {
      var line = node('div', 'terminal-view-note');
      text(line, value);
      container.appendChild(line);
      return line;
    }
    function sendResize() {
      resizeTimer = null;
      if (socket && socket.readyState === 1 && terminal) {
        socket.send(JSON.stringify({ resize: [terminal.cols, terminal.rows] }));
      }
    }
    function scheduleResize() {
      if (resizeTimer !== null) clearTimer(resizeTimer);
      resizeTimer = setTimer(sendResize, 100);
    }
    function sendInput(value) {
      if (controlPressed) {
        controlPressed = false;
        if (value.length === 1) value = String.fromCharCode(value.toLowerCase().charCodeAt(0) & 31);
      }
      if (socket && socket.readyState === 1) socket.send(new TextEncoder().encode(value));
    }
    function keyButton(row, label, value) {
      button(row, label, function () {
        if (value === 'ctrl') { controlPressed = true; return; }
        sendInput(value);
      });
    }
    function close() {
      if (resizeTimer !== null) { clearTimer(resizeTimer); resizeTimer = null; }
      if (socket) { socket.close(); socket = null; }
      if (terminal) { terminal.dispose(); terminal = null; }
      fitAddon = null;
      controlPressed = false;
    }
    function open(target, threadId, terminalId) {
      close();
      container = target;
      clear(container);
      if (!TerminalImpl || !FitAddonImpl || !WebLinksAddonImpl || !WebSocketImpl) {
        text(container, 'Terminal unavailable: xterm assets could not be loaded.');
        return false;
      }
      var accessory = node('div', 'terminal-view-accessories');
      keyButton(accessory, 'Esc', '\x1b');
      keyButton(accessory, 'Tab', '\t');
      keyButton(accessory, 'Ctrl', 'ctrl');
      keyButton(accessory, '←', '\x1b[D');
      keyButton(accessory, '↑', '\x1b[A');
      keyButton(accessory, '→', '\x1b[C');
      keyButton(accessory, '↓', '\x1b[B');
      keyButton(accessory, '|', '|');
      keyButton(accessory, '~', '~');
      container.appendChild(accessory);
      var host = node('div', 'terminal-view-host');
      container.appendChild(host);
      terminal = new TerminalImpl({ convertEol: true, cursorBlink: true });
      fitAddon = new FitAddonImpl.FitAddon();
      terminal.loadAddon(fitAddon);
      terminal.loadAddon(new WebLinksAddonImpl.WebLinksAddon());
      terminal.open(host);
      terminal.onData(sendInput);
      if (typeof ResizeObserver !== 'undefined') {
        var observer = new ResizeObserver(function () {
          if (fitAddon && terminal) { fitAddon.fit(); scheduleResize(); }
        });
        observer.observe(host);
        var dispose = terminal.dispose.bind(terminal);
        terminal.dispose = function () { observer.disconnect(); dispose(); };
      }
      fitAddon.fit();
      var scheme = loc && loc.protocol === 'https:' ? 'wss:' : 'ws:';
      var url = scheme + '//' + loc.host + '/threads/' + encodeURIComponent(threadId) + '/terminals/' + encodeURIComponent(terminalId);
      socket = new WebSocketImpl(url);
      socket.binaryType = 'arraybuffer';
      socket.addEventListener('open', function () {
        socket.send(JSON.stringify({ csrf: token(), key: key() }));
        scheduleResize();
      });
      socket.addEventListener('message', function (event) {
        if (typeof event.data !== 'string') {
          terminal.write(new Uint8Array(event.data));
          return;
        }
        var message;
        try { message = JSON.parse(event.data); } catch (_) { return; }
        if (message.type === 'attached' && message.truncated) note('reattached');
        else if (message.type === 'lease' && message.holder === 'other') {
          var lease = node('div', 'terminal-view-lease');
          text(lease, 'controlled by another device ');
          button(lease, 'Take control', function () {
            if (socket && socket.readyState === 1) socket.send(JSON.stringify({ take_control: true }));
            clear(lease);
          });
          container.appendChild(lease);
        } else if (message.type === 'exited') {
          note('process exited (' + (message.code == null ? 'unknown' : message.code) + ')');
        }
      });
      return true;
    }
    function token() {
      if (typeof options.csrfToken === 'function') return options.csrfToken() || '';
      var meta = doc && doc.querySelector && doc.querySelector('meta[name="csrf-token"]');
      return meta && meta.getAttribute('content') || '';
    }
    function key() { return typeof options.encKey === 'function' ? options.encKey() || '' : ''; }
    function create(target, threadId) {
      if (!fetcher) return Promise.reject(new Error('Fetch unavailable'));
      var headers = { 'Content-Type': 'application/json', 'X-CSRF-Token': token(), 'X-Enc-Key': key() };
      return Promise.resolve(fetcher('/threads/' + encodeURIComponent(threadId) + '/terminals', {
        method: 'POST', credentials: 'same-origin', headers: headers, body: JSON.stringify({ kind: 'shell' })
      })).then(function (response) {
        if (!response || !response.ok) throw new Error('Unable to create terminal');
        return response.json();
      }).then(function (result) {
        if (!result || !result.terminal_id) throw new Error('Terminal response missing terminal_id');
        open(target, threadId, result.terminal_id);
        return result;
      });
    }
    function kill() {
      if (!container || !socket) return Promise.resolve(false);
      var match = socket.url.match(/\/threads\/([^/]+)\/terminals\/([^/?]+)/);
      if (!match || !fetcher) return Promise.resolve(false);
      var threadId = decodeURIComponent(match[1]), terminalId = decodeURIComponent(match[2]);
      return Promise.resolve(fetcher('/threads/' + encodeURIComponent(threadId) + '/terminals/' + encodeURIComponent(terminalId) + '/kill', {
        method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF-Token': token(), 'X-Enc-Key': key() }
      })).then(function (response) { return !!(response && response.ok); });
    }
    return { open: open, create: create, close: close, kill: kill };
  }
  return { createTerminalView: createTerminalView };
}));
