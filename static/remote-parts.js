// OpenCode reply blocks: the ordered parts of a remote reply (prose, thinking,
// tool calls) kept as data, drawn as separate blocks in one message, and
// reduced to the prose for speech.
(function (root, factory) {
  'use strict';
  var api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.RemoteParts = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // --- Parts as data ---

  // Splits the prompt stream (one JSON object per line) into events.
  function createEventReader(onEvent) {
    var pending = '';
    function line(text) {
      if (!text.trim()) return;
      var event;
      try { event = JSON.parse(text); } catch (e) { return; }
      if (event && typeof event === 'object') onEvent(event);
    }
    return {
      push: function (chunk) {
        var lines = (pending + chunk).split('\n');
        pending = lines.pop();
        lines.forEach(line);
      },
      end: function () { line(pending); pending = ''; }
    };
  }

  // The part an event belongs to. Events without an id continue the last part
  // of their type; anything else starts a new one.
  function partFor(parts, type, id) {
    var last = parts[parts.length - 1];
    if (!id) {
      if (last && last.type === type && type !== 'tool') return last;
    } else {
      for (var i = parts.length - 1; i >= 0; i--) {
        if (parts[i].type === type && parts[i].id === id) return parts[i];
      }
    }
    // Thinking is over once the reply moves on.
    if (last && last.type === 'thinking') last.running = false;
    var part = { type: type, id: id || '' };
    if (type === 'text' || type === 'thinking') part.text = '';
    parts.push(part);
    return part;
  }

  function applyEvent(parts, event) {
    switch (event.type) {
      case 'text':
        partFor(parts, 'text', event.id).text += event.delta || '';
        return;
      case 'thinking': {
        var thinking = partFor(parts, 'thinking', event.id);
        if (event.delta) {
          thinking.text += event.delta;
          thinking.running = true;
        }
        if (event.ms != null) {
          thinking.ms = event.ms;
          thinking.running = false;
        }
        return;
      }
      case 'tool': {
        var tool = partFor(parts, 'tool', event.id);
        ['name', 'title', 'status', 'command', 'output'].forEach(function (key) {
          if (event[key] != null) tool[key] = event[key];
        });
        return;
      }
      case 'permission': {
        var permission = partFor(parts, 'permission', event.id);
        permission.title = event.title || '';
        permission.detail = event.detail || '';
        return;
      }
      case 'error':
        partFor(parts, 'error', '').text = event.message || 'OpenCode error';
        return;
      case 'note':
        partFor(parts, 'note', '').text = event.message || '';
        return;
    }
  }

  function isVisible(part) {
    if (part.type === 'text') return !!String(part.text || '').trim();
    if (part.type === 'thinking') return !!part.running || !!String(part.text || '').trim();
    return true;
  }

  // Speech gets the prose only. Prose followed by another block is complete,
  // so it is closed as a sentence and can be spoken before more text arrives.
  function speakable(parts) {
    var shown = parts.filter(isVisible);
    var out = [];
    shown.forEach(function (part, i) {
      if (part.type !== 'text') return;
      var text = part.text.trim();
      if (i < shown.length - 1) {
        if (/[:,;]$/.test(text)) text = text.slice(0, -1) + '.';
        else if (/([\p{L}\p{N})*_]|[^`]`)$/u.test(text)) text += '.';
      }
      out.push(text);
    });
    return out.join('\n\n');
  }

  function duration(ms) {
    if (ms < 1000) return Math.round(ms) + 'ms';
    var seconds = ms / 1000;
    if (seconds < 60) return seconds.toFixed(1) + 's';
    return Math.floor(seconds / 60) + 'm ' + Math.round(seconds % 60) + 's';
  }

  // Reasoning summaries open with their subject as a bold line.
  function thinkingTitle(text) {
    var match = /^\s*\*\*([^*\n]+)\*\*\s*/.exec(text || '');
    return match
      ? { title: match[1].trim(), body: text.slice(match[0].length) }
      : { title: '', body: text || '' };
  }

  var SHELL_TOOLS = ['bash', 'shell'];
  var DIFF_TOOLS = ['edit', 'write', 'apply_patch', 'patch', 'multiedit'];
  var TOOL_ICONS = {
    read: '→', list: '→', skill: '→', glob: '✱', grep: '✱', edit: '←', write: '←', apply_patch: '←',
    webfetch: '%', websearch: '◈', codesearch: '◇', task: '│', todowrite: '☰'
  };

  function isShell(part) { return part.command != null || SHELL_TOOLS.indexOf(part.name) !== -1; }

  // --- Blocks ---

  // deps: document, setMarkdown(element, text)
  function createRemoteParts(deps) {
    var doc = deps.document;
    var shownParts = new WeakMap(); // message element -> parts
    var drawn = new WeakMap();      // block element -> state drawn last

    function make(tag, className, parent) {
      var el = doc.createElement(tag);
      el.className = className;
      if (parent) parent.appendChild(el);
      return el;
    }

    // One container for the blocks replaces the ordinary reply content; the
    // message's button row stays.
    function containerOf(host) {
      var existing = host.querySelector('.remote-parts');
      if (existing) return existing;
      var buttons = host.querySelector('.regenerate-container');
      Array.from(host.childNodes).forEach(function (node) {
        if (node !== buttons) host.removeChild(node);
      });
      var container = doc.createElement('div');
      container.className = 'remote-parts';
      host.insertBefore(container, buttons);
      host.classList.add('remote-reply');
      return container;
    }

    function createBlock(part) {
      if (part.type === 'text') return { el: make('div', 'ai-message-text') };
      if (part.type !== 'thinking' && part.type !== 'tool') return { el: make('div', 'remote-notice remote-' + part.type) };
      var el = make('details', '');
      var summary = make('summary', '', el);
      var block = {
        el: el,
        icon: make('span', 'remote-icon', summary),
        title: make('span', 'remote-title', summary),
        meta: make('span', 'remote-meta', summary),
        body: make('div', 'remote-body', el)
      };
      // A block with nothing inside does not open.
      summary.addEventListener('click', function (e) { if (!block.content) e.preventDefault(); });
      el.addEventListener('toggle', function () { drawBody(block); });
      return block;
    }

    // Collapsed bodies are drawn when opened.
    function drawBody(block) {
      if (!block.el.open || block.drawnContent === block.content) return;
      block.drawnContent = block.content;
      if (block.mode === 'markdown') {
        deps.setMarkdown(block.body, block.content);
      } else if (block.mode === 'diff') {
        block.body.textContent = '';
        block.content.split('\n').forEach(function (text) {
          var kind = /^\+(?!\+\+)/.test(text) ? ' add' : /^-(?!--)/.test(text) ? ' del' : '';
          make('div', 'remote-line' + kind, block.body).textContent = text || ' ';
        });
      } else {
        block.body.textContent = block.content;
      }
    }

    function setBlock(block, state) {
      block.el.className = 'remote-block ' + state.kind + (state.running ? ' running' : '')
        + (state.failed ? ' failed' : '') + (state.content ? '' : ' plain');
      block.icon.textContent = state.icon;
      block.title.textContent = state.title;
      block.meta.textContent = state.meta;
      block.mode = state.mode;
      block.content = state.content;
      drawBody(block);
    }

    function drawThinking(block, part) {
      var parsed = thinkingTitle(part.text);
      var label = part.running ? 'Thinking' : 'Thought';
      setBlock(block, {
        kind: 'remote-thinking', running: part.running, icon: '',
        title: parsed.title ? label + ': ' + parsed.title : label,
        meta: !part.running && part.ms ? duration(part.ms) : '',
        mode: 'markdown', content: parsed.body.trim()
      });
    }

    function drawTool(block, part) {
      var shell = isShell(part);
      var title = shell && part.command ? part.command : part.title || part.name || 'tool';
      setBlock(block, {
        kind: shell ? 'remote-shell' : 'remote-tool',
        running: part.status === 'running', failed: part.status === 'error',
        icon: shell ? '$' : TOOL_ICONS[part.name] || '⚙',
        title: title, meta: part.status === 'error' ? 'failed' : '',
        mode: DIFF_TOOLS.indexOf(part.name) !== -1 && part.status !== 'error' ? 'diff' : 'text',
        content: String(part.output || '').replace(/\s+$/, '')
      });
    }

    var FIELDS = ['text', 'running', 'ms', 'name', 'title', 'status', 'command', 'output', 'detail'];

    function draw(block, part) {
      var state = FIELDS.map(function (key) { return part[key]; });
      var before = drawn.get(block.el);
      if (before && state.every(function (value, i) { return value === before[i]; })) return;
      drawn.set(block.el, state);
      if (part.type === 'text') deps.setMarkdown(block.el, part.text);
      else if (part.type === 'thinking') drawThinking(block, part);
      else if (part.type === 'tool') drawTool(block, part);
      else if (part.type === 'permission') {
        block.el.textContent = '⚠ OpenCode is asking to ' + part.title
          + (part.detail ? ': ' + part.detail : '') + ' — approve it in OpenCode';
      } else block.el.textContent = part.text;
    }

    var blocksOf = new WeakMap(); // container -> { key: block }

    // Brings the message's blocks in line with `parts`, keeping the elements
    // of parts already shown so an opened block stays open.
    function render(host, parts) {
      var container = containerOf(host);
      var before = blocksOf.get(container) || {};
      var after = {};
      var shown = parts.filter(isVisible);
      shown.forEach(function (part, i) {
        var key = part.type + ':' + (part.id || '#' + i);
        var block = before[key] || createBlock(part);
        after[key] = block;
        draw(block, part);
        if (container.children[i] !== block.el) container.insertBefore(block.el, container.children[i] || null);
      });
      while (container.children.length > shown.length) container.removeChild(container.lastChild);
      blocksOf.set(container, after);
      shownParts.set(host, parts);
    }

    function partIds(host) {
      return (shownParts.get(host) || []).map(function (part) { return part.id; }).filter(Boolean);
    }

    // The transcript holds only the latest messages, so a long reply loses
    // its first parts there. `parts` with the ones shown before them.
    function withEarlier(host, parts) {
      var shown = shownParts.get(host) || [];
      for (var i = 0; i < shown.length; i++) {
        if (parts[0].id && shown[i].id === parts[0].id) return shown.slice(0, i).concat(parts);
      }
      return parts;
    }

    return { render: render, partIds: partIds, withEarlier: withEarlier };
  }

  return {
    createEventReader: createEventReader,
    applyEvent: applyEvent,
    speakable: speakable,
    createRemoteParts: createRemoteParts
  };
}));
