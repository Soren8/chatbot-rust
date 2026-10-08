(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) module.exports = factory();
  else root.ChatThreadRenderer = factory();
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';
  function createThreadRenderer(deps) {
    deps = deps || {};
    var doc = deps.document, renderMarkdown = deps.renderMarkdown || function (text) { return doc.createTextNode(String(text || '')); };
    var diffView = deps.diffView, requestFrame = deps.requestFrame || function (fn) { return fn(); };
    var cards = new Map(), sections = new Map(), queued = null;
    function textNode(value) { return doc.createTextNode(String(value == null ? '' : value)); }
    function addText(parent, value) { parent.appendChild(textNode(value)); }
    function node(tag, cls) { var n = doc.createElement(tag); if (cls) n.className = cls; return n; }
    function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); n.textContent = ''; }
    function safeUrl(value) {
      try { var u = new URL(String(value)); return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : null; }
      catch (_) { return null; }
    }
    function format(value) { try { return JSON.stringify(value, null, 2); } catch (_) { return String(value); } }
    function itemText(item) {
      switch (item.type) {
        case 'user_message': return (item.content || []).map(function (x) { return x.text || x.path || '[image]'; }).join('\n') + (item.kind && item.kind !== 'initial' ? ' · ' + item.kind : '');
        case 'agent_message': return item.text || item.delta_buffer || '';
        case 'reasoning': return 'Thought' + (item.duration_ms == null ? '' : ' for ' + item.duration_ms + ' ms') + ((item.summary || [])[0] ? ' · ' + item.summary[0] : '');
        case 'plan': var steps = item.steps || []; var done = steps.filter(function (s) { return s.status === 'completed'; }).length; return done + '/' + steps.length + (steps.filter(function (s) { return s.status === 'in_progress'; })[0] ? ' · ' + steps.filter(function (s) { return s.status === 'in_progress'; })[0].step : '');
        case 'command_execution': return '$ ' + (item.command || '') + (item.exit_code == null ? '' : ' · exit ' + item.exit_code) + (item.duration_ms == null ? '' : ' · ' + item.duration_ms + ' ms') + (item.sandbox && item.sandbox.profile ? ' · ' + item.sandbox.profile : '');
        case 'file_change': return (item.changes || []).map(function (c) { return c.path; }).join(', ');
        case 'mcp_tool_call': return (item.server || '') + '.' + (item.tool || '') + ' · ' + (item.status || '');
        case 'tool_call': return (item.namespace ? item.namespace + '.' : '') + (item.tool || '') + ' · ' + (item.status || '');
        case 'web_search': return (item.query || '') + ' · ' + ((item.results || []).length) + ' results';
        case 'image_view': return item.path || 'Image';
        case 'approval': return (item.decision || 'Pending') + (item.decided_by ? ' · ' + item.decided_by : '');
        case 'user_input_request': return item.answers ? 'Answered' : 'Pending input';
        case 'subagent_call': return (item.states || []).map(function (s) { return s.path + ' · ' + s.status; }).join(', ');
        case 'context_compaction': return 'Context compacted: ' + (item.tokens_before == null ? '?' : item.tokens_before) + ' → ' + (item.tokens_after == null ? '?' : item.tokens_after) + ' tokens';
        case 'review': return ((item.review && item.review.findings) || []).length + ' findings';
        case 'hook': return String(item.event || '') + ' · ' + (item.status || '');
        case 'terminal_session': return (item.title || 'Terminal') + ' · ' + (item.status || '') + ' · open';
        case 'notice': return String(item.level || 'info') + ' · ' + (item.text || '');
        default: return null;
      }
    }
    function kindLabel(type) { return String(type || 'unknown').replace(/_/g, ' '); }
    function ansi(parent, value) {
      var fg = '', bg = '', parts = String(value || '').split(/\u001b\[([0-9;]*)m/);
      for (var i = 0; i < parts.length; i++) {
        if (i % 2 === 0) {
          if (parts[i]) {
            var classes = []; if (fg) classes.push('ansi-fg-' + fg); if (bg) classes.push('ansi-bg-' + bg);
            var span = node('span', classes.join(' ')); span.appendChild(textNode(parts[i])); parent.appendChild(span);
          }
        } else {
          var codes = parts[i] === '' ? [0] : parts[i].split(';').map(Number);
          codes.forEach(function (code) {
            if (code === 0) { fg = ''; bg = ''; }
            else if (code === 39) fg = '';
            else if (code === 49) bg = '';
            else if ((code >= 30 && code <= 37) || (code >= 90 && code <= 97)) fg = String(code);
            else if ((code >= 40 && code <= 47) || (code >= 100 && code <= 107)) bg = String(code);
          });
        }
      }
    }
    function updateCard(record, item, first) {
      var body = record.body, type = item.type, value = itemText(item), output = item.output && item.output.text || (item.output_buffers && Object.values(item.output_buffers).join('')) || '';
      if (type === 'agent_message') {
        if (item.status !== 'completed') {
          if (!record.streamText || record.agentMode !== 'stream') { clear(body); record.streamText = textNode(value); body.appendChild(record.streamText); }
          else record.streamText.data = String(value || '');
          record.agentMode = 'stream';
        } else if (record.agentMode !== 'markdown') {
          clear(body); var markdown = renderMarkdown(value || ''); if (markdown) body.appendChild(markdown);
          record.agentMode = 'markdown'; record.streamText = null;
        }
        record.version = item; return;
      }
      if (type === 'command_execution') {
        var oldOutput = record.commandOutput;
        if (!first && item.status === 'in_progress' && record.commandPre && output.indexOf(oldOutput || '') === 0) {
          if (output.length > (oldOutput || '').length) ansi(record.commandPre, output.slice((oldOutput || '').length));
        } else {
          clear(body); record.commandPre = node('pre', 'command-output'); ansi(record.commandPre, output); body.appendChild(record.commandPre);
        }
        if (record.commandMeta && record.commandMeta.parentNode) body.removeChild(record.commandMeta);
        record.commandMeta = textNode(value || ''); record.commandMeta.className = 'command-metadata'; body.appendChild(record.commandMeta);
        record.commandOutput = output; record.version = item; return;
      }
      clear(body);
      if (type === 'file_change') {
        addText(body, value || '');
        if (record.expanded && diffView) (item.changes || []).forEach(function (change) { body.appendChild(diffView.render(doc, diffView.parse(change.unified_diff || ''), {})); });
      } else if (type === 'plan') {
        addText(body, value || '');
        if (record.expanded) (item.steps || []).forEach(function (step) { var row = node('div', 'plan-step plan-' + step.status); addText(row, (step.status === 'completed' ? '✓ ' : '○ ') + step.step); body.appendChild(row); });
      } else if (type === 'web_search' && record.expanded) {
        addText(body, value || ''); (item.results || []).forEach(function (result) { var title = result.title || result.url || 'Result', href = safeUrl(result.url); if (href) { var a = node('a', 'search-result'); a.setAttribute('href', href); a.appendChild(textNode(title)); body.appendChild(a); } else addText(body, title); });
      } else {
        if (type === 'unknown' || !value) value = kindLabel(type) + '\n' + format(item);
        if (type === 'mcp_tool_call' || type === 'tool_call' || type === 'approval' || type === 'user_input_request' || type === 'review') {
          if (record.expanded) value += '\n' + format(item.arguments || item.request || item.questions || item.review || item.output || {});
        }
        addText(body, value);
      }
      record.version = item;
    }
    function makeCard(item) {
      var article = node('article', 'thread-item thread-item-' + (item.type || 'unknown')); article.setAttribute('data-item-id', String(item.id));
      var head = node('h3', 'thread-item-heading'), body = node('div', 'thread-item-body');
      var expanded = ['agent_message', 'approval', 'user_input_request'].indexOf(item.type) !== -1 || item.status === 'failed', toggle = null;
      if (!expanded) { toggle = node('button', 'thread-item-toggle'); toggle.type = 'button'; toggle.setAttribute('aria-expanded', 'false'); toggle.appendChild(textNode(kindLabel(item.type) + ' · show')); body.setAttribute('hidden', ''); head.appendChild(toggle); }
      else head.appendChild(textNode(kindLabel(item.type)));
      article.appendChild(head); article.appendChild(body);
      var record = { el: article, version: null, body: body, textNode: null, toggle: toggle, expanded: expanded };
      if (toggle) toggle.addEventListener && toggle.addEventListener('click', function () {
        record.expanded = toggle.getAttribute('aria-expanded') !== 'true'; toggle.setAttribute('aria-expanded', record.expanded ? 'true' : 'false');
        if (record.expanded) body.removeAttribute && body.removeAttribute('hidden'); else body.setAttribute('hidden', '');
        updateCard(record, record.version, false);
      });
      updateCard(record, item, true); return record;
    }
    function sectionFor(turn) {
      var key = String(turn.id), record = sections.get(key);
      if (!record) { var el = node('section', 'thread-turn'); el.setAttribute('data-turn-id', key); var header = node('header', 'thread-turn-header'); el.appendChild(header); record = { el: el, header: header }; sections.set(key, record); }
      var summary = turn.summary || {}, label = (summary.status || 'Turn') + (summary.duration_ms == null ? '' : ' · ' + summary.duration_ms + ' ms');
      var usage = summary.usage || summary.token_usage;
      if (usage && typeof usage.total_tokens === 'number') label += ' · ' + usage.total_tokens + ' tokens';
      clear(record.header); addText(record.header, label); return record;
    }
    function renderNow(container, state) {
      var turns = state && state.turns || [], items = state && state.items || {}, seenCards = new Set(), seenTurns = new Set();
      turns.forEach(function (turn) {
        var turnRecord = sectionFor(turn), section = turnRecord.el, desired = [turnRecord.header]; seenTurns.add(String(turn.id));
        (turn.item_ids || []).forEach(function (id) {
          var item = items[id]; if (!item) return; var key = String(id), record = cards.get(key);
          seenCards.add(key);
          if (!record) { record = makeCard(item); cards.set(key, record); }
          else if (record.version !== item) updateCard(record, item, false);
          desired.push(record.el);
        });
        section.children.slice().forEach(function (child) { if (desired.indexOf(child) === -1) section.removeChild(child); });
        desired.forEach(function (child) { section.appendChild(child); });
        container.appendChild(section);
      });
      cards.forEach(function (record, key) { if (!seenCards.has(key)) { if (record.el.parentNode) record.el.parentNode.removeChild(record.el); cards.delete(key); } });
      sections.forEach(function (record, key) { if (!seenTurns.has(key)) { if (record.el.parentNode) record.el.parentNode.removeChild(record.el); sections.delete(key); } });
    }
    function render(container, state) {
      queued = { container: container, state: state };
      requestFrame(function () { if (queued) { var job = queued; queued = null; renderNow(job.container, job.state); } });
    }
    return { render: render };
  }
  return { createThreadRenderer: createThreadRenderer };
}));
