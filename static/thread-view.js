(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) module.exports = factory();
  else root.ChatThreadView = factory();
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  function isReadOnlyThread(summary) {
    return !!(summary && summary.parent_thread_id);
  }
  function buildThreadTree(summaries) {
    var byId = Object.create(null), roots = [];
    (summaries || []).forEach(function (entry) {
      var item = entry.thread || entry;
      var id = String(item.id || item.thread_id || '');
      if (!id) return;
      byId[id] = { thread: item, title: entry.title || item.title || 'Untitled thread', children: [] };
    });
    Object.keys(byId).forEach(function (id) {
      var node = byId[id], parentId = node.thread.parent_thread_id;
      if (parentId && byId[String(parentId)] && String(parentId) !== id) byId[String(parentId)].children.push(node);
      else roots.push(node);
    });
    return roots;
  }
  function createThreadView(deps) {
    deps = deps || {};
    var doc = deps.document || document;
    var fetcher = deps.fetch || (typeof fetch === 'function' ? fetch : null);
    var keyFactory = deps.idempotencyKey || function () { return globalThis.crypto.randomUUID(); };
    var csrfToken = deps.csrfToken;
    var renderer = deps.renderer;
    var approvals = deps.approvals;
    var sync = deps.sync;
    var currentId = null, current = null, threads = [], currentTurn = null, busy = false, readOnly = false;

    function node(tag, cls) { var el = doc.createElement(tag); if (cls) el.className = cls; return el; }
    function text(parent, value) { parent.appendChild(doc.createTextNode(String(value == null ? '' : value))); }
    function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); el.textContent = ''; }
    function button(parent, label, action) {
      var el = node('button'); el.type = 'button'; text(el, label);
      el.addEventListener('click', action); parent.appendChild(el); return el;
    }
    function request(method, path, body) {
      if (!fetcher) return Promise.reject(new Error('Fetch unavailable'));
      var options = { method: method, credentials: 'same-origin' };
      if (method !== 'GET') {
        options.headers = { 'Idempotency-Key': String(keyFactory()) };
        var csrf = doc.querySelector && doc.querySelector('meta[name="csrf-token"]');
        options.headers['X-CSRF-Token'] = csrfToken || (csrf && csrf.getAttribute ? csrf.getAttribute('content') : '') || '';
      }
      if (body !== undefined) {
        options.headers = options.headers || {};
        options.headers['Content-Type'] = 'application/json';
        options.body = JSON.stringify(body);
      }
      return Promise.resolve(fetcher(path, options)).then(function (response) {
        if (!response || !response.ok) {
          return Promise.resolve(response && response.json ? response.json().catch(function () { return {}; }) : {}).then(function (data) {
            throw new Error(data.error || 'Request failed' + (response ? ' (' + response.status + ')' : ''));
          });
        }
        return response.status === 204 ? {} : response.json();
      });
    }
    function state(next) {
      current = next || {};
      currentTurn = current.turns && current.turns.length ? current.turns[current.turns.length - 1] : null;
      if (view.status) {
        clear(view.status);
        var status = current.stream_error && current.stream_error.message || current.status || '';
        text(view.status, status);
      }
      if (view.approvals && approvals) {
        view.approvals.hidden = readOnly;
        if (!readOnly) approvals.renderBanner(view.approvals, currentId, current);
      }
      if (view.timeline && renderer) renderer.render(view.timeline, current);
      if (view.composerContainer) view.composerContainer.hidden = readOnly;
      else if (view.composer) view.composer.hidden = readOnly;
      if (view.sendButton) view.sendButton.hidden = readOnly;
      if (view.stopButton) view.stopButton.hidden = readOnly;
      if (view.breadcrumb) {
        clear(view.breadcrumb);
        view.breadcrumb.hidden = !readOnly || !current.thread || !current.thread.parent_thread_id;
        if (!view.breadcrumb.hidden) button(view.breadcrumb, 'Back to parent thread', function () { open(current.thread.parent_thread_id); });
      }
      renderTree();
      if (view.metadata) {
        clear(view.metadata);
        var thread = current.thread || {};
        text(view.metadata, [thread.title, thread.runtime, thread.privacy, thread.status || current.status, thread.settings && thread.settings.model].filter(Boolean).join(' · '));
      }
    }
    function renderTree() {
      if (!view.tree) return;
      clear(view.tree);
      function append(nodes, parent, depth) {
        nodes.forEach(function (entry) {
          var item = entry.thread;
          var row = node('div', 'd-flex flex-column');
          row.style.marginLeft = (depth * 12) + 'px';
          var label = (entry.title || 'Untitled thread') + ' · ' + (item.status || 'unknown');
          button(row, label, function () { open(item.id || item.thread_id); });
          parent.appendChild(row);
          append(entry.children, row, depth + 1);
        });
      }
      var roots = buildThreadTree(threads), active = null;
      function contains(entry) {
        return String(entry.thread.id || entry.thread.thread_id) === currentId || entry.children.some(contains);
      }
      roots.forEach(function (entry) { if (!active && contains(entry)) active = entry; });
      append(active ? active.children : [], view.tree, 0);
    }
    function renderThreads() {
      if (!view.list) return;
      clear(view.list);
      buildThreadTree(threads).forEach(function (entry) {
        var item = entry.thread;
        button(view.list, entry.title + ' · ' + (item.runtime || '') + ' · ' + (item.status || ''), function () { open(item.id || item.thread_id); });
      });
      renderTree();
    }
    function loadThreads() {
      return request('GET', '/threads').then(function (result) {
        threads = Array.isArray(result) ? result : result.threads || [];
        renderThreads(); return threads;
      }).catch(showError);
    }
    function showError(error) {
      if (view.status) { clear(view.status); text(view.status, error && error.message || 'Request failed'); }
      return false;
    }
    function open(id, initialState) {
      currentId = String(id);
      readOnly = false;
      if (view.status) { clear(view.status); text(view.status, 'Loading thread…'); }
      if (sync || deps.createSync) {
        if (sync) sync.close();
        sync = deps.createSync ? deps.createSync({ onState: state, onError: showError }) : sync;
        if (sync) state(sync.open(currentId, initialState));
      } else if (initialState) state(initialState);
      return request('GET', '/threads/' + encodeURIComponent(currentId)).then(function (info) {
        var threadInfo = info.thread || info;
        readOnly = isReadOnlyThread(threadInfo);
        if (current) {
          current.thread = Object.assign({}, current.thread || {}, threadInfo, { title: info.title || threadInfo.title });
          state(current);
        }
        return info;
      }).catch(showError);
    }
    function send(mode) {
      if (!currentId || readOnly || busy || !view.composer) return Promise.resolve(false);
      var value = String(view.composer.value || '');
      if (!value.trim()) return Promise.resolve(false);
      if (value.trim() === '/compact') {
        view.composer.value = '';
        return mutate('/threads/' + encodeURIComponent(currentId) + '/compact');
      }
      busy = true;
      var running = isActive(currentTurn) || (current.status || current.thread && current.thread.status) === 'running';
      var path = '/threads/' + encodeURIComponent(currentId) + (running && mode !== 'StartOrQueue' && currentTurn ? '/turns/' + encodeURIComponent(currentTurn.id) + '/steer' : '/turns');
      var body = running && mode !== 'StartOrQueue' && currentTurn ? { input: [{ type: 'text', text: value }] } : { input: [{ type: 'text', text: value }], mode: mode || (running ? 'StartOrSteer' : 'StartOrQueue') };
      view.composer.value = '';
      return mutate(path, body).finally(function () { busy = false; });
    }
    function mutate(path, body) {
      busy = true;
      return request('POST', path, body).then(function (result) {
        if (view.status) { clear(view.status); text(view.status, result.queued ? 'Queued' : 'Sent'); }
        return result;
      }).catch(showError).finally(function () { busy = false; });
    }
    function isActive(turn) {
      var status = turn && turn.summary && turn.summary.status;
      return status === 'in_progress' || status === 'awaiting_approval' || status === 'awaiting_key';
    }
    function stop() {
      if (!currentId || readOnly || !currentTurn) return Promise.resolve(false);
      return mutate('/threads/' + encodeURIComponent(currentId) + '/turns/' + encodeURIComponent(currentTurn.id) + '/interrupt');
    }
    function createThread(data) {
      var form = data || {};
      var preset = form.preset || 'Read only';
      if (preset === 'Full access' && typeof deps.confirm === 'function' && !deps.confirm('Full access allows unrestricted agent actions. Continue?')) return Promise.resolve(false);
      var settings = form.settings || { model: form.model || '' };
      var input = { runtime: form.runtime || 'native', privacy: form.privacy || 'private', custody: form.custody || 'attended', settings: settings };
      if (form.title) input.title = form.title;
      if (form.workspace_id) input.workspace_id = form.workspace_id;
      return request('POST', '/threads', input).then(function (result) { return loadThreads().then(function () { return open(result.thread && result.thread.id || result.id, result); }); }).catch(showError);
    }
    var view = { list: deps.threadList, tree: deps.threadTree, breadcrumb: deps.breadcrumb, timeline: deps.timeline, approvals: deps.approvalBanner, metadata: deps.metadata, status: deps.status, composer: deps.composer, composerContainer: deps.composerContainer, sendButton: deps.sendButton, stopButton: deps.stopButton };
    if (view.composer) {
      view.composer.addEventListener('keydown', function (event) {
        if (event.key !== 'Enter' || event.shiftKey) return;
        event.preventDefault(); send(event.altKey ? 'StartOrQueue' : 'StartOrSteer');
      });
    }
    if (deps.sendButton) deps.sendButton.addEventListener('click', function () { send('StartOrSteer'); });
    if (deps.stopButton) deps.stopButton.addEventListener('click', stop);
    if (deps.newThreadButton) deps.newThreadButton.addEventListener('click', function () { if (view.newThreadForm) view.newThreadForm.hidden = false; });
    view.newThreadForm = deps.newThreadForm;
    if (view.newThreadForm) view.newThreadForm.addEventListener('submit', function (event) {
      event.preventDefault();
      var fields = {}, elements = view.newThreadForm.elements || [];
      for (var i = 0; i < elements.length; i++) if (elements[i].name) fields[elements[i].name] = elements[i].value;
      var workspaceSelect = doc.getElementById && doc.getElementById('agent-workspace');
      var workspaceOption = workspaceSelect && workspaceSelect.options && workspaceSelect.options[workspaceSelect.selectedIndex];
      if (fields.workspace_id && workspaceOption && workspaceOption.getAttribute('data-privacy')) fields.privacy = workspaceOption.getAttribute('data-privacy');
      fields.settings = { model: fields.model || '', reasoning_effort: fields.reasoning_effort || null, collaboration_mode: fields.collaboration_mode || null };
      createThread(fields);
    });
    loadThreads();
    return { open: open, close: function () { if (sync) sync.close(); currentId = null; }, state: state, loadThreads: loadThreads, send: send, stop: stop, compact: function () { return currentId ? mutate('/threads/' + encodeURIComponent(currentId) + '/compact') : Promise.resolve(false); }, createThread: createThread, threads: function () { return threads.slice(); } };
  }
  return { createThreadView: createThreadView, buildThreadTree: buildThreadTree, isReadOnlyThread: isReadOnlyThread };
}));
