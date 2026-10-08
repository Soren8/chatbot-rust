(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) module.exports = factory();
  else root.ChatApprovals = factory();
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  function createApprovals(deps) {
    deps = deps || {};
    var doc = deps.document;
    var fetcher = deps.fetch || (typeof fetch === 'function' ? fetch : null);
    var keyFactory = deps.idempotencyKey || function () { return globalThis.crypto.randomUUID(); };
    var onResolved = deps.onResolved || function () {};
    var busy = Object.create(null), activeActions = Object.create(null);

    function node(tag, className) {
      var element = doc.createElement(tag);
      if (className) element.className = className;
      return element;
    }
    function addText(parent, value) {
      parent.appendChild(doc.createTextNode(String(value == null ? '' : value)));
    }
    function clear(parent) {
      while (parent.firstChild) parent.removeChild(parent.firstChild);
      parent.textContent = '';
    }
    function button(parent, label, action) {
      var element = node('button');
      element.type = 'button';
      addText(element, label);
      element.addEventListener('click', action);
      parent.appendChild(element);
      return element;
    }
    function requestId(request, fallback) {
      return String(request && (request.id || request.request_id) || fallback || '');
    }
    function pendingEntries(state) {
      var pending = state && state.pending || {};
      return Object.keys(pending).map(function (id) { return { id: id, request: pending[id] }; });
    }
    function send(threadId, request, decision, answers, isInput) {
      var id = requestId(request);
      if (!id || busy[id] || !fetcher) return Promise.resolve(false);
      busy[id] = true;
      var body = isInput ? { answers: answers } : { decision: decision };
      var route = '/threads/' + encodeURIComponent(threadId) + (isInput ? '/user_input/' : '/approvals/') + encodeURIComponent(id);
      var key = keyFactory();
      return Promise.resolve(fetcher(route, {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': String(key == null ? '' : key) },
        body: JSON.stringify(body)
      })).then(function (response) {
        if (response && response.status === 409) {
          onResolved(threadId, id, response);
          return true;
        }
        if (!response || !response.ok) throw new Error('Request failed');
        onResolved(threadId, id, response);
        return true;
      }).catch(function (error) {
        delete busy[id];
        if (activeActions[id]) activeActions[id].forEach(function (control) { control.disabled = false; });
        var errorNode = activeActions[id] && activeActions[id].error;
        if (errorNode) { clear(errorNode); addText(errorNode, error && error.message || 'Request failed'); }
        return false;
      });
    }
    function decisionButton(parent, label, threadId, request, decision) {
      var control = button(parent, label, function () {
        var controls = activeActions[id] || [];
        controls.forEach(function (item) { item.disabled = true; });
        send(threadId, request, decision, null, false);
      });
      var id = requestId(request);
      activeActions[id] = activeActions[id] || [];
      activeActions[id].push(control);
      return control;
    }
    function renderBanner(container, threadId, state) {
      clear(container);
      activeActions = Object.create(null);
      var entries = pendingEntries(state);
      entries.forEach(function (entry) {
        var request = entry.request || {}, kind = request.kind || {}, type = kind.type || request.type || '';
        var banner = node('section', 'approval-banner');
        banner.setAttribute('data-request-id', entry.id);
        var title = node('h3');
        addText(title, type === 'user_input_requested' ? 'Input requested' : type.replace(/_/g, ' ') + ' approval');
        banner.appendChild(title);
        if (type === 'exec') {
          addText(banner, (kind.argv || []).join(' ') + (kind.cwd || request.cwd ? ' · ' + (kind.cwd || request.cwd) : ''));
          if (kind.reason) { var reason = node('p'); addText(reason, kind.reason); banner.appendChild(reason); }
          decisionButton(banner, 'Approve', threadId, request, 'approved');
          decisionButton(banner, 'Approve for session', threadId, request, 'approved_for_session');
          if (kind.proposed_prefix && kind.proposed_prefix.length) decisionButton(banner, 'Always allow ' + kind.proposed_prefix.join(' '), threadId, request, { approved_amendment: { prefix: kind.proposed_prefix } });
          decisionButton(banner, 'Deny', threadId, request, { denied: { reason: null } });
          decisionButton(banner, 'Deny and stop', threadId, request, 'abort');
        } else if (type === 'patch') {
          (kind.changes || []).forEach(function (change) { var line = node('p'); addText(line, change.path || change.new_path || 'File change'); banner.appendChild(line); });
          decisionButton(banner, 'Approve', threadId, request, 'approved');
          decisionButton(banner, 'Approve for session', threadId, request, 'approved_for_session');
          decisionButton(banner, 'Deny', threadId, request, { denied: { reason: null } });
        } else if (type === 'mcp_tool') {
          addText(banner, (kind.server || '') + ' · ' + (kind.tool || ''));
          var args = node('pre'); addText(args, JSON.stringify(kind.args || {}, null, 2)); banner.appendChild(args);
          decisionButton(banner, 'Approve', threadId, request, 'approved');
          decisionButton(banner, 'Approve for session', threadId, request, 'approved_for_session');
          decisionButton(banner, 'Deny', threadId, request, { denied: { reason: null } });
        } else if (type === 'network') {
          addText(banner, kind.host || '');
          decisionButton(banner, 'Allow once', threadId, request, 'approved');
          decisionButton(banner, 'Allow host for session', threadId, request, { network_amendment: { host: kind.host, scope: 'session' } });
          decisionButton(banner, 'Deny', threadId, request, { denied: { reason: null } });
        } else if (type === 'user_input_requested') {
          var answers = [];
          (request.questions || []).forEach(function (question) {
            var group = node('fieldset'), legend = node('legend'), selected = [];
            addText(legend, question.question || ''); group.appendChild(legend);
            (question.options || []).forEach(function (option) {
              var label = node('label'), input = node('input');
              input.type = question.multi_select ? 'checkbox' : 'radio';
              input.name = 'question-' + question.id;
              input.value = option.label;
              label.appendChild(input); addText(label, option.label); group.appendChild(label);
              input.addEventListener('change', function () {
                if (input.checked) {
                  if (!question.multi_select) selected = [];
                  if (selected.indexOf(option.label) === -1) selected.push(option.label);
                } else selected = selected.filter(function (value) { return value !== option.label; });
              });
            });
            var freeText = null;
            if (question.allow_free_text) { freeText = node('input'); freeText.type = 'text'; freeText.setAttribute('aria-label', 'Other answer'); group.appendChild(freeText); }
            answers.push(function () { return { question_id: question.id, selected: selected.slice(), text: freeText && freeText.value ? freeText.value : undefined }; });
            banner.appendChild(group);
          });
          var submit = button(banner, 'Submit answers', function () {
            var controls = activeActions[id] || [];
            controls.forEach(function (control) { control.disabled = true; });
            send(threadId, request, null, answers.map(function (answer) { return answer(); }), true);
          });
          activeActions[entry.id] = activeActions[entry.id] || [];
          activeActions[entry.id].push(submit);
        }
        var error = node('p', 'approval-error');
        banner.appendChild(error);
        activeActions[entry.id] = activeActions[entry.id] || [];
        activeActions[entry.id].error = error;
        container.appendChild(banner);
      });
      return container;
    }
    function renderInbox(container, threads) {
      clear(container);
      (threads || []).slice().sort(function (a, b) {
        return Number(a.created_at_ms || a.created_at || 0) - Number(b.created_at_ms || b.created_at || 0);
      }).forEach(function (thread) {
        var pending = thread.pending || thread.pending_requests || [];
        var count = Array.isArray(pending) ? pending.length : Object.keys(pending).length;
        var item = node('article', 'approval-inbox-item');
        item.setAttribute('data-thread-id', thread.thread_id || thread.id || '');
        addText(item, (thread.title || thread.thread_title || 'Untitled thread') + ' · ' + count + ' pending');
        container.appendChild(item);
      });
      return container;
    }
    function handleKey(event) {
      if (!event || event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey) return false;
      var action = event.key === 'y' ? 'approved' : event.key === 'a' ? 'approved_for_session' : event.key === 'n' ? { denied: { reason: null } } : null;
      if (event.key === 'Escape') {
        var composer = doc.querySelector && doc.querySelector('[data-thread-composer], textarea, [contenteditable="true"]');
        if (composer && composer.focus) composer.focus();
        return !!composer;
      }
      if (!action) return false;
      var ids = Object.keys(activeActions);
      for (var i = 0; i < ids.length; i++) {
        var controls = activeActions[ids[i]];
        if (!controls || !controls.length) continue;
        var target = controls.find(function (control) {
          var label = control.textContent || '';
          return action === 'approved' ? label === 'Approve' || label === 'Allow once' : action === 'approved_for_session' ? label === 'Approve for session' : label === 'Deny';
        });
        if (target && !target.disabled) {
          target.click();
          if (event.preventDefault) event.preventDefault();
          return true;
        }
      }
      return false;
    }
    return { renderBanner: renderBanner, renderInbox: renderInbox, handleKey: handleKey };
  }
  return { createApprovals: createApprovals };
}));
