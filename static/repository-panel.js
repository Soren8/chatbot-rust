(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) module.exports = factory();
  else root.ChatRepositoryPanel = factory();
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var ERRORS = {
    github_app_not_configured: 'GitHub App installations are not configured on this server.',
    privacy_denied: 'Private threads cannot publish to public repositories.',
    workspace_not_empty: 'The thread workspace already contains files.',
    repository_already_attached: 'This thread already has a repository.',
    repository_not_attached: 'Attach a repository first.',
    repository_not_found: 'Repository not found for this connection.',
    github_unauthorized: 'GitHub rejected the connection credentials.',
    github_unavailable: 'GitHub is unavailable. Try again later.',
    invalid_repository: 'Enter a valid owner and repository name.',
    agent_runner_unavailable: 'The agent runner is not available for this account.',
    runner_unavailable: 'The agent runner is unavailable. Try again later.',
    connection_not_found: 'Connection not found. Refresh the list.',
    invalid_connection_input: 'Check the connection fields and try again.',
    connection_limit_reached: 'Connection limit reached.'
  };

  function createRepositoryPanel(deps) {
    deps = deps || {};
    var doc = deps.document || document;
    var fetcher = deps.fetch || (typeof fetch === 'function' ? fetch : null);
    var keyFactory = deps.idempotencyKey || function () { return globalThis.crypto.randomUUID(); };
    var container = deps.container;
    var connections = null;
    var attached = {};
    var threadId = null, state = null, renderedKey = null, statusLine = null;

    function value(fn) { return typeof fn === 'function' ? fn() || '' : ''; }
    function node(tag, cls) { var el = doc.createElement(tag); if (cls) el.className = cls; return el; }
    function text(parent, content) { parent.appendChild(doc.createTextNode(String(content == null ? '' : content))); return parent; }
    function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); el.textContent = ''; }
    function input(parent, label, type, cls) {
      var el = node('input', cls || 'form-control form-control-sm mb-1');
      el.type = type || 'text';
      el.placeholder = label;
      el.setAttribute('aria-label', label);
      parent.appendChild(el);
      return el;
    }
    function button(parent, label, cls, action) {
      var el = node('button', cls || 'btn btn-sm btn-outline-primary me-1');
      el.type = 'button';
      text(el, label);
      el.addEventListener('click', action);
      parent.appendChild(el);
      return el;
    }
    function message(content) {
      if (!statusLine) return;
      clear(statusLine);
      text(statusLine, content);
    }

    function request(method, path, body) {
      if (!fetcher) return Promise.reject(new Error('Fetch unavailable'));
      var options = { method: method, credentials: 'same-origin', headers: { 'X-Enc-Key': value(deps.encKey) } };
      if (method !== 'GET') {
        options.headers['Idempotency-Key'] = String(keyFactory());
        options.headers['X-CSRF-Token'] = value(deps.csrfToken);
      }
      if (body !== undefined) {
        options.headers['Content-Type'] = 'application/json';
        options.body = JSON.stringify(body);
      }
      return Promise.resolve(fetcher(path, options)).then(function (response) {
        if (!response || !response.ok) {
          return Promise.resolve(response && response.json ? response.json().catch(function () { return {}; }) : {}).then(function (data) {
            throw new Error(ERRORS[data.error] || data.message || data.error || 'Request failed' + (response ? ' (' + response.status + ')' : ''));
          });
        }
        return response.status === 204 ? {} : response.json();
      });
    }
    function threadPath(suffix) { return '/threads/' + encodeURIComponent(threadId) + suffix; }
    function failed(error) { message(error && error.message || 'Request failed'); return false; }

    function loadConnections() {
      return request('GET', '/github_connections').then(function (list) {
        connections = Array.isArray(list) ? list : [];
        renderedKey = null;
        render(threadId, state);
        return connections;
      }).catch(failed);
    }

    function repository() { return state && state.repository || attached[threadId] || null; }

    function renderAttach(parent) {
      var select = node('select', 'form-select form-select-sm mb-1');
      select.setAttribute('aria-label', 'GitHub connection');
      (connections || []).forEach(function (connection) {
        var option = node('option');
        option.value = connection.id;
        text(option, connection.name + ' (' + connection.account_login + ')');
        select.appendChild(option);
      });
      parent.appendChild(select);
      var owner = input(parent, 'Owner');
      var name = input(parent, 'Repository');
      var branch = input(parent, 'Base branch (default branch if empty)');
      button(parent, 'Attach repository', 'btn btn-sm btn-primary me-1', function () {
        if (!select.value) { message('Add a GitHub connection first.'); return; }
        var body = { connection_id: select.value, owner: owner.value.trim(), name: name.value.trim() };
        if (branch.value.trim()) body.branch = branch.value.trim();
        var target = threadId;
        message('Cloning…');
        request('POST', threadPath('/repository'), body).then(function (result) {
          attached[target] = result.repository;
          message('Attached ' + result.repository.owner + '/' + result.repository.name);
          if (target === threadId) { renderedKey = null; render(threadId, state); }
        }).catch(failed);
      });

      var add = node('details', 'mt-2');
      var summary = node('summary');
      text(summary, 'Add GitHub token');
      add.appendChild(summary);
      var label = input(add, 'Connection name');
      var login = input(add, 'Account login');
      var token = input(add, 'Token', 'password');
      button(add, 'Save connection', null, function () {
        request('POST', '/github_connections', { name: label.value.trim(), kind: 'token', account_login: login.value.trim(), token: token.value }).then(function () {
          token.value = '';
          message('Connection saved');
          return loadConnections();
        }).catch(failed);
      });
      parent.appendChild(add);
    }

    function renderAttached(parent, repo) {
      var line = node('div', 'small mb-1');
      text(line, repo.owner + '/' + repo.name + ' · ' + repo.branch + ' → ' + repo.base_branch + (repo.private ? ' · private' : ' · public'));
      parent.appendChild(line);
      var git = node('div', 'small mb-1');
      parent.appendChild(git);
      button(parent, 'Refresh status', null, function () {
        var target = threadId;
        request('GET', threadPath('/repository')).then(function (result) {
          var status = result && result.status;
          if (target !== threadId || !status) return;
          clear(git);
          text(git, [
            status.branch || 'detached HEAD',
            status.ahead == null ? 'base not fetched' : status.ahead + ' ahead · ' + status.behind + ' behind',
            status.changed ? status.changed + ' changed' : 'clean'
          ].join(' · '));
        }).catch(failed);
      });
      button(parent, 'Push branch', null, function () {
        message('Pushing…');
        request('POST', threadPath('/push'), {}).then(function (result) { message('Pushed ' + result.branch); }).catch(failed);
      });
      var form = node('div', 'mt-2');
      var title = input(form, 'Pull request title');
      var body = node('textarea', 'form-control form-control-sm mb-1');
      body.rows = 2;
      body.placeholder = 'Description';
      body.setAttribute('aria-label', 'Pull request description');
      form.appendChild(body);
      var draftLabel = node('label', 'small me-2');
      var draft = node('input', 'form-check-input me-1');
      draft.type = 'checkbox';
      draftLabel.appendChild(draft);
      text(draftLabel, 'Draft');
      form.appendChild(draftLabel);
      button(form, 'Open pull request', 'btn btn-sm btn-primary', function () {
        if (!title.value.trim()) { message('Enter a pull request title.'); return; }
        request('POST', threadPath('/pull_request'), { title: title.value.trim(), body: body.value, draft: !!draft.checked }).then(function (result) {
          title.value = '';
          body.value = '';
          message('Opened pull request #' + result.number);
        }).catch(failed);
      });
      parent.appendChild(form);
      var prs = state && state.pull_requests || [];
      if (prs.length) {
        var list = node('div', 'small mt-1');
        prs.forEach(function (pr) {
          var link = node('a', 'me-2');
          if (/^https:\/\//.test(pr.url || '')) link.href = pr.url;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          text(link, '#' + pr.number);
          list.appendChild(link);
        });
        parent.appendChild(list);
      }
    }

    function render(id, next) {
      if (id !== threadId) { threadId = id || null; renderedKey = null; statusLine = null; }
      state = next || null;
      if (!container) return;
      var repo = repository();
      var key = [threadId, repo ? repo.owner + '/' + repo.name : '', (state && state.pull_requests || []).length, connections ? connections.length : -1].join('|');
      if (key === renderedKey) return;
      renderedKey = key;
      var previous = statusLine && statusLine.textContent;
      clear(container);
      container.hidden = !threadId;
      if (!threadId) return;
      statusLine = node('div', 'small text-hint mb-1');
      statusLine.setAttribute('role', 'status');
      if (previous) text(statusLine, previous);
      container.appendChild(statusLine);
      if (repo) renderAttached(container, repo);
      else {
        if (connections === null) loadConnections();
        renderAttach(container);
      }
    }

    if (container) container.hidden = true;
    return { render: render, loadConnections: loadConnections };
  }

  return { createRepositoryPanel: createRepositoryPanel };
}));
