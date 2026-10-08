(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) module.exports = factory();
  else root.ChatWorkspacePanel = factory();
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var ERRORS = {
    workspace_limit: 'Workspace limit reached. Delete a workspace before creating another.',
    confirmation_mismatch: 'The workspace name did not match. Nothing was deleted.',
    revision_conflict: 'This workspace changed. Reload the list and try again.',
    workspaces_forbidden: 'Workspaces are not available for this account.',
    workspaces_unavailable: 'Workspaces are temporarily unavailable. Try again later.',
    invalid_workspace: 'Enter a valid workspace name and privacy level.'
  };

  function createWorkspacePanel(deps) {
    deps = deps || {};
    var doc = deps.document || document;
    var fetcher = deps.fetch || (typeof fetch === 'function' ? fetch : null);
    var keyFactory = deps.idempotencyKey || function () { return globalThis.crypto.randomUUID(); };
    var container = deps.container;
    var picker = deps.picker;
    var workspaces = [];
    var selectedWorkspace = null;
    var statusLine = null;

    function value(fn) { return typeof fn === 'function' ? fn() || '' : ''; }
    function node(tag, cls) { var el = doc.createElement(tag); if (cls) el.className = cls; return el; }
    function text(parent, content) { parent.appendChild(doc.createTextNode(String(content == null ? '' : content))); return parent; }
    function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); el.textContent = ''; }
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
    function failed(error) { message(error && error.message || 'Request failed'); return false; }

    function selectionChanged() {
      selectedWorkspace = workspaces.find(function (workspace) { return workspace.id === picker.value; }) || null;
      if (typeof deps.onChange === 'function') deps.onChange(selectedWorkspace);
    }
    function renderPicker() {
      if (!picker) return;
      var selectedId = picker.value;
      clear(picker);
      var empty = node('option');
      empty.value = '';
      text(empty, 'No workspace');
      picker.appendChild(empty);
      workspaces.forEach(function (workspace) {
        var option = node('option');
        option.value = workspace.id;
        option.setAttribute('data-privacy', workspace.privacy);
        text(option, workspace.name);
        picker.appendChild(option);
      });
      picker.value = workspaces.some(function (workspace) { return workspace.id === selectedId; }) ? selectedId : '';
      selectionChanged();
    }
    function render() {
      if (!container) { renderPicker(); return; }
      var previous = statusLine && statusLine.textContent;
      clear(container);
      statusLine = node('div', 'small text-hint mb-1');
      statusLine.setAttribute('role', 'status');
      if (previous) text(statusLine, previous);
      container.appendChild(statusLine);
      workspaces.forEach(function (workspace) {
        var row = node('div', 'd-flex align-items-center justify-content-between small mb-1');
        text(row, workspace.name + ' · ' + workspace.privacy);
        var button = node('button', 'btn btn-sm btn-outline-danger');
        button.type = 'button';
        text(button, 'Delete');
        button.addEventListener('click', function () {
          var confirmName = typeof deps.prompt === 'function' ? deps.prompt('Type the workspace name to delete ' + workspace.name) : null;
          if (confirmName == null) return;
          request('DELETE', '/workspaces/' + encodeURIComponent(workspace.id), {
            expected_revision: workspace.revision,
            confirm_name: confirmName
          }).then(function () { message('Workspace deleted.'); return load(); }).catch(failed);
        });
        row.appendChild(button);
        container.appendChild(row);
      });
      var form = node('div', 'mt-2');
      var name = node('input', 'form-control form-control-sm mb-1');
      name.type = 'text';
      name.placeholder = 'Workspace name';
      name.setAttribute('aria-label', 'Workspace name');
      form.appendChild(name);
      var privacy = node('select', 'form-select form-select-sm mb-1');
      privacy.setAttribute('aria-label', 'Workspace privacy');
      ['private', 'standard', 'non_private'].forEach(function (level) {
        var option = node('option');
        option.value = level;
        text(option, level === 'private' ? 'Private' : level === 'standard' ? 'Standard' : 'Non-private');
        privacy.appendChild(option);
      });
      form.appendChild(privacy);
      var create = node('button', 'btn btn-sm btn-primary');
      create.type = 'button';
      text(create, 'Create workspace');
      create.addEventListener('click', function () {
        var workspaceName = name.value.trim();
        if (!workspaceName) { message('Enter a workspace name.'); return; }
        request('POST', '/workspaces', { name: workspaceName, privacy: privacy.value }).then(function () {
          message('Workspace created.');
          name.value = '';
          return load();
        }).catch(failed);
      });
      form.appendChild(create);
      container.appendChild(form);
      renderPicker();
    }
    function load() {
      return request('GET', '/workspaces').then(function (result) {
        workspaces = result && Array.isArray(result.workspaces) ? result.workspaces : [];
        render();
        return workspaces;
      }).catch(failed);
    }
    if (picker) picker.addEventListener('change', selectionChanged);
    if (container) container.hidden = false;
    return { load: load, selected: function () { return selectedWorkspace; }, onChange: function (callback) { deps.onChange = callback; } };
  }

  return { createWorkspacePanel: createWorkspacePanel };
}));
