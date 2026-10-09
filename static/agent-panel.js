(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) module.exports = factory(typeof globalThis !== 'undefined' ? globalThis : this);
  else root.ChatAgentPanel = factory(root);
}(typeof globalThis !== 'undefined' ? globalThis : this, function (root) {
  'use strict';

  function createAgentPanel(deps) {
    deps = deps || {};
    var doc = deps.document || document;
    var win = deps.window || (typeof window !== 'undefined' ? window : null);
    var fetcher = deps.fetch || (typeof fetch === 'function' ? fetch : null);
    var storage = deps.storage || (win && win.localStorage);
    var toggle = doc.getElementById('agents-toggle');
    var panel = doc.getElementById('agent-area');
    var chat = doc.getElementById('chat-area');
    var view = null;
    var repositoryPanel = null;
    var workspacePanel = null;
    var terminalView = null;
    var selectedThreadId = null;
    var opened = false;

    function persist(value) {
      try { if (storage) storage.setItem('agentPanelOpen', value ? 'true' : 'false'); } catch (_) {}
    }
    function restore() {
      try { return storage && storage.getItem('agentPanelOpen') === 'true'; } catch (_) { return false; }
    }
    function idempotencyKey() {
      if (win && win.crypto && typeof win.crypto.randomUUID === 'function') return win.crypto.randomUUID();
      return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function (c) {
        var r = Math.random() * 16 | 0;
        return (c === 'x' ? r : (r & 3 | 8)).toString(16);
      });
    }
    function buildView() {
      if (view) return view;
      var modelSelect = doc.getElementById('agent-model');
      var sourceModels = doc.getElementById('modelSelect');
      if (modelSelect && sourceModels && sourceModels.options) {
        for (var i = 0; i < sourceModels.options.length; i++) {
          var option = doc.createElement('option');
          option.value = sourceModels.options[i].value;
          option.textContent = sourceModels.options[i].textContent;
          modelSelect.appendChild(option);
        }
      }
      var state = root.ChatThreadState;
      var syncFactory = root.ChatThreadSync;
      var rendererFactory = root.ChatThreadRenderer;
      var approvalsFactory = root.ChatApprovals;
      var terminalButton = doc.getElementById('agent-terminal-button');
      var terminalContainer = doc.getElementById('agent-terminal');
      var terminalFactory = root.ChatTerminalView;
      if (terminalFactory && terminalButton && terminalContainer) {
        terminalView = terminalFactory.createTerminalView({
          document: doc,
          WebSocket: win && win.WebSocket,
          Terminal: win && win.Terminal,
          FitAddon: win && win.FitAddon,
          WebLinksAddon: win && win.WebLinksAddon,
          location: win && win.location,
          fetch: fetcher,
          csrfToken: function () { return csrf && csrf.getAttribute('content') || ''; },
          encKey: function () { return win && win.EncKey && win.EncKey.getKeyForRequestSync() || ''; }
        });
        terminalButton.addEventListener('click', function () {
          if (selectedThreadId) terminalView.create(terminalContainer, selectedThreadId).catch(function (error) {
            terminalContainer.textContent = error && error.message || 'Unable to create terminal';
          });
        });
      }
      var runtimeSelect = doc.getElementById('agent-runtime');
      if (runtimeSelect && modelSelect) {
        runtimeSelect.addEventListener('change', function () {
          var harnessDefault = null;
          for (var j = 0; j < modelSelect.children.length; j++) if (modelSelect.children[j].value === '') harnessDefault = modelSelect.children[j];
          if (runtimeSelect.value === 'native') {
            if (harnessDefault) modelSelect.removeChild(harnessDefault);
            if (modelSelect.children.length) modelSelect.value = modelSelect.children[0].value;
          } else {
            if (!harnessDefault) {
              harnessDefault = doc.createElement('option');
              harnessDefault.value = '';
              harnessDefault.textContent = 'Harness default';
              modelSelect.insertBefore ? modelSelect.insertBefore(harnessDefault, modelSelect.firstChild) : modelSelect.appendChild(harnessDefault);
            }
            modelSelect.value = '';
          }
        });
      }
      var repositoryContainer = doc.getElementById('agent-repository');
      repositoryPanel = root.ChatRepositoryPanel && repositoryContainer && root.ChatRepositoryPanel.createRepositoryPanel({
        document: doc,
        fetch: fetcher,
        container: repositoryContainer,
        idempotencyKey: idempotencyKey,
        csrfToken: function () { return csrf && csrf.getAttribute('content') || ''; },
        encKey: function () { return win && win.EncKey && win.EncKey.getKeyForRequestSync() || ''; }
      });
      var workspaceContainer = doc.getElementById('agent-workspaces');
      var workspacePicker = doc.getElementById('agent-workspace');
      workspacePanel = root.ChatWorkspacePanel && workspaceContainer && root.ChatWorkspacePanel.createWorkspacePanel({
        document: doc,
        fetch: fetcher,
        container: workspaceContainer,
        picker: workspacePicker,
        idempotencyKey: idempotencyKey,
        csrfToken: function () { return csrf && csrf.getAttribute('content') || ''; },
        encKey: function () { return win && win.EncKey && win.EncKey.getKeyForRequestSync() || ''; },
        prompt: win && win.prompt ? win.prompt.bind(win) : undefined
      });
      if (workspacePanel) workspacePanel.load();
      var renderer = rendererFactory && rendererFactory.createThreadRenderer({
        document: doc,
        diffView: root.ChatDiffView,
        renderMarkdown: function (value) {
          var node = doc.createElement('span');
          node.textContent = value;
          return node;
        }
      });
      var approvals = approvalsFactory && approvalsFactory.createApprovals({ document: doc, fetch: fetcher, idempotencyKey: idempotencyKey });
      var csrf = doc.querySelector && doc.querySelector('meta[name="csrf-token"]');
      var reducer = state && function (current, event) { return state.reduce(current, event); };
      var threadFetch = function (url, options) {
        if ((!options || options.method === 'GET') && typeof url === 'string') {
          var match = url.match(/^\/threads\/([^/?]+)$/);
          if (match) selectedThreadId = decodeURIComponent(match[1]);
        }
        return fetcher(url, options);
      };
      view = root.ChatThreadView.createThreadView({
        document: doc,
        window: win,
        fetch: threadFetch,
        idempotencyKey: idempotencyKey,
        csrfToken: csrf && csrf.getAttribute('content'),
        threadList: doc.getElementById('agent-thread-list'),
        threadTree: doc.getElementById('agent-thread-tree'),
        breadcrumb: doc.getElementById('agent-breadcrumb'),
        timeline: doc.getElementById('agent-timeline'),
        approvalBanner: doc.getElementById('agent-approvals'),
        metadata: doc.getElementById('agent-metadata'),
        status: doc.getElementById('agent-status'),
        composer: doc.getElementById('agent-message'),
        composerContainer: doc.getElementById('agent-message') && doc.getElementById('agent-message').parentNode,
        sendButton: doc.getElementById('agent-send'),
        stopButton: doc.getElementById('agent-stop'),
        newThreadButton: doc.getElementById('agent-new-thread'),
        newThreadForm: doc.getElementById('agent-new-thread-form'),
        renderer: renderer,
        approvals: approvals,
        confirm: win && win.confirm ? win.confirm.bind(win) : undefined,
        createSync: syncFactory && reducer ? function (callbacks) {
          var onState = repositoryPanel ? function (next) {
            callbacks.onState(next);
            repositoryPanel.render(selectedThreadId, next);
          } : callbacks.onState;
          return syncFactory.createThreadSync({ fetch: fetcher, reducer: reducer, onState: onState, onError: callbacks.onError });
        } : undefined
      });
      var originalOpen = view.open;
      view.open = function (id, initialState) {
        selectedThreadId = String(id || '');
        return originalOpen.call(view, id, initialState);
      };
      return view;
    }
    function setOpen(value, save) {
      opened = !!value;
      if (panel) panel.hidden = !opened;
      if (chat) chat.hidden = opened;
      if (toggle) toggle.setAttribute('aria-expanded', opened ? 'true' : 'false');
      if (save) persist(opened);
      if (opened) buildView();
      else if (view) {
        view.close();
        if (repositoryPanel) repositoryPanel.render(null, null);
      }
    }
    if (toggle) toggle.addEventListener('click', function () { setOpen(!opened, true); });
    if (win && win.addEventListener) win.addEventListener('agent-approval-open', function (event) {
      var threadId = event && event.detail && event.detail.threadId;
      if (!threadId) return;
      setOpen(true, true);
      buildView();
      if (view) view.open(threadId);
    });
    setOpen(restore(), false);
    return { open: function () { setOpen(true, true); }, openThread: function (id) { setOpen(true, true); buildView(); if (view) return view.open(id); }, close: function () { setOpen(false, true); }, state: function () { return opened; } };
  }

  function ready() {
    if (typeof document === 'undefined' || !document.getElementById('agents-toggle')) return;
    var start = function () {
      if (!root.ChatThreadView) return;
      root.ChatAgentPanelInstance = createAgentPanel({ document: document, window: root, fetch: root.fetch, storage: root.localStorage });
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, { once: true });
    else start();
  }
  ready();
  return { createAgentPanel: createAgentPanel };
}));
