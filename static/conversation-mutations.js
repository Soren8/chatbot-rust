(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.ChatConversationMutations = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Owned conversation mutations: reset, rename/delete set, delete/fork a
  // turn, and system prompt/memory saves. Each binds to its initiating set
  // and generation, adopts the authoritative version from a version
  // conflict and retries once against the same target, and stays silent
  // once the selection has moved on. Chat keeps the DOM event wiring.
  //
  // deps: $, querySelectorAll(selector), request(url, init),
  // withCsrf(headers), setContext (ChatConversationState.createSetContext),
  // conversationState (ChatConversationState), historyWindow,
  // getAppData(), getLoadSets() -> loadSets|null, appendMessage(text, cls),
  // refreshSession(), redirectHomeOnAuthFailure(), liveUserPairIndex(el),
  // isLocalOnlyTurn(el), removeLocalOnlyTurn($user),
  // reindexUserPairIndices(), updateLoadOlderBar(), console.

  function createConversationMutations(deps) {
    var CS = deps.conversationState;
    var ctx = deps.setContext;

    function $(selector) { return deps.$(selector); }
    function appendMessage(text, cls) { return deps.appendMessage(text, cls); }
    function withCsrf(headers) { return deps.withCsrf(headers); }
    function request(url, init) { return deps.request(url, init); }
    function snapshotTarget() { return CS.snapshotSetIdentity(ctx.currentSetIdentity()); }

    /** Sync CAS version from a 409 body and retry. Never ask the user to reload —
     *  Capacitor / embedded clients cannot depend on a page refresh. */
    function handleVersionConflict(response, data, retryFn) {
      if (data) {
        ctx.applySetVersion(
          data.current_version != null ? data.current_version : data.version,
          data.set_id,
          { allowRewind: true }
        );
      }
      if (typeof retryFn === 'function') {
        return Promise.resolve().then(retryFn);
      }
      var draft = '';
      try { draft = $('#user-input').val() || ''; } catch (e) {}
      var loadSets = deps.getLoadSets();
      if (typeof loadSets === 'function') {
        return loadSets(true).then(function() {
          if (draft) {
            try { $('#user-input').val(draft); } catch (e) {}
          }
        });
      }
      return Promise.resolve();
    }

    /** POST /reset_chat with self-healing: on 409 version_conflict, adopt the
     *  authoritative version from the body and retry once with a fresh payload. */
    function submitResetChat(isRetry, capturedTarget, capturedGen) {
      var target = capturedTarget || snapshotTarget();
      var binding = ctx.captureTargetBinding(target, capturedGen);
      return request('/reset_chat', {
        method: 'POST',
        headers: withCsrf({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(CS.buildActiveSetPayload(target, {}))
      })
        .then(r => r.json().then(data => ({ ok: r.ok, status: r.status, data })))
        .then(result => {
          if (!ctx.isLiveTargetBinding(binding)) return;
          if (result.data && result.data.error === 'version_conflict') {
            ctx.noteSetVersionFromResponse(result.data);
            target.setVersion = result.data.current_version;
            if (CS.shouldRetryVersionOnce(isRetry)) return submitResetChat(true, target, binding.setGen);
            appendMessage('The chat was updated elsewhere while resetting. Please try again.', 'error-message');
            return;
          }
          if (result.ok && result.data && result.data.status === 'success') {
            ctx.noteSetVersionFromResponse(result.data);
            $('#chat-content').empty();
            deps.historyWindow.reset();
            appendMessage('Chat history has been reset for set ' + (result.data.set_name || '') + '.', 'system-message');
            return;
          }
          const errMsg = (result.data && (result.data.message || result.data.error)) || 'Failed to reset chat';
          appendMessage(errMsg, 'error-message');
        })
        .catch(error => { if (ctx.isLiveTargetBinding(binding)) appendMessage(error && error.message ? error.message : String(error), 'error-message'); });
    }

    function submitRenameSet(setId, oldName, newName, isRetry, capturedTarget, capturedGen) {
      const target = capturedTarget || snapshotTarget();
      const binding = ctx.captureTargetBinding(target, capturedGen);
      request('/rename_set', {
        method: 'POST',
        headers: withCsrf({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          set_id: target.setId || setId,
          old_name: oldName,
          new_name: newName,
          expected_version: target.setVersion != null ? Number(target.setVersion) : undefined
        })
      })
        .then(r => r.json())
        .then(data => {
          if (!ctx.isLiveTargetBinding(binding)) return;
          if (data.status === 'success') {
            var app = deps.getAppData();
            app.lastSet = newName;
            app.lastSetId = data.set_id || setId;
            ctx.noteSetVersionFromResponse(data);
            target.setVersion = data.version;
            deps.getLoadSets()(false).then(() => {
              if (!ctx.isLiveTargetBinding(binding)) return;
              $('#set-selector').val(deps.getAppData().lastSetId);
              appendMessage('Renamed set to: ' + newName, 'system-message');
            });
          } else if (data.error === 'version_conflict') {
            ctx.noteSetVersionFromResponse(data);
            target.setVersion = data.current_version;
            if (CS.shouldRetryVersionOnce(isRetry)) return submitRenameSet(setId, oldName, newName, true, target, binding.setGen);
            appendMessage('The chat was updated elsewhere. Please try renaming again.', 'error-message');
          } else {
            appendMessage(data.error || 'Failed to rename set', 'error-message');
          }
        })
        .catch(err => {
          if (!ctx.isLiveTargetBinding(binding)) return;
          appendMessage(err && err.message ? err.message : String(err), 'error-message');
        });
    }

    function submitDeleteSet(setId, setName, isRetry, capturedTarget, capturedGen) {
      const target = capturedTarget || snapshotTarget();
      const binding = ctx.captureTargetBinding(target, capturedGen);
      request('/delete_set', {
        method: 'POST',
        headers: withCsrf({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          set_id: target.setId || setId,
          set_name: setName,
          expected_version: target.setVersion != null ? Number(target.setVersion) : undefined
        })
      })
        .then(r => r.json())
        .then(data => {
          if (!ctx.isLiveTargetBinding(binding)) return;
          if (data.status === 'success') { deps.getLoadSets()(); appendMessage('Deleted set: ' + setName, 'system-message'); }
          else if (data.error === 'version_conflict') {
            ctx.noteSetVersionFromResponse(data);
            target.setVersion = data.current_version;
            if (CS.shouldRetryVersionOnce(isRetry)) return submitDeleteSet(setId, setName, true, target, binding.setGen);
            appendMessage('The chat was updated elsewhere. Please try deleting again.', 'error-message');
          } else {
            appendMessage(data.error || 'Failed to delete set', 'error-message');
          }
        })
        .catch(err => {
          if (!ctx.isLiveTargetBinding(binding)) return;
          appendMessage(err && err.message ? err.message : String(err), 'error-message');
        });
    }

    function handleDeleteMessage(buttonElement, isRetry, capturedTarget, capturedGen) {
      const target = capturedTarget || snapshotTarget();
      const binding = ctx.captureTargetBinding(target, capturedGen);
      const deleteBtn = $(buttonElement);
      const userMessageElement = deleteBtn.closest('.message.user-message');
      if (userMessageElement.length === 0) return;

      const aiMessageElement = userMessageElement.next('.ai-message');
      if (userMessageElement.attr('data-local-only') === '1' || deps.isLocalOnlyTurn(userMessageElement)) {
        deps.removeLocalOnlyTurn(userMessageElement);
        return;
      }
      if (aiMessageElement.length === 0) {
        deps.removeLocalOnlyTurn(userMessageElement);
        return;
      }

      const userText = (userMessageElement.attr('data-original') || userMessageElement.find('.user-message-text').text() || userMessageElement.text() || '').replace(/^\s*You:\s*/, '').trim();
      if (!userText) {
        deps.console.error('Cannot delete: missing message text');
        return;
      }

      // Live DOM order is the source of truth after local deletes. Stale
      // data-pair-index from load_set caused every delete after the first to 409.
      const pairIndex = deps.liveUserPairIndex(userMessageElement);
      if (pairIndex < 0) {
        deps.console.error('Cannot delete: could not resolve pair index');
        return;
      }
      userMessageElement.attr('data-pair-index', String(pairIndex));

      deps.console.debug('Deleting message pair:', { pairIndex, userTextLen: userText.length, isRetry: !!isRetry });

      // Server matches pair_index + user_message only (ai_message is ignored). Do not
      // send aiText — image-bearing user_message alone can approach the body limit.
      request('/delete_message', {
        method: 'POST',
        headers: withCsrf({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(CS.buildActiveSetPayload(target, {
          pair_index: pairIndex,
          user_message: userText
        }))
      })
      .then(r => {
        if (r.status === 401 && deps.redirectHomeOnAuthFailure()) return null;
        return r.json().then(data => ({ ok: r.ok, status: r.status, data }));
      })
      .then(result => {
        if (!result) return;
        if (!ctx.isLiveTargetBinding(binding)) return;
        if (result.data && result.data.error === 'version_conflict') {
          ctx.applySetVersion(result.data.current_version, result.data.set_id, { allowRewind: true });
          target.setVersion = result.data.current_version;
          if (CS.shouldRetryVersionOnce(isRetry)) {
            return handleDeleteMessage(buttonElement, true, target, binding.setGen);
          }
          return handleVersionConflict(null, result.data);
        }
        if (result.status === 409) {
          const mismatch = result.data && /content mismatch/i.test(String(result.data.error || ''));
          if (mismatch) {
            deps.reindexUserPairIndices();
            if (!isRetry) {
              return handleDeleteMessage(buttonElement, true, target, binding.setGen);
            }
            var users = deps.querySelectorAll('#chat-content .message.user-message');
            var isLast = users.length && users[users.length - 1] === userMessageElement[0];
            if (isLast) {
              deps.removeLocalOnlyTurn(userMessageElement);
              return;
            }
          }
          const errMsg = (result.data && result.data.error) || 'delete conflict';
          deps.console.error('Server failed to delete message:', errMsg);
          appendMessage('Failed to delete message: ' + errMsg, 'error-message');
          return;
        }
        if (result.ok && result.data && result.data.status === 'success') {
          ctx.noteSetVersionFromResponse(result.data);
          aiMessageElement.remove();
          userMessageElement.remove();
          deps.historyWindow.noteDeletedPersisted();
          deps.reindexUserPairIndices();
          deps.updateLoadOlderBar();
          return;
        }
        const errMsg = (result.data && result.data.error) || `delete failed (${result.status})`;
        if (result.status === 404 || (errMsg && /out of range/i.test(errMsg))) {
          // Pair was never saved server-side (failed/stopped AI response) and only
          // existed client-side in the DOM. Remove it locally without error.
          aiMessageElement.remove();
          userMessageElement.remove();
          deps.reindexUserPairIndices();
          deps.console.debug('Removed client-side-only message pair (server reported out of range)');
          return;
        }
        deps.console.error('Server failed to delete message:', errMsg);
        appendMessage('Failed to delete message: ' + errMsg, 'error-message');
      })
      .catch(err => {
        if (!ctx.isLiveTargetBinding(binding)) return;
        deps.console.error('Error deleting message:', err);
        appendMessage('Failed to delete message: ' + (err && err.message ? err.message : String(err)), 'error-message');
      });
    }

    // Fork the conversation at a user turn: copies history up to and including
    // that pair into a new chat and switches to it. Source stays untouched.
    function handleForkMessage(buttonElement, isRetry, capturedTarget, capturedGen) {
      const target = capturedTarget || snapshotTarget();
      const binding = ctx.captureTargetBinding(target, capturedGen);
      const $user = $(buttonElement).closest('.message.user-message');
      if (!$user.length) return;
      // Only saved turns can be branched; ghost turns must send first.
      if (!CS.canForkTurn(CS.isGhostTurn({
        attrLocalOnly: $user.attr('data-local-only'),
        computedLocalOnly: deps.isLocalOnlyTurn($user)
      }))) {
        appendMessage('Send this message first — only saved turns can be branched.', 'error-message');
        return;
      }
      const pairIndex = deps.liveUserPairIndex($user);
      if (pairIndex < 0) return;
      const $btn = $(buttonElement).prop('disabled', true);
      return request('/fork_set', {
        method: 'POST',
        headers: withCsrf({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(CS.buildActiveSetPayload(target, { pair_index: pairIndex }))
      })
      .then(r => r.json().then(data => ({ ok: r.ok, status: r.status, data })))
      .then(result => {
        if (!ctx.isLiveTargetBinding(binding)) return;
        if (result.data && result.data.error === 'version_conflict') {
          ctx.applySetVersion(result.data.current_version, result.data.set_id, { allowRewind: true });
          target.setVersion = result.data.current_version;
          if (CS.shouldRetryVersionOnce(isRetry)) return handleForkMessage(buttonElement, true, target, binding.setGen);
          return handleVersionConflict(null, result.data);
        }
        if (result.ok && result.data && result.data.status === 'success') {
          var loadSets = deps.getLoadSets();
          if (typeof loadSets === 'function') {
            loadSets(false).then(function() {
              if (!ctx.isLiveTargetBinding(binding)) return;
              var app = deps.getAppData();
              app.lastSetId = result.data.set_id;
              app.lastSet = result.data.name;
              $('#set-selector').val(result.data.set_id);
              $('#set-selector').trigger('change');
            });
          }
          appendMessage('Branched to ' + (result.data.name || 'new chat') + '.', 'system-message');
          return;
        }
        const errMsg = (result.data && (result.data.error || result.data.message)) || ('fork failed (' + result.status + ')');
        appendMessage('Failed to branch: ' + errMsg, 'error-message');
      })
      .catch(err => {
        if (!ctx.isLiveTargetBinding(binding)) return;
        appendMessage('Failed to branch: ' + (err && err.message ? err.message : String(err)), 'error-message');
      })
      .then(function() { $btn.prop('disabled', false); });
    }

    // Save buttons retain the initiating set target across 401 and
    // version-conflict retries instead of rereading the live selection.
    // kind: { route, field, saved, failed }.
    function saveSetText(kind, text, isRetry, capturedTarget, capturedGen) {
      var target = capturedTarget || snapshotTarget();
      var binding = ctx.captureTargetBinding(target, capturedGen);
      var extra = {};
      extra[kind.field] = text;
      var app = deps.getAppData();
      extra.logged_in = app && app.loggedIn;
      return request(kind.route, {
        method: 'POST',
        headers: withCsrf({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(CS.buildActiveSetPayload(target, extra))
      })
        .then(function (r) {
          if (r.status === 401 && !isRetry) {
            return deps.refreshSession().then(function (restored) {
              if (!restored) {
                deps.redirectHomeOnAuthFailure();
                return null;
              }
              return saveSetText(kind, text, true, target, binding.setGen).then(function () { return null; });
            });
          }
          return r.json();
        })
        .then(data => {
          if (!data) return;
          if (data.status === 'success') {
            if (!ctx.shouldApplyTargetResponse(binding, data)) return;
            ctx.noteSetVersionFromResponse(data);
            appendMessage(kind.saved, 'system-message');
            var loadSets = deps.getLoadSets();
            if (typeof loadSets === 'function') loadSets(false);
          } else if (data.error === 'version_conflict') {
            // Sync the authoritative version and retry once — e.g. a chat turn
            // finalized (or a prompt updated from another tab) since page load.
            // The retry keeps the initiating set; only the version refreshes.
            if (ctx.shouldApplyTargetResponse(binding, data)) ctx.noteSetVersionFromResponse(data);
            if (CS.shouldRetryVersionOnce(isRetry)) {
              var auth = data.current_version != null ? data.current_version : data.version;
              var retryTarget = { setName: target.setName, setId: target.setId };
              if (auth != null && auth !== '') retryTarget.setVersion = auth;
              else if (target.setVersion != null) retryTarget.setVersion = target.setVersion;
              return saveSetText(kind, text, true, retryTarget, binding.setGen);
            }
            if (ctx.isLiveTargetBinding(binding)) appendMessage('The chat was updated elsewhere. Please try saving again.', 'error-message');
          }
          else if (ctx.isLiveTargetBinding(binding)) appendMessage(data.error || kind.failed, 'error-message');
        })
        .catch(error => { if (ctx.isLiveTargetBinding(binding)) appendMessage(error && error.message ? error.message : String(error), 'error-message'); });
    }

    var SYSTEM_PROMPT = {
      route: '/update_system_prompt', field: 'system_prompt',
      saved: 'System prompt saved successfully.', failed: 'Failed to save system prompt.'
    };
    var MEMORY = {
      route: '/update_memory', field: 'memory',
      saved: 'Memory saved successfully.', failed: 'Failed to save memory.'
    };

    function saveSystemPromptNow(sysPromptText, isRetry, capturedTarget, capturedGen) {
      return saveSetText(SYSTEM_PROMPT, sysPromptText, isRetry, capturedTarget, capturedGen);
    }

    function saveMemoryNow(memText, isRetry, capturedTarget, capturedGen) {
      return saveSetText(MEMORY, memText, isRetry, capturedTarget, capturedGen);
    }

    return {
      handleVersionConflict: handleVersionConflict,
      submitResetChat: submitResetChat,
      submitRenameSet: submitRenameSet,
      submitDeleteSet: submitDeleteSet,
      handleDeleteMessage: handleDeleteMessage,
      handleForkMessage: handleForkMessage,
      saveSystemPromptNow: saveSystemPromptNow,
      saveMemoryNow: saveMemoryNow
    };
  }

  return { createConversationMutations: createConversationMutations };
}));
