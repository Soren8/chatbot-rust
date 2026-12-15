(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.RemoteSessions = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // OpenCode remote sessions (see docs/opencode-remote.md, "Chat side"): a
  // connected OpenCode session is a CONVERSATION in the sidebar, not a
  // model. It appears as an "OpenCode" optgroup at the top of #set-selector
  // (values remote:<id>); choosing one enters the remote view (no saved set
  // selected, transcript from the OpenCode session), choosing a saved set
  // leaves it. "Connect OpenCode" pairing and device revocation stay here.
  // chat.js owns the DOM sinks; this unit talks to the remote endpoints and
  // reports through explicit callbacks, so the Node fixtures can drive it
  // with a fake jQuery.
  //
  // deps: $, request(url, init), withCsrf(headers), isLoggedIn(),
  // appendMessage(text, cls), markRemoteLocalOnly($user, $ai),
  // clearChatContent(), onEnterRemote(id, session)?,
  // onRemoteLeft()?, onRemoteTitleChange(session)?, onRemoteClosed(session)?,
  // createEventSource(url)?, getOrigin() -> location.origin,
  // getBasePath() -> '' or '/sub', setTimeout(fn, ms), clearTimeout(id),
  // isDocumentHidden(), now()?

  function createRemoteSessions(deps) {
    var POLL_MS = 5000;
    var pollTimer = null;
    var countdownTimer = null;
    var codeExpiryAt = 0;

    var sessions = [];
    var activeId = null;          // server id of the open remote session
    var activeSession = null;     // latest known entry for activeId
    var activeOpenCodeId = null;  // OpenCode session_id the view shows
    var eventSource = null;
    var closed = false;           // remote socket went away while open
    var promptStreaming = false;
    var pendingReload = false;    // changed arrived while streaming
    var rendered = [];            // [{role, key, $el}] transcript bubbles in DOM order
    var loadGen = 0;              // latest transcript fetch; older answers are dropped

    function $(selector) { return deps.$(selector); }
    function nowMs() { return typeof deps.now === 'function' ? deps.now() : Date.now(); }
    function isRemoteValue(v) { return typeof v === 'string' && v.indexOf('remote:') === 0 && v.length > 7; }
    function remoteIdOf(v) { return isRemoteValue(v) ? v.slice(7) : null; }
    function sessionById(id) {
      for (var i = 0; i < sessions.length; i++) {
        if (sessions[i].id === id) return sessions[i];
      }
      return null;
    }

    function pairingString(code) {
      var origin = deps.getOrigin();
      var base = deps.getBasePath() || '';
      if (base === '/') base = '';
      return origin + base + '/' + code;
    }

    // --- Connect OpenCode ---

    function requestPairing() {
      return deps.request('/remote/pair', {
        method: 'POST',
        headers: deps.withCsrf({ 'Content-Type': 'application/json' }),
        body: '{}'
      }).then(function (response) {
        return response.json();
      }).then(function (data) {
        if (!data || !data.code) throw new Error('Pairing failed');
        var text = pairingString(data.code);
        $('#remote-pair-string').text(text);
        $('#remote-pair').show();
        codeExpiryAt = nowMs() + ((data.expires_in || 300) * 1000);
        updateCountdown();
        if (countdownTimer) deps.clearTimeout(countdownTimer);
        function tick() {
          if (!updateCountdown()) return;
          countdownTimer = deps.setTimeout(tick, 1000);
        }
        countdownTimer = deps.setTimeout(tick, 1000);
        return text;
      });
    }

    function updateCountdown() {
      var left = Math.max(0, Math.round((codeExpiryAt - nowMs()) / 1000));
      var mins = Math.floor(left / 60);
      var secs = ('0' + (left % 60)).slice(-2);
      $('#remote-pair-expiry').text('Expires in ' + mins + ':' + secs);
      return left > 0;
    }

    function copyPairingString() {
      var text = $('#remote-pair-string').text() || '';
      if (!text) return Promise.resolve(false);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        return navigator.clipboard.writeText(text).then(function () { return true; });
      }
      return Promise.resolve(false);
    }

    function loadDevices() {
      if (!deps.isLoggedIn()) return Promise.resolve([]);
      return deps.request('/remote/devices', { method: 'GET' }).then(function (response) {
        return response.json();
      }).then(function (data) {
        renderDevices((data && data.devices) || []);
        return (data && data.devices) || [];
      }).catch(function () { return []; });
    }

    function renderDevices(devices) {
      var $list = $('#remote-devices');
      $list.empty();
      if (!devices.length) {
        $list.append('<div class="small text-muted">No devices paired.</div>');
        return;
      }
      devices.forEach(function (device) {
        var row = $('<div class="d-flex align-items-center gap-2 mb-1">');
        row.append($('<span class="small flex-grow-1">').text(device.device_name + (device.remember ? ' (remembered)' : '')));
        var btn = $('<button type="button" class="btn btn-outline-danger btn-sm">Revoke</button>');
        btn.on('click', function () { revokeDevice(device.id); });
        row.append(btn);
        $list.append(row);
      });
    }

    function revokeDevice(deviceId) {
      return deps.request('/remote/devices/' + encodeURIComponent(deviceId), {
        method: 'DELETE',
        headers: deps.withCsrf({})
      }).then(function () {
        loadDevices();
        refreshSessions();
      });
    }

    // --- Sidebar "OpenCode" optgroup in #set-selector ---

    function sessionLabel(session) {
      var title = (session && session.title) || (session && session.device_name) || 'Remote session';
      var label = title;
      if (session && session.device_name && session.title) label += ' — ' + session.device_name;
      if (session && session.busy) label += ' (busy)';
      return label;
    }

    function ensureGroup($selector) {
      var $group = $selector.find('optgroup[data-remote-group]');
      // Reuse the group only when it is a real child of the selector
      // (a rebuilt selector loses the node; find() then returns a stub).
      var isChild = !!($group && $group[0] && $group[0].parentNode === $selector[0]);
      if (!isChild) {
        $group = $('<optgroup label="OpenCode" data-remote-group="1">');
        // Top of the selector, above the saved chats.
        if (typeof $selector.prepend === 'function') $selector.prepend($group);
        else if (typeof $selector.appendTo === 'function' && $group.length && typeof $group.appendTo === 'function') $group.appendTo($selector);
        else $selector.append($group);
      }
      return $group;
    }

    function refreshSessions() {
      if (!deps.isLoggedIn()) return Promise.resolve([]);
      return deps.request('/remote/sessions', { method: 'GET' }).then(function (response) {
        return response.json();
      }).then(function (data) {
        var previous = sessions.map(function (x) { return x.id; });
        sessions = (data && data.sessions) || [];
        var joined = sessions.some(function (x) { return previous.indexOf(x.id) === -1; });
        if (joined && codeExpiryAt) {
          // A device just claimed the code shown: retire it and show the device.
          codeExpiryAt = 0;
          if (countdownTimer) deps.clearTimeout(countdownTimer);
          countdownTimer = null;
          $('#remote-pair').hide();
          $('#remote-pair-string').text('');
          loadDevices();
        }
        // Keep the open session's latest entry (title/id) current.
        if (activeId) {
          var fresh = sessionById(activeId);
          if (fresh) activeSession = fresh;
        }
        renderSessions(sessions);
        return sessions;
      }).catch(function () { return []; });
    }

    function renderSessions(list) {
      var $selector = $('#set-selector');
      if (!$selector.length) return;
      var $group = ensureGroup($selector);
      $group.empty();
      list.forEach(function (session) {
        var opt = $('<option>').attr('value', 'remote:' + session.id)
          .attr('data-name', session.title || session.device_name || 'OpenCode session')
          .text(sessionLabel(session));
        $group.append(opt);
      });
      if (activeId && !list.some(function (s) { return s.id === activeId; })) {
        // Still open but gone from the list: it disconnected. Keep it listed
        // and selected so the selector matches the view.
        closed = true;
        $group.append($('<option>').attr('value', 'remote:' + activeId)
          .attr('data-name', sessionLabel(activeSession))
          .text(sessionLabel(activeSession) + ' (disconnected)'));
      }
      $group.prop('hidden', !$group.children().length);
      if (activeId) $selector.val('remote:' + activeId);
    }

    // loadSets() rebuilds #set-selector (empty() + saved options). Re-create
    // the group at the top and re-select the open remote session so the
    // saved-set reload never clobbers the remote view.
    function restoreSelection() {
      var $selector = $('#set-selector');
      if (!$selector.length) return;
      ensureGroup($selector);
      renderSessions(sessions);
      if (activeId) $selector.val('remote:' + activeId);
    }

    function startPolling() {
      stopPolling();
      function tick() {
        if (!deps.isDocumentHidden()) refreshSessions();
        pollTimer = deps.setTimeout(tick, POLL_MS);
      }
      pollTimer = deps.setTimeout(tick, POLL_MS);
    }

    function stopPolling() {
      if (pollTimer) deps.clearTimeout(pollTimer);
      pollTimer = null;
    }

    // Refresh on focus as well as on the 5 s poll.
    function onDocumentFocus() { return refreshSessions(); }

    // --- Remote view: enter / leave, transcript ---

    function clearView() {
      if (typeof deps.clearChatContent === 'function') deps.clearChatContent();
      else $('#chat-content').empty();
    }

    function bubbleKey(text) {
      return String(text == null ? '' : text).replace(/\s+/g, ' ').trim();
    }

    function bubbleText($el) {
      var original = $el.attr('data-original');
      return original != null ? original : $el.text();
    }

    // Fetch the transcript, then update the view in place: bubbles that
    // already match OpenCode stay (so a reply being spoken keeps playing),
    // and only the part from the first difference onward is replaced. An
    // answer for a session that is no longer open, or older than a later
    // fetch, is dropped.
    function loadHistory(sessionId) {
      var gen = ++loadGen;
      return deps.request('/remote/sessions/' + encodeURIComponent(sessionId) + '/history', { method: 'GET' })
        .then(function (response) { return response.json(); })
        .then(function (data) {
          if (gen !== loadGen || activeId !== sessionId) return [];
          var messages = (data && data.messages) || [];
          if (data && data.session_id != null) activeOpenCodeId = data.session_id;
          renderHistory(messages);
          return messages;
        });
    }

    function reloadTranscript() {
      if (!activeId) return Promise.resolve([]);
      return loadHistory(activeId).catch(function () { return []; });
    }

    function resetTranscript() {
      loadGen++;
      rendered = [];
      clearView();
    }

    // OpenCode stores one assistant message per step; consecutive assistant
    // messages are one reply in the chat.
    function mergeTurns(messages) {
      var turns = [];
      messages.forEach(function (m) {
        var role = m.role === 'assistant' ? 'assistant' : 'user';
        var text = String(m.text == null ? '' : m.text).trim();
        if (!text) return;
        var last = turns[turns.length - 1];
        if (role === 'assistant' && last && last.role === 'assistant') last.text += '\n\n' + text;
        else turns.push({ role: role, text: text });
      });
      return turns;
    }

    function appendTurn(turn) {
      if (turn.role === 'assistant') {
        if (typeof deps.appendAssistantMessage === 'function') return deps.appendAssistantMessage(turn.text);
        var $ai = deps.appendMessage(turn.text, 'ai-message');
        return ($ai && $ai.length) ? $ai : $('.ai-message:last-child');
      }
      var $user = deps.appendMessage(turn.text, 'user-message');
      return ($user && $user.length) ? $user : $('.user-message:last-child');
    }

    function renderHistory(messages) {
      var turns = mergeTurns(messages);
      var keys = turns.map(function (t) { return (t.role === 'assistant' ? 'a:' : 'u:') + bubbleKey(t.text); });
      var same = 0;
      while (same < rendered.length && same < keys.length && rendered[same].key === keys[same]) same++;
      rendered.slice(same).forEach(function (entry) { entry.$el.remove(); });
      rendered = rendered.slice(0, same);
      var lastUser = null;
      if (same > 0 && rendered[same - 1].role === 'user-message') lastUser = rendered[same - 1].$el;
      turns.slice(same).forEach(function (turn, offset) {
        var role = turn.role === 'assistant' ? 'ai-message' : 'user-message';
        var $host = appendTurn(turn);
        rendered.push({ role: role, key: keys[same + offset], $el: $host });
        if (role === 'user-message') {
          lastUser = $host;
        } else if (lastUser && $host && $host.length) {
          if (typeof deps.markRemoteLocalOnly === 'function') deps.markRemoteLocalOnly(lastUser, $host);
          lastUser = null;
        }
      });
    }

    // A chat prompt just streamed into the view: adopt its user and reply
    // bubbles so the next transcript update keeps them when they match.
    function adoptStreamedBubbles() {
      var tracked = rendered.map(function (entry) { return entry.$el[0]; });
      $('#chat-content').children('.user-message, .ai-message').each(function () {
        if (tracked.indexOf(this) !== -1) return;
        var $el = $(this);
        var role = $el.hasClass('ai-message') ? 'ai-message' : 'user-message';
        rendered.push({ role: role, key: (role === 'ai-message' ? 'a:' : 'u:') + bubbleKey(bubbleText($el)), $el: $el });
      });
    }

    function closeEventStream() {
      if (eventSource) {
        try { eventSource.close(); } catch (e) {}
        eventSource = null;
      }
    }

    function openEventStream(sessionId) {
      closeEventStream();
      if (typeof deps.createEventSource !== 'function') return;
      var url = '/remote/sessions/' + encodeURIComponent(sessionId) + '/events';
      var es;
      try { es = deps.createEventSource(url); } catch (e) { return; }
      eventSource = es;
      if (!es || typeof es.addEventListener !== 'function') return;
      ['session', 'changed', 'closed'].forEach(function (name) {
        es.addEventListener(name, function (ev) {
          var data = null;
          try { data = ev && ev.data ? JSON.parse(ev.data) : null; } catch (e) { data = null; }
          handleRemoteEvent(name, data || {});
        });
      });
    }

    function enterRemoteView(id) {
      activeId = id;
      closed = false;
      promptStreaming = false;
      pendingReload = false;
      activeOpenCodeId = null;
      activeSession = sessionById(id) || { id: id };
      resetTranscript();
      if (typeof deps.onEnterRemote === 'function') deps.onEnterRemote(id, activeSession);
      openEventStream(id);
      return loadHistory(id).catch(function () { return []; });
    }

    function leaveRemoteView() {
      if (!activeId) return Promise.resolve();
      activeId = null;
      activeSession = null;
      activeOpenCodeId = null;
      promptStreaming = false;
      pendingReload = false;
      closed = false;
      loadGen++;
      rendered = [];
      closeEventStream();
      if (typeof deps.onRemoteLeft === 'function') deps.onRemoteLeft();
      return Promise.resolve();
    }

    // #set-selector change: a remote:<id> value enters the remote view, any
    // saved-set value leaves it. chat.js must not treat remote values as
    // sets (no /load_set, no version sync) — this callback is the gate.
    function onSetSelectorChange(value) {
      var id = remoteIdOf(value);
      if (id) {
        if (id === activeId) return Promise.resolve();
        return enterRemoteView(id);
      }
      return leaveRemoteView();
    }

    function isRemoteActive() { return !!activeId; }
    function getActiveRemoteId() { return activeId || ''; }
    function getActiveSession() { return activeSession; }
    function isRemoteClosed() { return !!closed; }

    // --- Live events (decisions kept pure-ish/testable) ---

    function handleRemoteEvent(name, data) {
      data = data || {};
      if (!activeId) return { action: 'ignore' };
      if (name === 'session') {
        var newId = data.session_id != null ? data.session_id : activeOpenCodeId;
        var switched = newId != null && activeOpenCodeId != null && String(newId) !== String(activeOpenCodeId);
        var first = activeOpenCodeId == null && newId != null;
        if (data.title != null && activeSession) activeSession.title = data.title;
        if (data.directory != null && activeSession) activeSession.directory = data.directory;
        if (typeof deps.onRemoteTitleChange === 'function' && data.title != null) {
          deps.onRemoteTitleChange(activeSession);
        }
        if (switched || first) {
          activeOpenCodeId = newId;
          if (switched) resetTranscript();
          reloadTranscript();
          return { action: 'reload' };
        }
        return { action: 'title' };
      }
      if (name === 'changed') {
        if (promptStreaming) {
          pendingReload = true;
          return { action: 'defer' };
        }
        reloadTranscript();
        return { action: 'reload' };
      }
      if (name === 'closed') {
        closed = true;
        closeEventStream();
        if (typeof deps.onRemoteClosed === 'function') deps.onRemoteClosed(activeSession);
        return { action: 'closed' };
      }
      return { action: 'ignore' };
    }

    function notifyPromptStart(id) {
      if (id && activeId && id !== activeId) return;
      promptStreaming = true;
    }

    function notifyPromptEnd(id) {
      if (id && activeId && id !== activeId) return Promise.resolve();
      promptStreaming = false;
      if (activeId) adoptStreamedBubbles();
      if (pendingReload && activeId) {
        pendingReload = false;
        return reloadTranscript();
      }
      // The prompt stream just ended: reload so the transcript matches
      // OpenCode exactly (and replaces the streamed bubble).
      if (activeId) return reloadTranscript();
      return Promise.resolve();
    }

    function requestNewSession() {
      if (!activeId) return Promise.resolve(false);
      return deps.request('/remote/sessions/' + encodeURIComponent(activeId) + '/new', {
        method: 'POST',
        headers: deps.withCsrf({ 'Content-Type': 'application/json' }),
        body: '{}'
      }).then(function () { return true; }).catch(function () { return false; });
    }

    return {
      pairingString: pairingString,
      requestPairing: requestPairing,
      copyPairingString: copyPairingString,
      loadDevices: loadDevices,
      renderDevices: renderDevices,
      revokeDevice: revokeDevice,
      refreshSessions: refreshSessions,
      renderSessions: renderSessions,
      restoreSelection: restoreSelection,
      startPolling: startPolling,
      stopPolling: stopPolling,
      onDocumentFocus: onDocumentFocus,
      loadHistory: loadHistory,
      reloadTranscript: reloadTranscript,
      renderHistory: renderHistory,
      onSetSelectorChange: onSetSelectorChange,
      enterRemoteView: enterRemoteView,
      leaveRemoteView: leaveRemoteView,
      handleRemoteEvent: handleRemoteEvent,
      notifyPromptStart: notifyPromptStart,
      notifyPromptEnd: notifyPromptEnd,
      requestNewSession: requestNewSession,
      isRemoteActive: isRemoteActive,
      getActiveRemoteId: getActiveRemoteId,
      getActiveSession: getActiveSession,
      isRemoteClosed: isRemoteClosed,
      isRemoteValue: isRemoteValue
    };
  }

  return { createRemoteSessions: createRemoteSessions };
}));
