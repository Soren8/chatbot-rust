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
  // isDocumentHidden(), now()?, getStorage() -> per-tab Storage?,
  // abandonPrompt()? (stop reading a prompt stream without aborting OpenCode)

  function createRemoteSessions(deps) {
    var POLL_MS = 5000;
    var RESUME_TIMEOUT_MS = 8000;
    // Hidden at least this long, a prompt stream may have died silently; it
    // then has PROMPT_STALL_MS to deliver something.
    var LONG_HIDDEN_MS = 10000;
    var PROMPT_STALL_MS = 4000;
    var SAVED_KEY = 'openRemoteSession';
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
    var working = false;          // OpenCode is busy with a turn
    var pendingReload = false;    // changed arrived while streaming
    var rendered = [];            // [{role, key, ids, $el}] transcript bubbles in DOM order
    var promptProgress = 0;       // counts chunks of prompt streams
    var hiddenAt = null;
    var resuming = null;          // resume in flight
    var resumeFailed = false;     // the next poll tries again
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

    // --- The open session, remembered across a page refresh ---

    function storage() {
      try { return typeof deps.getStorage === 'function' ? deps.getStorage() : null; } catch (e) { return null; }
    }

    function openIdentity() {
      var entry = activeSession || {};
      return {
        id: activeId,
        opencode_session_id: activeOpenCodeId || entry.opencode_session_id || null,
        device_name: entry.device_name || null
      };
    }

    function saveOpenSession() {
      var store = storage();
      if (!store || !activeId) return;
      try { store.setItem(SAVED_KEY, JSON.stringify(openIdentity())); } catch (e) {}
    }

    function forgetSaved() {
      var store = storage();
      if (!store) return;
      try { store.removeItem(SAVED_KEY); } catch (e) {}
    }

    function readSaved() {
      var store = storage();
      if (!store) return null;
      try {
        var saved = JSON.parse(store.getItem(SAVED_KEY) || 'null');
        return saved && saved.id ? saved : null;
      } catch (e) { return null; }
    }

    function hasSaved() { return !!readSaved(); }

    // The server id changes whenever OpenCode reconnects, so fall back to the
    // OpenCode session, or for a home screen to the device's only session.
    function findSession(identity) {
      var same = sessionById(identity.id);
      if (same) return same;
      var onDevice = sessions.filter(function (s) { return s.device_name === identity.device_name; });
      if (!identity.opencode_session_id) return onDevice.length === 1 ? onDevice[0] : null;
      function matches(s) { return s.opencode_session_id === identity.opencode_session_id; }
      return onDevice.filter(matches)[0] || sessions.filter(matches)[0] || null;
    }

    // Resolves true when the page needs no saved set opened: the session is
    // open again, or the user chose something else meanwhile.
    function restoreSaved() {
      if (!hasSaved()) return Promise.resolve(false);
      return fetchSessions().then(function (ok) {
        var saved = readSaved();
        if (activeId || !saved) return true;
        var match = ok ? findSession(saved) : null;
        if (!match) return false;
        enterRemoteView(match.id);
        restoreSelection();
        return true;
      });
    }

    function refreshSessions() {
      return fetchSessions().then(function (ok) { return ok ? sessions : []; });
    }

    // Resolves false when the list could not be fetched.
    function fetchSessions() {
      if (!deps.isLoggedIn()) return Promise.resolve(false);
      return deps.request('/remote/sessions', { method: 'GET' }).then(function (response) {
        if (response.ok === false) throw new Error('Could not list remote sessions');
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
          if (fresh) {
            activeSession = fresh;
            saveOpenSession();
          }
        }
        renderSessions(sessions);
        return true;
      }).catch(function () { return false; });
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
        if (!deps.isDocumentHidden()) {
          var streamDead = !!(activeId && eventSource && eventSource.readyState === 2);
          if (resumeFailed || streamDead) resume();
          else refreshSessions();
        }
        pollTimer = deps.setTimeout(tick, POLL_MS);
      }
      pollTimer = deps.setTimeout(tick, POLL_MS);
    }

    function stopPolling() {
      if (pollTimer) deps.clearTimeout(pollTimer);
      pollTimer = null;
    }

    // --- Catching up after the page was in the background or offline ---

    function onVisibilityChange() {
      if (deps.isDocumentHidden()) {
        hiddenAt = nowMs();
        return Promise.resolve();
      }
      var longHidden = hiddenAt != null && nowMs() - hiddenAt >= LONG_HIDDEN_MS;
      hiddenAt = null;
      if (longHidden && promptStreaming) watchStalledPrompt();
      return resume();
    }

    // Refresh the list and bring the open session up to date: events sent
    // while the page was suspended are lost, so reopen the event stream and
    // reload the transcript.
    function resume() {
      if (resuming) return resuming;
      var timer = null;
      var timeout = new Promise(function (resolve) {
        timer = deps.setTimeout(function () { resolve(false); }, RESUME_TIMEOUT_MS);
      });
      resuming = Promise.race([fetchSessions(), timeout]).then(function (ok) {
        deps.clearTimeout(timer);
        resuming = null;
        resumeFailed = !ok;
        if (ok && activeId) return catchUp();
      });
      return resuming;
    }

    function catchUp() {
      if (!sessionById(activeId)) {
        var match = findSession(openIdentity());
        if (match) {
          var entered = enterRemoteView(match.id);
          restoreSelection();
          return entered;
        }
        // Without an event stream the disconnect was already reported.
        if (eventSource) handleRemoteEvent('closed');
        return;
      }
      openEventStream(activeId);
      return reloadUnlessStreaming();
    }

    function reloadUnlessStreaming() {
      if (promptStreaming) {
        pendingReload = true;
        return Promise.resolve();
      }
      return reloadTranscript();
    }

    // A connection that died while the phone slept can look open forever.
    // Hand over to transcript reloads; OpenCode keeps working on the reply.
    function watchStalledPrompt() {
      var id = activeId;
      var seen = promptProgress;
      deps.setTimeout(function () {
        if (!promptStreaming || activeId !== id || promptProgress !== seen) return;
        if (typeof deps.abandonPrompt === 'function') deps.abandonPrompt();
        notifyPromptEnd(id);
      }, PROMPT_STALL_MS);
    }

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

    // OpenCode is busy: a prompt of this page streams, or the transcript says
    // the session is running.
    function setWorking(on) {
      if (on === working) return;
      working = on;
      if (typeof deps.onWorkingChange === 'function') deps.onWorkingChange(on);
    }

    // Fetch the transcript, then update the view in place: a reply that is
    // already shown takes on its new parts (so it keeps playing and opened
    // blocks stay open), and only what follows a mismatch is replaced. An
    // answer for a session that is no longer open, or older than a later
    // fetch, is dropped.
    function loadHistory(sessionId) {
      var gen = ++loadGen;
      return deps.request('/remote/sessions/' + encodeURIComponent(sessionId) + '/history', { method: 'GET' })
        .then(function (response) { return response.json(); })
        .then(function (data) {
          if (gen !== loadGen || activeId !== sessionId) return [];
          var messages = (data && data.messages) || [];
          if (data && data.session_id != null) {
            activeOpenCodeId = data.session_id;
            saveOpenSession();
          }
          renderHistory(messages);
          return messages;
        });
    }

    function reloadTranscript() {
      if (!activeId) return Promise.resolve([]);
      return loadHistory(activeId).catch(function () {
        if (!promptStreaming) setWorking(false);
        return [];
      });
    }

    function resetTranscript() {
      loadGen++;
      rendered = [];
      setWorking(false);
      clearView();
    }

    // OpenCode stores one assistant message per step; consecutive assistant
    // messages are one reply in the chat.
    function mergeTurns(messages) {
      var turns = [];
      messages.forEach(function (m) {
        var role = m.role === 'assistant' ? 'assistant' : 'user';
        var text = String(m.text == null ? '' : m.text).trim();
        var parts = Array.isArray(m.parts) ? m.parts : text ? [{ type: 'text', id: '', text: text }] : [];
        if (!text && !(role === 'assistant' && parts.length)) return;
        var last = turns[turns.length - 1];
        if (role === 'assistant' && last && last.role === 'assistant') {
          last.text = last.text && text ? last.text + '\n\n' + text : last.text || text;
          last.parts = last.parts.concat(parts);
        } else {
          turns.push({ role: role, text: text, parts: parts });
        }
      });
      return turns;
    }

    function appendTurn(turn) {
      if (turn.role === 'assistant') {
        if (typeof deps.appendAssistantMessage === 'function') return deps.appendAssistantMessage(turn.parts);
        var $ai = deps.appendMessage(turn.text, 'ai-message');
        return ($ai && $ai.length) ? $ai : $('.ai-message:last-child');
      }
      var $user = deps.appendMessage(turn.text, 'user-message');
      return ($user && $user.length) ? $user : $('.user-message:last-child');
    }

    function turnKey(turn) { return (turn.role === 'assistant' ? 'a:' : 'u:') + bubbleKey(turn.text); }

    function turnIds(turn) {
      return turn.role === 'assistant' ? turn.parts.map(function (p) { return p.id; }).filter(Boolean) : [];
    }

    function showsTurn(entry, turn) {
      if (entry.key === turnKey(turn)) return true;
      return turnIds(turn).some(function (id) { return entry.ids.indexOf(id) !== -1; });
    }

    // Where the transcript starts in the view: it holds only the latest
    // messages, so turns shown before them stay.
    function transcriptStart(turns) {
      for (var i = 0; turns.length && i < rendered.length; i++) {
        var j = 0;
        while (i + j < rendered.length && j < turns.length && j < 2 && showsTurn(rendered[i + j], turns[j])) j++;
        if (j === 2 || (j && (i + j === rendered.length || j === turns.length))) return i;
      }
      return 0;
    }

    function renderHistory(messages) {
      var turns = mergeTurns(messages);
      var start = transcriptStart(turns);
      var same = start;
      while (same < rendered.length && same - start < turns.length && showsTurn(rendered[same], turns[same - start])) {
        var entry = rendered[same];
        var turn = turns[same - start];
        if (turnIds(turn).length && typeof deps.updateAssistantMessage === 'function') {
          deps.updateAssistantMessage(entry.$el, turn.parts, same === start);
        }
        entry.key = turnKey(turn);
        entry.ids = turnIds(turn);
        same++;
      }
      rendered.slice(same).forEach(function (entry) { entry.$el.remove(); });
      rendered = rendered.slice(0, same);
      var lastUser = null;
      if (same > 0 && rendered[same - 1].role === 'user-message') lastUser = rendered[same - 1].$el;
      turns.slice(same - start).forEach(function (turn) {
        var role = turn.role === 'assistant' ? 'ai-message' : 'user-message';
        var $host = appendTurn(turn);
        rendered.push({ role: role, key: turnKey(turn), ids: turnIds(turn), $el: $host });
        if (role === 'user-message') {
          lastUser = $host;
        } else if (lastUser && $host && $host.length) {
          if (typeof deps.markRemoteLocalOnly === 'function') deps.markRemoteLocalOnly(lastUser, $host);
          lastUser = null;
        }
      });
      var newest = messages[messages.length - 1];
      setWorking(promptStreaming || !!(newest && newest.running));
    }

    // A chat prompt just streamed into the view: adopt its user and reply
    // bubbles so the next transcript update keeps them when they match.
    function adoptStreamedBubbles() {
      var tracked = rendered.map(function (entry) { return entry.$el[0]; });
      $('#chat-content').children('.user-message, .ai-message').each(function () {
        if (tracked.indexOf(this) !== -1) return;
        var $el = $(this);
        var role = $el.hasClass('ai-message') ? 'ai-message' : 'user-message';
        rendered.push({
          role: role,
          key: (role === 'ai-message' ? 'a:' : 'u:') + bubbleKey(bubbleText($el)),
          ids: role === 'ai-message' && typeof deps.assistantPartIds === 'function' ? deps.assistantPartIds($el) : [],
          $el: $el
        });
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
      var opened = false;
      es.addEventListener('open', function () {
        // A reconnect: whatever changed in between was not delivered.
        if (opened && es === eventSource) reloadUnlessStreaming();
        opened = true;
      });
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
      saveOpenSession();
      resetTranscript();
      if (typeof deps.onEnterRemote === 'function') deps.onEnterRemote(id, activeSession);
      openEventStream(id);
      return loadHistory(id).catch(function () { return []; });
    }

    function leaveRemoteView() {
      forgetSaved();
      if (!activeId) return Promise.resolve();
      activeId = null;
      activeSession = null;
      activeOpenCodeId = null;
      promptStreaming = false;
      pendingReload = false;
      closed = false;
      loadGen++;
      rendered = [];
      setWorking(false);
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
          saveOpenSession();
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
        setWorking(false);
        closeEventStream();
        if (typeof deps.onRemoteClosed === 'function') deps.onRemoteClosed(activeSession);
        return { action: 'closed' };
      }
      return { action: 'ignore' };
    }

    function notifyPromptStart(id) {
      if (id && activeId && id !== activeId) return;
      promptStreaming = true;
      setWorking(true);
      promptProgress++;
    }

    function notifyPromptProgress(id) {
      if (id === activeId) promptProgress++;
    }

    // outcome.failed: OpenCode never took the prompt. Its error stays in the
    // view, so reload only if something else changed meanwhile.
    function notifyPromptEnd(id, outcome) {
      if (id && activeId && id !== activeId) return Promise.resolve();
      promptStreaming = false;
      if (outcome && outcome.failed && !pendingReload) {
        setWorking(false);
        return Promise.resolve();
      }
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
      hasSaved: hasSaved,
      restoreSaved: restoreSaved,
      resume: resume,
      onVisibilityChange: onVisibilityChange,
      loadHistory: loadHistory,
      reloadTranscript: reloadTranscript,
      renderHistory: renderHistory,
      onSetSelectorChange: onSetSelectorChange,
      enterRemoteView: enterRemoteView,
      leaveRemoteView: leaveRemoteView,
      handleRemoteEvent: handleRemoteEvent,
      notifyPromptStart: notifyPromptStart,
      notifyPromptProgress: notifyPromptProgress,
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
