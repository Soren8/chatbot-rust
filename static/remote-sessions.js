(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.RemoteSessions = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // OpenCode remote sessions (see docs/opencode-remote.md): the model
  // picker's "Remote sessions" optgroup, "Connect OpenCode" pairing and
  // device revocation, and history loading on attach. chat.js owns the
  // DOM sinks; this unit only talks to the three remote endpoints and
  // renders picker options/history through explicit callbacks, so the
  // Node fixtures can drive it with a fake jQuery.
  //
  // deps: $, request(url, init), withCsrf(headers), isLoggedIn(),
  // appendMessage(text, cls), markRemoteLocalOnly($user, $ai),
  // buildAiHistoryChildren?(), replaceChildrenNative(el, node)?,
  // getOrigin() -> location.origin, getBasePath() -> '' or '/sub',
  // setTimeout(fn, ms), clearTimeout(id), isDocumentHidden(),
  // onRemoteSelected(id)?, now()?

  function createRemoteSessions(deps) {
    var POLL_MS = 5000;
    var pollTimer = null;
    var countdownTimer = null;
    var codeExpiryAt = 0;
    var attachedId = null;

    function $(selector) { return deps.$(selector); }
    function nowMs() { return typeof deps.now === 'function' ? deps.now() : Date.now(); }
    function isRemoteValue(v) { return typeof v === 'string' && v.indexOf('remote:') === 0 && v.length > 7; }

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

    // --- Model picker remote optgroup ---

    function refreshSessions() {
      if (!deps.isLoggedIn()) return Promise.resolve([]);
      return deps.request('/remote/sessions', { method: 'GET' }).then(function (response) {
        return response.json();
      }).then(function (data) {
        var sessions = (data && data.sessions) || [];
        renderSessions(sessions);
        return sessions;
      }).catch(function () { return []; });
    }

    function renderSessions(sessions) {
      var $select = $('#modelSelect');
      if (!$select.length) return;
      var selected = $select.val();
      var wasRemote = isRemoteValue(selected);
      var selectedId = wasRemote ? selected.slice(7) : null;
      var $group = $select.find('optgroup[data-remote-group]');
      if (!$group.length) {
        $group = $('<optgroup label="Remote sessions" data-remote-group="1">');
        $select.append($group);
      }
      $group.empty();
      sessions.forEach(function (session) {
        var label = session.title || session.device_name || 'Remote session';
        if (session.busy) label += ' (busy)';
        var opt = $('<option>').attr('value', 'remote:' + session.id).text(label);
        $group.append(opt);
      });
      $group.prop('hidden', !sessions.length);
      // Keep a still-selected remote session selected even when it drops
      // off the list: render it as disconnected instead of silently
      // switching models.
      if (selectedId && !sessions.some(function (s) { return s.id === selectedId; })) {
        $group.append($('<option>').attr('value', 'remote:' + selectedId).text('Remote session (disconnected)'));
        $select.val('remote:' + selectedId);
      } else if (wasRemote) {
        $select.val(selected);
      }
      if (!sessions.length) {
        $group.prop('hidden', true);
      }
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

    // --- Attach: history as local-only turns in a fresh view ---

    function loadHistory(sessionId) {
      return deps.request('/remote/sessions/' + encodeURIComponent(sessionId) + '/history', { method: 'GET' })
        .then(function (response) { return response.json(); })
        .then(function (data) {
          var messages = (data && data.messages) || [];
          renderHistory(messages);
          attachedId = sessionId;
          return messages;
        });
    }

    function renderHistory(messages) {
      // Caller (chat.js) clears the current view first when attaching; this
      // unit only appends the remote turns as local-only bubbles.
      var lastUser = null;
      messages.forEach(function (message) {
        var role = message.role === 'assistant' ? 'ai-message' : 'user-message';
        deps.appendMessage(message.text, role);
        var $host = role === 'ai-message' ? $('.ai-message:last-child') : $('.user-message:last-child');
        if (role === 'user-message') {
          lastUser = $host;
        } else if (lastUser && $host.length) {
          if (typeof deps.markRemoteLocalOnly === 'function') deps.markRemoteLocalOnly(lastUser, $host);
          lastUser = null;
        }
      });
    }

    function onPickerChange(value) {
      var id = isRemoteValue(value) ? value.slice(7) : null;
      if (id && id !== attachedId && typeof deps.onRemoteSelected === 'function') {
        return deps.onRemoteSelected(id);
      }
      return Promise.resolve();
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
      startPolling: startPolling,
      stopPolling: stopPolling,
      loadHistory: loadHistory,
      renderHistory: renderHistory,
      onPickerChange: onPickerChange,
      isRemoteValue: isRemoteValue
    };
  }

  return { createRemoteSessions: createRemoteSessions };
}));
