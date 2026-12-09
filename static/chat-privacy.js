(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.ChatPrivacy = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Owned chat privacy policy and account actions. A saved chat is not
  // authorized by the DOM's default selection: only an explicitly loaded
  // server policy unlocks its outbound controls (send, search, voice).

  var PRIVACY_LEVELS = ['private', 'standard', 'non_private'];
  var SELECTABLE_PRIVACY_LEVELS = ['private', 'standard', 'non_private'];

  function privacyEligible(destination, chatLevel) {
    const required = PRIVACY_LEVELS.indexOf(chatLevel);
    const classified = PRIVACY_LEVELS.indexOf(destination);
    return required >= 0 && (classified < 0 ? 2 : classified) <= required;
  }

  function privacyLabel(level) {
    return level === 'private' ? 'Private' : level === 'standard' ? 'Standard' : 'Non-private';
  }

  // deps: $, getAppData(), currentSetId(), isVoiceModeActive(),
  // confirm(message), captureBinding(), isLiveBinding(binding),
  // request(url, init), withCsrf(headers), noteSetVersionFromResponse(data),
  // stopVoiceAndTts() (privacy change ends voice mode and playback).
  function createChatPrivacy(deps) {
    let loadedPrivacy = null;
    let privacyChanging = false;

    function $(selector) { return deps.$(selector); }
    function app() { return deps.getAppData(); }

    function chatPolicyReady() {
      return !app().loggedIn || (!!loadedPrivacy && loadedPrivacy.setId === deps.currentSetId() && !privacyChanging);
    }
    function voicePathReady(path) {
      return chatPolicyReady() && (!app().loggedIn
        || !!(app().voiceCapabilities && app().voiceCapabilities[path]
          && privacyEligible(app().voiceCapabilities[path].privacy_level, loadedPrivacy.level)));
    }
    function isRemoteValue(name) {
      return typeof name === 'string' && name.indexOf('remote:') === 0 && name.length > 7;
    }
    function selectedModelProblem() {
      if (!$('#modelSelect').length && !app().loggedIn) return '';
      const name = $('#modelSelect').val();
      // Remote OpenCode sessions are a non_private destination: eligible
      // only when the loaded chat policy admits non-private processing.
      if (isRemoteValue(name)) {
        if (app().loggedIn && loadedPrivacy && !privacyEligible('non_private', loadedPrivacy.level)) {
          return 'Remote sessions are unavailable for ' + privacyLabel(loadedPrivacy.level) + ' chats. Choose an eligible model or change this chat’s privacy level.';
        }
        return '';
      }
      const model = (app().availableModels || []).find(m => m.provider_name === name);
      if (!model) return 'Select an available model before sending.';
      if (model.tier === 'premium' && app().userTier !== 'premium') return 'This model requires a Premium Account.';
      if (app().loggedIn && loadedPrivacy && !privacyEligible(model.privacy_level, loadedPrivacy.level)) {
        return 'This model is unavailable for ' + privacyLabel(loadedPrivacy.level) + ' chats. Choose an eligible model or change this chat’s privacy level.';
      }
      return '';
    }
    function searchProblem() {
      if (!$('#web-search-toggle').hasClass('btn-primary')) return '';
      if (isRemoteValue($('#modelSelect').val())) return 'Search is unavailable while a remote session is selected.';
      if (!$('#modelSelect').length && !app().loggedIn) return '';
      const model = (app().availableModels || []).find(m => m.provider_name === $('#modelSelect').val());
      if (!model || !model.search) return 'Search is unavailable for this model.';
      if (app().loggedIn && loadedPrivacy && !privacyEligible(model.search_privacy_level, loadedPrivacy.level)) {
        return 'Search is unavailable for this ' + privacyLabel(loadedPrivacy.level) + ' chat; its search destination is not eligible.';
      }
      return '';
    }
    function canSubmitChat() {
      return chatPolicyReady() && !selectedModelProblem() && !searchProblem();
    }
    function refreshPrivacyControls() {
      const saved = !!app().loggedIn;
      const ready = chatPolicyReady();
      const currentPolicy = loadedPrivacy && loadedPrivacy.setId === deps.currentSetId();
      $('#chat-privacy-indicator').text(saved
        ? (currentPolicy ? privacyLabel(loadedPrivacy.level) : 'Loading chat privacy…')
        : 'Temporary in this app — providers may retain your requests independently.');
      $('#privacy-select').prop('disabled', !ready).val(saved && ready && loadedPrivacy ? loadedPrivacy.level : '');
      $('#modelSelect option').each(function() {
        const model = (app().availableModels || []).find(m => m.provider_name === this.value);
        const remoteReason = isRemoteValue(this.value)
          ? (saved && loadedPrivacy && !privacyEligible('non_private', loadedPrivacy.level)
              ? 'Not ' + privacyLabel(loadedPrivacy.level) + '-eligible' : '')
          : null;
        const reason = remoteReason !== null ? remoteReason : !model ? 'Unavailable' : model.tier === 'premium' && app().userTier !== 'premium'
          ? 'Premium required' : saved && loadedPrivacy && !privacyEligible(model.privacy_level, loadedPrivacy.level)
            ? 'Not ' + privacyLabel(loadedPrivacy.level) + '-eligible' : '';
        // Keep an incompatible selection visible (including a missing saved model).
        const selected = this.selected;
        $(this).text(this.value + (reason ? ' — ' + reason : ''))
          .prop('hidden', !!reason && !selected).prop('disabled', !!reason && !selected);
      });
      $('#model-availability').text(ready ? (selectedModelProblem() || searchProblem()) : 'Waiting for chat privacy to load.');
      $('#send-button').prop('disabled', !ready || (!$('#send-button').hasClass('is-generating') && !canSubmitChat()));
      $('#web-search-toggle').prop('disabled', !ready || !!selectedModelProblem());
      $('#mic-button').prop('disabled', !voicePathReady('stt') && !$('#mic-button').hasClass('recording'));
      $('#voice-mode-btn').prop('disabled', (!voicePathReady('stt') || !voicePathReady('tts')) && !deps.isVoiceModeActive());
    }

    // A mode write is never replayed after a switch, including across 401s.
    async function changePrivacy(select) {
      const requested = select.value;
      select.value = loadedPrivacy ? loadedPrivacy.level : '';
      if (!chatPolicyReady() || !SELECTABLE_PRIVACY_LEVELS.includes(requested) || requested === loadedPrivacy.level) return;
      if (PRIVACY_LEVELS.indexOf(requested) > PRIVACY_LEVELS.indexOf(loadedPrivacy.level)) {
        const warning = requested === 'standard'
          ? 'Standard services may have limited or anonymized retention. Earlier transmissions cannot be undone. Allow this chat to use them?'
          : 'Non-private services may retain data or train on it. Earlier transmissions cannot be undone. Allow this chat to use them?';
        if (!deps.confirm(warning)) return;
      }
      const binding = deps.captureBinding();
      const expectedVersion = app().setVersion;
      if (expectedVersion == null || !binding.setId) return;
      privacyChanging = true;
      $('#privacy-status').text('Saving privacy setting…');
      refreshPrivacyControls();
      try {
        const response = await deps.request('/set_privacy', {
          method: 'POST', headers: deps.withCsrf({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ set_id: binding.setId, expected_version: Number(expectedVersion), privacy_level: requested })
        });
        const data = await response.json();
        if (!deps.isLiveBinding(binding)) return;
        if (data.error === 'privacy_busy') {
          $('#privacy-status').text('Privacy cannot change while this chat is in use. Stop active requests and try again.');
          return;
        }
        // Another mutation on this set may have advanced the version while
        // the policy write was in flight. Never paint a stale acknowledgement.
        if (Number(app().setVersion) !== Number(expectedVersion)) {
          $('#privacy-status').text('Chat changed while saving privacy. Reloading this chat.');
          $('#set-selector').trigger('change');
          return;
        }
        if (response.ok && data.status === 'success' && data.set_id === binding.setId && data.privacy_level === requested) {
          deps.noteSetVersionFromResponse(data);
          loadedPrivacy = { setId: binding.setId, level: data.privacy_level };
          deps.stopVoiceAndTts();
          $('#privacy-status').text('Chat privacy saved.');
        } else if (data.error === 'version_conflict') {
          $('#privacy-status').text('Chat changed elsewhere. Refresh this chat before changing privacy; no change was made.');
          $('#set-selector').trigger('change');
        } else {
          $('#privacy-status').text('Could not save chat privacy. No change was made.');
        }
      } catch (_) {
        if (deps.isLiveBinding(binding)) $('#privacy-status').text('Could not save chat privacy. No change was made.');
      } finally {
        privacyChanging = false;
        refreshPrivacyControls();
      }
    }

    return {
      loaded: function () { return loadedPrivacy; },
      setLoaded: function (policy) { loadedPrivacy = policy; },
      chatPolicyReady: chatPolicyReady,
      voicePathReady: voicePathReady,
      isRemoteValue: isRemoteValue,
      selectedModelProblem: selectedModelProblem,
      searchProblem: searchProblem,
      canSubmitChat: canSubmitChat,
      refreshPrivacyControls: refreshPrivacyControls,
      changePrivacy: changePrivacy
    };
  }

  // "Log out of this computer": revoke the remembered login first, and only
  // then drop the cached key slot and leave. A failed revoke keeps both.
  // deps: getAppData(), getCsrfToken(), request(url, init), confirm(message),
  // alert(message), navigate(href), getEncKey() -> EncKey|null, console.
  function createAccountActions(deps) {
    function logoutThisComputer() {
      var app = deps.getAppData();
      var username = app && app.username;
      if (!username) {
        deps.navigate('/logout');
        return;
      }
      if (!deps.confirm(
        'Forget ' + username + ' on this computer? You will need the password to sign in to it again.'
      )) {
        return;
      }
      var csrf = deps.getCsrfToken() || '';
      return deps.request('/login/forget', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body:
          'csrf_token=' + encodeURIComponent(csrf) +
          '&username=' + encodeURIComponent(username),
      })
        .then(function (response) {
          if (!response.ok) throw new Error('Forget request failed');
          var encKey = deps.getEncKey();
          if (encKey && encKey.removeSlot) return encKey.removeSlot(username);
        })
        .then(function () {
          deps.navigate('/logout');
        })
        .catch(function (err) {
          deps.console.debug('forget token revoke failed', err);
          deps.alert('Could not forget this account. Please try again.');
        });
    }
    return { logoutThisComputer: logoutThisComputer };
  }

  return {
    PRIVACY_LEVELS: PRIVACY_LEVELS,
    SELECTABLE_PRIVACY_LEVELS: SELECTABLE_PRIVACY_LEVELS,
    privacyEligible: privacyEligible,
    privacyLabel: privacyLabel,
    createChatPrivacy: createChatPrivacy,
    createAccountActions: createAccountActions
  };
}));
