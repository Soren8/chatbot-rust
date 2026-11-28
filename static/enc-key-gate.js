(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.ChatEncKeyGate = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var RELOADS_KEY = 'chatbot_enc_gate_reloads';
  var MAX_AUTOMATIC_ATTEMPTS = 2;

  // Chat load gate. Automatic attempts are counted per browser session so a
  // persistent 401 stops with an error instead of looping between
  // 'Loading encryption key' and 'Loading your sets'; a user retry resets it.
  function createEncKeyGate(deps) {
    var inFlight = null;

    function storage() {
      return deps.getStorage();
    }

    function begin(fromUser) {
      if (inFlight) {
        return inFlight;
      }
      if (!fromUser) {
        var reloads = 0;
        try {
          reloads = parseInt(storage().getItem(RELOADS_KEY) || '0', 10) || 0;
        } catch (e) {}
        if (reloads >= MAX_AUTOMATIC_ATTEMPTS) {
          deps.showError(new Error('Could not load your chats. Sign out and log in with your password.'));
          return Promise.reject(new Error('enc-key gate stopped after repeated failures'));
        }
        try {
          storage().setItem(RELOADS_KEY, String(reloads + 1));
        } catch (e) {}
      }
      deps.showLoading('Loading your sets…');
      inFlight = Promise.resolve()
        .then(function () {
          return deps.loadChatSets();
        })
        .then(function () {
          try { storage().removeItem(RELOADS_KEY); } catch (e) {}
          deps.hide();
        })
        .catch(function (err) {
          deps.logError(err);
          deps.showError(err);
          throw err;
        })
        .finally(function () {
          inFlight = null;
        });
      return inFlight;
    }

    function retryFromUser() {
      try { storage().removeItem(RELOADS_KEY); } catch (e) {}
      return begin(true);
    }

    return { begin: begin, retryFromUser: retryFromUser };
  }

  return { createEncKeyGate: createEncKeyGate };
}));
