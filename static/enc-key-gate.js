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

  // Chat load gate. Failed automatic attempts are counted per browser session
  // so a persistent 401 stops with an error instead of looping between
  // 'Loading encryption key' and 'Loading your sets'; a load the page leaves
  // before it settles is not a failure. A user retry resets the count.
  function createEncKeyGate(deps) {
    var inFlight = null;

    function storage() {
      return deps.getStorage();
    }

    function failures() {
      try {
        return parseInt(storage().getItem(RELOADS_KEY) || '0', 10) || 0;
      } catch (e) {
        return 0;
      }
    }

    function begin(fromUser) {
      if (inFlight) {
        return inFlight;
      }
      if (!fromUser && failures() >= MAX_AUTOMATIC_ATTEMPTS) {
        deps.showError(new Error('Could not load your chats. Sign out and log in with your password.'));
        return Promise.reject(new Error('enc-key gate stopped after repeated failures'));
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
          if (!fromUser) {
            try { storage().setItem(RELOADS_KEY, String(failures() + 1)); } catch (e) {}
          }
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
