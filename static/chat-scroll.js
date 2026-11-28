(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.ChatScroll = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Sticky bottom-follow for the chat container. A user scroll upward bumps
  // the generation so pins deferred to later frames never undo it.
  // deps: getContainer() -> element|null, isVoiceModeActive(),
  // requestAnimationFrame(fn)|null, setTimeout(fn, ms).
  function createChatScroller(deps) {
    var chatScrollGeneration = 0;
    var lastChatScrollTop = null;

    function isAtBottom() {
      var container = deps.getContainer();
      if (!container) return false;
      // Voice-mode WebView layout can land a few dozen px short; stay sticky there.
      var threshold = deps.isVoiceModeActive() ? 120 : 30;
      return (container.scrollTop + container.clientHeight) >= (container.scrollHeight - threshold);
    }

    function shouldStick() {
      return isAtBottom();
    }

    function scrollToBottom() {
      var container = deps.getContainer();
      if (!container) return;
      var generation = chatScrollGeneration;
      // Direct scrollTop: scrollTo({ behavior: 'instant' }) can no-op or stop short
      // in Android WebView. Pin again after layout so markdown/images settle.
      var pin = function (force) {
        if (!force && generation !== chatScrollGeneration) return;
        container.scrollTop = container.scrollHeight;
        lastChatScrollTop = container.scrollTop;
      };
      pin(true);
      var raf = deps.requestAnimationFrame;
      if (typeof raf === 'function') {
        raf(function () {
          pin(false);
          raf(function () { pin(false); });
        });
      } else {
        deps.setTimeout(function () { pin(false); }, 0);
      }
    }

    function noteScroll(scrollTop) {
      if (lastChatScrollTop !== null && scrollTop < lastChatScrollTop) {
        chatScrollGeneration++;
      }
      lastChatScrollTop = scrollTop;
    }

    return {
      isAtBottom: isAtBottom,
      shouldStick: shouldStick,
      scrollToBottom: scrollToBottom,
      noteScroll: noteScroll
    };
  }

  return { createChatScroller: createChatScroller };
}));
