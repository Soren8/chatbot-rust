(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.ChatHistoryView = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Owned history view: mounting bubbles, rendering history pages
  // (replace/prepend), the load-older bar, older-page loads and full-pair
  // pre-reads. Every response is fenced by the set generation it started in.
  //
  // deps: $, document, conversationState (ChatConversationState),
  // historyWindow, setContext, withCsrfAsync(headers), request(url, init),
  // redirectHomeOnAuthFailure(), handle401OrRetry(response, retryFn),
  // appendMessage(text, cls, pairIndex, mountOpts), replaceChildrenNative(el, node),
  // buildAiHistoryChildren(safeHtml), formatAiMessage(text),
  // bindMessagePlaybackSource(host, site), finishLiveStreamSource(),
  // shouldStickChatToBottom(), scrollToBottom(), startDeferredThumbs(root, newestFirst),
  // getAppData(), setTimeout(fn, ms), console.

  function createHistoryView(deps) {
    var historyWindow = deps.historyWindow;
    var ctx = deps.setContext;

    function $(selector) { return deps.$(selector); }

    // Mount a pre-built message node into #chat-content (shared chrome, no content).
    function mountChatMessage(hostEl, mountOpts) {
      const $chatContent = $('#chat-content');
      const parent = $chatContent[0];
      // Sample before insert: a new bubble taller than the at-bottom slop would
      // otherwise unpin and skip the scroll (voice transcripts are often a paragraph).
      const follow = !(mountOpts && mountOpts.skipScroll) && deps.shouldStickChatToBottom();
      if (parent && hostEl) {
        if (mountOpts && mountOpts.fragment) {
          mountOpts.fragment.appendChild(hostEl);
        } else if (mountOpts && mountOpts.before) {
          parent.insertBefore(hostEl, mountOpts.before);
        } else {
          parent.appendChild(hostEl);
        }
      }
      if (follow) {
        deps.scrollToBottom();
      }
    }

    // History AI bubble — separate entry point from appendMessage so exception text
    // that flows into appendMessage(message, 'error-message') cannot reach innerHTML
    // via field-insensitive joining of the shared `message` parameter.
    function appendAiHistoryMessage(safeHtml, mountOpts) {
      const $messageElement = $('<div>').addClass('message ai-message');
      deps.replaceChildrenNative($messageElement[0], deps.buildAiHistoryChildren(safeHtml));
      mountChatMessage($messageElement[0], mountOpts);
      return $messageElement;
    }

    function fetchHistoryPair(pairIndex, extra) {
      var pairTarget = deps.conversationState.snapshotSetIdentity(ctx.currentSetIdentity());
      var pairGen = historyWindow.snapshot().setGen;
      return deps.withCsrfAsync({ 'Content-Type': 'application/json' }).then(function(headers) {
        return deps.request('/history_pair', {
          method: 'POST',
          headers: headers,
          body: JSON.stringify(deps.conversationState.buildActiveSetPayload(pairTarget, Object.assign({ pair_index: pairIndex }, extra || {})))
        });
      }).then(function(r) {
        if (r.status === 401) {
          deps.redirectHomeOnAuthFailure();
          throw new Error('Session expired');
        }
        if (!r.ok) throw new Error('Failed to load message');
        return r.json();
      }).then(function(data) {
        if (!historyWindow.isLiveGen(pairGen)) throw new Error('Conversation switched while loading the message.');
        var currentId = ctx.currentSetId();
        if (data && data.set_id != null && data.set_id !== '' && String(data.set_id) !== String(currentId)) {
          throw new Error('Conversation switched while loading the message.');
        }
        ctx.noteSetVersionFromRead(data);
        return data;
      });
    }

    function ensureLoadOlderBar() {
      var document = deps.document;
      var existing = document.getElementById('load-older-bar');
      if (existing) return existing;
      var chat = document.getElementById('chat-content');
      if (!chat) return null;
      var bar = document.createElement('div');
      bar.id = 'load-older-bar';
      bar.className = 'load-older-bar';
      bar.hidden = true;
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.id = 'load-older-btn';
      btn.className = 'btn btn-sm btn-outline-secondary load-older-btn';
      btn.textContent = 'Load older messages';
      btn.addEventListener('click', function() { loadOlderMessages(); });
      bar.appendChild(btn);
      chat.insertBefore(bar, chat.firstChild);
      return bar;
    }

    function updateLoadOlderBar() {
      var bar = ensureLoadOlderBar();
      if (!bar) return;
      var btn = deps.document.getElementById('load-older-btn');
      var snap = historyWindow.snapshot();
      if (snap.hasMore && snap.offset > 0) {
        bar.hidden = false;
        if (btn) {
          btn.disabled = !!snap.loadingOlder;
          btn.textContent = snap.loadingOlder
            ? 'Loading…'
            : (snap.offset === 1
              ? 'Load older message'
              : 'Load older messages (' + snap.offset + ' earlier)');
        }
      } else {
        bar.hidden = true;
      }
    }

    function appendHistoryPair(userMsg, aiMsg, pairIndex, mountOpts) {
      var opts = Object.assign({ thumbnail: true, deferSrc: true }, mountOpts || {});
      deps.appendMessage(userMsg, 'user-message', pairIndex, opts);
      var formattedAi = deps.formatAiMessage(aiMsg);
      var $aiMsg = appendAiHistoryMessage(formattedAi, opts);
      $aiMsg.attr('data-original', aiMsg);
      // Settled history seeds its source from the known message data; the null
      // sequence means it never reports generating, however busy the tracker is.
      deps.bindMessagePlaybackSource($aiMsg[0], { original: aiMsg, visible: '', boundSeq: null, finished: true });
    }

    function applyHistoryPage(data, mode) {
      var document = deps.document;
      var page = historyWindow.applyPage(data, mode);
      var pairs = page.pairs;
      var start = page.start;

      if (page.mode === 'prepend') {
        var chat = document.getElementById('chat-content');
        var prevHeight = chat ? chat.scrollHeight : 0;
        var prevTop = chat ? chat.scrollTop : 0;
        var frag = document.createDocumentFragment();
        for (var i = 0; i < pairs.length; i++) {
          appendHistoryPair(pairs[i][0], pairs[i][1], start + i, {
            fragment: frag,
            thumbnail: true,
            skipScroll: true
          });
        }
        var bar = ensureLoadOlderBar();
        var before = bar && bar.nextSibling ? bar.nextSibling : (chat ? chat.firstChild : null);
        if (chat) chat.insertBefore(frag, before);
        if (chat) chat.scrollTop = prevTop + (chat.scrollHeight - prevHeight);
        deps.startDeferredThumbs(chat, false);
        updateLoadOlderBar();
        return;
      }

      var $chat = $('#chat-content');
      // Replacing the page detaches every bubble; finish the live stream source
      // so its queue completes instead of following the detached stream.
      deps.finishLiveStreamSource();
      $chat.empty();
      ensureLoadOlderBar();
      // Build the page off-DOM and mount it once: one stick sample and one pin
      // instead of a layout read and pin per bubble.
      var follow = deps.shouldStickChatToBottom();
      var pageFrag = document.createDocumentFragment();
      for (var j = 0; j < pairs.length; j++) {
        appendHistoryPair(pairs[j][0], pairs[j][1], start + j, {
          thumbnail: true, deferSrc: true, fragment: pageFrag, skipScroll: true
        });
      }
      if ($chat[0]) $chat[0].appendChild(pageFrag);
      if (follow) deps.scrollToBottom();
      updateLoadOlderBar();
      deps.setTimeout(function() {
        deps.scrollToBottom();
        deps.startDeferredThumbs(deps.document.getElementById('chat-content'), true);
      }, 0);
    }

    function loadOlderMessages() {
      var app = deps.getAppData();
      if (!app || !app.loggedIn) return;
      var req = historyWindow.beginOlderLoad({
        setId: app.lastSetId,
        setName: app.lastSet
      });
      if (!req) return;
      updateLoadOlderBar();
      var before = req.before;
      var gen = req.gen;
      var setId = req.setId;
      var setName = req.setName;
      return deps.withCsrfAsync({ 'Content-Type': 'application/json' }).then(function(headers) {
        return deps.request('/load_set', {
          method: 'POST',
          headers: headers,
          body: JSON.stringify({
            set_id: setId,
            set_name: setName,
            limit: req.limit,
            before: before,
            thumbnails: true
          })
        });
      }).then(function(r) {
        if (r.status === 401) return deps.handle401OrRetry(r, function() { return Promise.reject(new Error('unauthorized')); });
        if (!r.ok) throw new Error('Failed to load older messages');
        return r.json();
      }).then(function(data) {
        if (!historyWindow.isLiveGen(gen)) return;
        ctx.noteSetVersionFromRead(data);
        applyHistoryPage(data, 'prepend');
      }).catch(function(err) {
        deps.console.error('Failed to load older messages:', err);
      }).then(function() {
        historyWindow.noteOlderSettled(gen);
        updateLoadOlderBar();
      });
    }

    return {
      mountChatMessage: mountChatMessage,
      appendAiHistoryMessage: appendAiHistoryMessage,
      fetchHistoryPair: fetchHistoryPair,
      ensureLoadOlderBar: ensureLoadOlderBar,
      updateLoadOlderBar: updateLoadOlderBar,
      applyHistoryPage: applyHistoryPage,
      loadOlderMessages: loadOlderMessages
    };
  }

  return { createHistoryView: createHistoryView };
}));
