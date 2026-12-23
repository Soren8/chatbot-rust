(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.ChatGeneration = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Owned chat generation: send, regenerate (with the full-pair pre-read),
  // durable admission through the activity sync, streamed rendering with
  // per-frame coalescing, recovered-activity rendering, the pending image
  // attachment, and the live stream playback source. Every response is
  // fenced by its request sequence plus initiating set and generation; a
  // version conflict adopts the authoritative version and replays once.
  // Chat keeps the DOM event wiring and leaf render/playback sinks.
  //
  // deps: $, querySelectorAll(selector), isDocumentHidden(),
  // conversationState (ChatConversationState), streamDecoder
  // (ChatStreamDecoder), setContext, historyWindow, chatRequests,
  // activitySync, privacy (ChatPrivacy.createChatPrivacy), voiceLifecycle,
  // getAppData(), getDefaultSystemPrompt(), isVoiceModeActive(),
  // withCsrf(headers), sessionExpiredSendMessage, redirectHomeOnAuthFailure(),
  // appendMessage(text, cls, pairIndex), paintFailedAiTurn($user, text),
  // replaceChildrenNative(el, node), buildAiStreamChildren(),
  // buildAiErrorChildren(text), renderMarkdown(text),
  // bindMessagePlaybackSource(host, site), retargetMessagePlaybackSource(host, seq),
  // publishMessagePlaybackText($el, original, visible), finishMessagePlayback($el),
  // clearLocalOnlyTurn($user, $ai), removeLocalOnlyTurn($user),
  // liveUserPairIndex($user), fetchHistoryPair(pairIndex),
  // playMessageTts(button), primeDesktopTtsAudioFromGesture(),
  // scrollToBottom(), shouldStickChatToBottom(), setGeneratingState(on),
  // syncSendButtonState(), getLoadSets() -> loadSets|null, setTimeout(fn, ms),
  // requestAnimationFrame(fn)?, cancelAnimationFrame(id)?, console.
  // Optional remote hooks (defaults keep durable behavior): isRemoteSelected()
  // -> bool, remotePromptRequest(init) -> Promise<Response> (plain-text
  // stream), markRemoteLocalOnly($user, $ai), remoteAbort() -> Promise,
  // request(url, init)? (plain fetch via activitySync.request when present).

  // Canonical wire shape for data-original and source publishes alike.
  function combinedAiOriginal(fullVisibleText, fullThinkingText) {
    return fullVisibleText + (fullThinkingText ? '<think>' + fullThinkingText + '</think>' : '');
  }

  // Streaming bubbles re-render their whole text, so coalesce renders to one
  // per animation frame (immediate where frames are unavailable). flush()
  // renders a pending frame now; cancel() drops it.
  function createFrameRenderer(render, frames) {
    let handle = null;
    function run() { handle = null; render(); }
    function cancel() {
      if (handle === null) return;
      if (typeof frames.cancelAnimationFrame === 'function') frames.cancelAnimationFrame(handle);
      handle = null;
    }
    return {
      request() {
        if (handle !== null) return;
        if (typeof frames.requestAnimationFrame !== 'function') { render(); return; }
        handle = frames.requestAnimationFrame(run);
      },
      flush() {
        if (handle === null) return;
        cancel();
        render();
      },
      cancel,
    };
  }

  /** Extract a human-readable message from an error-response body. */
  function apiErrorText(text, fallback) {
    var raw = String(text || '').trim();
    if (!raw) return fallback || 'Request failed';
    try {
      var data = JSON.parse(raw);
      var msg = data && (data.message || data.error);
      if (msg) {
        if (data.error === 'version_conflict') return 'Chat state changed elsewhere; syncing and retrying.';
        return String(msg);
      }
    } catch (e) { /* not JSON — show raw text */ }
    return raw.length > 300 ? raw.slice(0, 300) + '…' : raw;
  }

  // Cancellation promises must never reject unobserved.
  function swallowCancel(promise) {
    if (promise && typeof promise.catch === 'function') promise.catch(function () {});
  }

  function createChatGeneration(deps) {
    var CS = deps.conversationState;
    var ctx = deps.setContext;
    var chatRequests = deps.chatRequests;
    var historyWindow = deps.historyWindow;
    var liveStreamPlaybackSource = null;
    var recoveredActivity = null;
    var pendingImageData = null;
    var pendingImagePreview = null;
    var remotePromptRun = 0;

    function $(selector) { return deps.$(selector); }
    function appendMessage(text, cls, pairIndex) { return deps.appendMessage(text, cls, pairIndex); }
    function frameRenderer(render) { return createFrameRenderer(render, deps); }
    function isLiveChatRequest(seq) { return chatRequests.isLive(seq); }
    function isLiveConversation(binding) { return ctx.isLiveConversation(binding); }
    function loadSetsQuietly() {
      var loadSets = deps.getLoadSets();
      if (typeof loadSets === 'function') loadSets(false);
    }

    function beginChatRequest() {
      var seq = chatRequests.begin();
      deps.setGeneratingState(true);
      return seq;
    }

    function finishChatRequest(seq) {
      if (!chatRequests.finish(seq)) return false;
      deps.syncSendButtonState();
      return true;
    }

    // A set switch abandons the outgoing generation: abort its fetch so the
    // reader settles, finish its detached playback source, drop its callbacks
    // via the bumped sequence, and leave the send controls usable. A replacement
    // request starts afterwards unaffected.
    function settleForSetSwitch() {
      if (chatRequests.isGenerating()) {
        chatRequests.abortQuietly();
        if (liveStreamPlaybackSource) {
          try { liveStreamPlaybackSource.finish(); } catch (e) {}
          liveStreamPlaybackSource = null;
        }
        deps.syncSendButtonState();
      }
    }

    // Replacing the history page detaches every bubble.
    function finishLiveStreamSource() {
      if (liveStreamPlaybackSource) liveStreamPlaybackSource.finish();
      liveStreamPlaybackSource = null;
    }

    function dropLiveStreamSource(source) {
      if (liveStreamPlaybackSource === source) liveStreamPlaybackSource = null;
    }

    function setPendingImage(data, preview) {
      pendingImageData = data;
      pendingImagePreview = preview;
    }

    function pendingImage() {
      return { data: pendingImageData, preview: pendingImagePreview };
    }

    // Durable admission: /chat and /regenerate go through the activity sync
    // (X-Generation-Mode: durable, idempotent replay), never a raw request.
    function generationResponse(kind, init) {
      return deps.activitySync.generationResponse(kind, init).then(function (response) {
        if (response.status === 409 && deps.activitySync.queued()) {
          $('#user-input').val(deps.activitySync.queued().message || '');
        }
        return response;
      });
    }

    function paintRecoveredActivity(recovered) {
      recovered.host.find('.ai-message-text').html(deps.renderMarkdown(recovered.visible));
      if (recovered.thinking) {
        recovered.host.find('.thinking-container').show();
        recovered.host.find('.thinking-content').text(recovered.thinking);
      }
      recovered.host.attr('data-original', combinedAiOriginal(recovered.visible, recovered.thinking));
    }
    // A reattach can replay thousands of events: paint once per frame, and
    // paint terminal events (error, saved) immediately.
    function renderRecoveredActivity(event) {
      if (!recoveredActivity || recoveredActivity.id !== event.generation_id) {
        if (recoveredActivity) recoveredActivity.frame.flush();
        appendMessage('', 'ai-message');
        var created = { id: event.generation_id, host: $('.ai-message:last-child'), visible: '', thinking: '' };
        created.frame = frameRenderer(function () { paintRecoveredActivity(created); });
        recoveredActivity = created;
      }
      var recovered = recoveredActivity;
      if (event.type === 'delta') recovered.visible += event.text;
      if (event.type === 'thinking') recovered.thinking += event.text;
      if (event.type !== 'error' && event.type !== 'saved') {
        recovered.frame.request();
        return;
      }
      recovered.frame.cancel();
      paintRecoveredActivity(recovered);
      if (event.type === 'error') {
        deps.replaceChildrenNative(recovered.host[0], deps.buildAiErrorChildren(event.text || 'Generation failed. Retry to send again.'));
        return;
      }
      recoveredActivity = null;
      $('#set-selector').trigger('change');
    }
    function renderInterruptedActivity() {
      if (recoveredActivity) {
        recoveredActivity.frame.flush();
        deps.replaceChildrenNative(recoveredActivity.host[0], deps.buildAiErrorChildren('Generation interrupted after server restart. Retry to send again.'));
        recoveredActivity = null;
      } else {
        appendMessage('Generation interrupted after server restart. Retry by sending your message again.', 'error-message');
      }
    }
    function discoverActivity(setId, loadGen) {
      if (!historyWindow.isLiveGen(loadGen)) return Promise.resolve();
      if (recoveredActivity) recoveredActivity.frame.cancel();
      recoveredActivity = null;
      return deps.activitySync.recover().catch(function () {});
    }

    function settleButtons($target) {
      try {
        $target.find('.regenerate-button').prop('disabled', false);
        const playBtn = $target.find('.play-button').prop('disabled', false);
        if (!playBtn.is(deps.voiceLifecycle.getCurrentButton())) playBtn.html('<i class="bi bi-play-fill"></i>');
      } catch (e) {}
    }

    function regenerateMessage(button) {
      if (chatRequests.isGenerating()) return;
      var app = deps.getAppData();
      if (app && (app.autoplayTTS || deps.isVoiceModeActive())) {
        deps.primeDesktopTtsAudioFromGesture();
      }
      const $aiMessageElement = $(button).closest('.message');
      const $previousUserMessage = $aiMessageElement.prev('.message.user-message');
      if ($previousUserMessage.length === 0) return;
      let userText = ($previousUserMessage.attr('data-original') || ($previousUserMessage.find('.user-message-text').text() || $previousUserMessage.text() || '').replace(/^\s*You:\s*/, '')).trim();
      // Ghost (never-saved) turns resend via /chat; only saved turns regenerate.
      if (CS.resolveRegenerateAction($previousUserMessage.attr('data-local-only') === '1') === 'resend-chat') {
        sendMessage({ reuseLastUser: true, message: userText });
        return;
      }
      const pairIndex = deps.liveUserPairIndex($previousUserMessage);
      if (pairIndex < 0) return;
      const needsFull = $previousUserMessage.attr('data-thumb') === '1' || /\[IMAGE:/.test(userText);
      if (needsFull && app && app.loggedIn) {
        var pairGen = historyWindow.snapshot().setGen;
        deps.fetchHistoryPair(pairIndex).then(function(full) {
          if (!historyWindow.isLiveGen(pairGen)) return;
          if (full && full.user) userText = full.user;
          performRegeneration($aiMessageElement[0], userText, pairIndex);
        }).catch(function() {
          if (!historyWindow.isLiveGen(pairGen)) return;
          performRegeneration($aiMessageElement[0], userText, pairIndex);
        });
        return;
      }
      performRegeneration($aiMessageElement[0], userText, pairIndex);
    }

    function performRegeneration(aiMessageElement, userText, pairIndex, opts) {
      opts = opts || {};
      const privacy = deps.privacy;
      // Regenerating a remote turn sends the text as a fresh remote prompt;
      // it never calls /regenerate against the retained saved set.
      if (isRemoteSelected()) {
        sendMessage({ reuseLastUser: true, message: userText });
        return;
      }
      if (!privacy.canSubmitChat()) { appendMessage(privacy.selectedModelProblem() || privacy.searchProblem() || 'Chat privacy is still loading.', 'error-message'); return; }
      const $target = $(aiMessageElement);
      $target.removeAttr('data-original');
      deps.replaceChildrenNative($target[0], deps.buildAiStreamChildren());

      const seq = beginChatRequest();
      // Initiating set plus generation; the tracker sequence alone stays live
      // across a set switch.
      const regenBinding = ctx.captureChatBinding(seq);
      // Same bubble, replacement generation: migrate its playback source so an
      // active queue continues seamlessly into the new text, and autoplay finds
      // the fresh sequence.
      liveStreamPlaybackSource = deps.retargetMessagePlaybackSource($target[0], seq);

      if (deps.getAppData().autoplayTTS || deps.isVoiceModeActive()) {
        const playBtn = $target.find('.play-button')[0];
        // The timer fires a task later; recheck the initiating binding so a
        // queued timer cannot start playback after a switch or replacement.
        if (playBtn) deps.setTimeout(() => { if (isLiveChatRequest(seq) && isLiveConversation(regenBinding)) deps.playMessageTts(playBtn); }, 50);
      }

      generationResponse('regenerate', {
        method: 'POST', headers: deps.withCsrf({ 'Content-Type': 'application/json' }),
        signal: chatRequests.signal(),
        body: JSON.stringify(ctx.activeSetPayload({
          message: userText,
          system_prompt: $('#user-system-prompt').val(),
          model_name: $('#modelSelect').val(),
          pair_index: pairIndex,
          web_search: $('#web-search-toggle').hasClass('btn-primary'),
          save_thoughts: $('#check-save-thoughts').is(':checked'),
          send_thoughts: $('#check-send-thoughts').is(':checked'),
          repeat_system_prompt: $('#check-repeat-system-prompt').is(':checked')
        }))
      })
      .then(response => {
        if (response.status === 401) { deps.redirectHomeOnAuthFailure(); throw new Error('Session expired'); }
        if (!response.ok) {
          return response.text().then(t => {
            let errData = null;
            try { errData = t ? JSON.parse(t) : null; } catch (e) { errData = null; }
            if (errData && errData.error === 'version_conflict' && isLiveChatRequest(seq) && isLiveConversation(regenBinding)) {
              // Adopt the authoritative version and replay the regeneration once.
              if (ctx.shouldApplyChatResponse(regenBinding, errData)) ctx.noteSetVersionFromResponse(errData);
              if (CS.shouldRetryVersionOnce(opts.versionRetried)) {
                return performRegeneration(aiMessageElement, userText, pairIndex, { versionRetried: true });
              }
              throw new Error('Chat state changed elsewhere; please try again.');
            }
            throw new Error(apiErrorText(t, 'Network response was not ok'));
          });
        }
        if (!isLiveChatRequest(seq) || !isLiveConversation(regenBinding)) {
          try { if (response.body && typeof response.body.cancel === 'function') swallowCancel(response.body.cancel()); } catch (e) {}
          return;
        }
        const reader = response.body.getReader();
        const decoder = new TextDecoder('utf-8');
        const $msgText = $target.find('.ai-message-text');
        const $thinkingWrap = $target.find('.thinking-container');
        const $thinkingContent = $target.find('.thinking-content');
        // Regenerate adapter: no console stripping, no EOF flush (residual is
        // dropped; console detail stays visible).
        const streamState = deps.streamDecoder.createStreamState();
        let hasWrittenToDOM = false;
        let fullVisibleText = '';
        let fullThinkingText = '';
        let wasSearching = false;
        let wasRateLimited = false;
        let visibleDirty = false;
        let thinkingDirty = false;
        let originalDirty = false;
        // One frame writes data-original, publishes to playback, renders, and
        // pins to the bottom once for every chunk since the last frame.
        const frame = frameRenderer(function () {
          if (!isLiveChatRequest(seq) || !isLiveConversation(regenBinding)) return;
          const nearBottom = deps.shouldStickChatToBottom();
          if (originalDirty) {
            const aiOriginal = combinedAiOriginal(fullVisibleText, fullThinkingText);
            $target.attr('data-original', aiOriginal);
            deps.publishMessagePlaybackText($target, aiOriginal, fullVisibleText);
          }
          if (visibleDirty) $msgText.html(deps.renderMarkdown(fullVisibleText));
          if (thinkingDirty) $thinkingContent.text(fullThinkingText);
          visibleDirty = thinkingDirty = originalDirty = false;
          if (nearBottom) deps.scrollToBottom();
        });

        function appendVisible(content) {
          if (!content) return;
          if (!isLiveConversation(regenBinding)) return;
          fullVisibleText += content;
          visibleDirty = true;
          frame.request();
          hasWrittenToDOM = true;
          if (wasSearching) {
            const $toggle = $target.find('.toggle-thinking');
            if ($target.find('.thinking-content').css('display') === 'none') {
              $toggle.html('<i class="bi bi-caret-right-fill"></i> Search completed.');
            }
          } else if (wasRateLimited) {
            const $toggle = $target.find('.toggle-thinking');
            if ($target.find('.thinking-content').css('display') === 'none') {
              $toggle.html('<i class="bi bi-caret-right-fill"></i> Show Thinking');
            }
          }
          originalDirty = true;
        }
        function appendThinking(content) {
          if (!content) return;
          if (!isLiveConversation(regenBinding)) return;
          fullThinkingText += content;
          $thinkingWrap.show();
          const $toggle = $thinkingWrap.find('.toggle-thinking');
          $toggle.show();

          if (!wasSearching && (content.includes('Searching') || content.includes('web search'))) {
            wasSearching = true;
            if ($target.find('.thinking-content').css('display') === 'none') {
              $toggle.html('<i class="bi bi-caret-right-fill"></i> Searching the web...');
            }
          }

          if (content.toLowerCase().includes('rate limited')) {
            wasRateLimited = true;
            if ($target.find('.thinking-content').css('display') === 'none') {
              $toggle.html('<i class="bi bi-caret-right-fill"></i> Rate limited — retrying...');
            }
          }

          thinkingDirty = true;
          frame.request();
          if (!hasWrittenToDOM) { $msgText.text(''); hasWrittenToDOM = true; }
          originalDirty = true;
        }
        function processBuffer(chunk) {
          deps.streamDecoder.pushChunk(streamState, chunk, {
            onVisible: appendVisible,
            onThinking: appendThinking,
            stripConsoleDetail: false
          });
        }
        function read() {
          reader.read().then(({done, value}) => {
            if (!isLiveChatRequest(seq) || !isLiveConversation(regenBinding)) {
              frame.cancel();
              try { if (typeof reader.cancel === 'function') swallowCancel(reader.cancel()); } catch (e) {}
              return;
            }
            if (done) {
              frame.flush();
              // Regenerate does not flush: the residual stays dropped.
              const finalAiOriginal = combinedAiOriginal(fullVisibleText, fullThinkingText);
              $target.attr('data-original', finalAiOriginal);
              settleButtons($target);
              finishChatRequest(seq);
              deps.finishMessagePlayback($target);
              var $regenUser = $target.prev('.message.user-message');
              deps.clearLocalOnlyTurn($regenUser, $target);
              loadSetsQuietly();
              return;
            }
            const chunk = decoder.decode(value, {stream:true});
            processBuffer(chunk);
            // Hidden pages get no animation frames; publish per chunk so
            // background voice playback still receives text.
            if (deps.isDocumentHidden()) frame.flush();
            read();
          }).catch(err => {
            if (!isLiveChatRequest(seq) || !isLiveConversation(regenBinding)) return;
            frame.flush();
            settleButtons($target);
            if (deps.activitySync.interrupted()) deps.replaceChildrenNative($target[0], deps.buildAiErrorChildren(err.message));
            finishChatRequest(seq);
            deps.finishMessagePlayback($target);
          });
        }
        read();
      })
      .catch(err => {
        if (!isLiveChatRequest(seq) || !isLiveConversation(regenBinding)) return;
        if (err.name === 'AbortError') {
          $target.find('.ai-message-text').append(' [Stopped]');
        } else {
          // Dedicated builder: exception text → textContent only (js/xss-through-exception).
          deps.replaceChildrenNative($target[0], deps.buildAiErrorChildren(err.message));
        }
        settleButtons($target);
        finishChatRequest(seq);
        // The [Stopped] suffix lives in visible DOM only; the source keeps
        // the last published original, so it is never spoken. Error chrome
        // likewise keeps the last published partial text.
        deps.finishMessagePlayback($target);
      });
    }

    // --- Remote OpenCode sessions (sidebar conversations, plain-text
    // stream, local-only turns). Keyed off the remote-view state injected
    // by chat.js (getRemoteSessionId), never the model picker, and never a
    // saved set: no set_id is sent and no set state is read or mutated. ---
    function remoteSessionId() {
      if (typeof deps.getRemoteSessionId === 'function') {
        try { return deps.getRemoteSessionId() || ''; } catch (e) { return ''; }
      }
      return '';
    }
    function isRemoteSelected() {
      if (typeof deps.isRemoteSelected === 'function') return !!deps.isRemoteSelected();
      return !!remoteSessionId();
    }
    function remoteFetch(url, init) {
      if (typeof deps.remotePromptRequest === 'function') return deps.remotePromptRequest(url, init);
      throw new Error('Remote transport unavailable');
    }
    function markRemoteLocalOnly($user, $clickedAi) {
      if (typeof deps.markRemoteLocalOnly === 'function') {
        deps.markRemoteLocalOnly($user, $clickedAi);
        return;
      }
      if ($user && $user.length) $user.attr('data-local-only', '1');
      if ($clickedAi && $clickedAi.length) $clickedAi.attr('data-local-only', '1');
    }
    function requestPlain(url, init) {
      if (deps.activitySync && typeof deps.activitySync.request === 'function') {
        return deps.activitySync.request(url, init);
      }
      if (typeof deps.request === 'function') return deps.request(url, init);
      return remoteFetch(url, init);
    }

    function sendMessage(opts) {
      opts = opts || {};
      const privacy = deps.privacy;
      // A remote conversation is not a saved set and no set privacy level
      // gates it, so the saved-set submit gate applies only otherwise.
      if (!isRemoteSelected() && !privacy.canSubmitChat()) { appendMessage(privacy.selectedModelProblem() || privacy.searchProblem() || 'Chat privacy is still loading.', 'error-message'); return; }
      const app = deps.getAppData();
      if (app && (app.autoplayTTS || deps.isVoiceModeActive())) {
        deps.primeDesktopTtsAudioFromGesture();
      }
      const $systemPromptElement = $('#user-system-prompt');
      const $userInputElement = $('#user-input');
      if ($systemPromptElement.length === 0 || $userInputElement.length === 0) {
        appendMessage('Chat system not properly initialized. Please refresh the page.', 'error-message');
        return;
      }
      const message = (opts.message != null ? String(opts.message) : $userInputElement.val()).trim();
      if (!message && !pendingImageData) return;
      const systemPrompt = $systemPromptElement.val() || deps.getDefaultSystemPrompt();

      // Same wire format as durable history: plain text + optional [IMAGE:data:...] tag.
      // appendMessage parses that tag into a preview <img> (same path as load_set).
      // Do not pre-build HTML with <img> here — textContent extraction would strip it and
      // leave no [IMAGE:...] tag to reconstruct, so the image only appeared after reload.
      // reuseLastUser retries already carry the composed text — do not append twice.
      let fullMessage = message;
      if (pendingImageData && !opts.reuseLastUser) {
        fullMessage = message + '\n[IMAGE:' + pendingImageData + ']';
      }

      const reuseLastUser = !!opts.reuseLastUser;
      let pairIndex;
      let $pendingUserMessage;
      if (reuseLastUser) {
        $pendingUserMessage = $('#chat-content .message.user-message').last();
        pairIndex = deps.liveUserPairIndex($pendingUserMessage);
      } else {
        const $ghost = $('#chat-content .message.user-message').last();
        // Remote turns are local-only too, but they are OpenCode's record,
        // not a failed send: never drop them as a ghost.
        if (!isRemoteSelected() && CS.isGhostTurn({
          attrLocalOnly: $ghost.attr('data-local-only'),
          computedLocalOnly: false
        })) {
          deps.removeLocalOnlyTurn($ghost);
        }
        pairIndex = CS.userPairIndexForDomIndex(
          historyWindow.getOffset(),
          deps.querySelectorAll('#chat-content .message.user-message').length);
        appendMessage(fullMessage, 'user-message', pairIndex);
        $pendingUserMessage = $('#chat-content .message.user-message').last();
      }

      const requestData = ctx.activeSetPayload({
        message: fullMessage,
        system_prompt: systemPrompt,
        model_name: $('#modelSelect').val(),
        web_search: $('#web-search-toggle').hasClass('btn-primary'),
        save_thoughts: $('#check-save-thoughts').is(':checked'),
        send_thoughts: $('#check-send-thoughts').is(':checked'),
        repeat_system_prompt: $('#check-repeat-system-prompt').is(':checked')
      });

      const seq = beginChatRequest();
      // Initiating set plus generation; the tracker sequence alone stays live
      // across a set switch.
      const chatBinding = ctx.captureChatBinding(seq);

      if (isRemoteSelected()) {
        sendRemoteMessage({
          seq: seq,
          chatBinding: chatBinding,
          fullMessage: fullMessage,
          message: message,
          reuseLastUser: reuseLastUser,
          $pendingUserMessage: $pendingUserMessage,
          opts: opts
        });
        return;
      }

      generationResponse('chat', {
        method: 'POST',
        headers: deps.withCsrf({ 'Content-Type': 'application/json' }),
        signal: chatRequests.signal(),
        body: JSON.stringify(requestData)
      })
        .then(response => {
          // Guard before every success mutation: a resolved response queued
          // behind a switch or replacement must not clear the live draft,
          // attachment, or ghost flag. The next stage drops undefined.
          if (!isLiveChatRequest(seq) || !isLiveConversation(chatBinding)) return;
          if (response.status === 401) throw new Error(deps.sessionExpiredSendMessage);
          if (!response.ok) {
            return response.text().then(t => {
              let errData = null;
              try { errData = t ? JSON.parse(t) : null; } catch (e) { errData = null; }
              if (errData && errData.error === 'version_conflict' && isLiveChatRequest(seq) && isLiveConversation(chatBinding)) {
                // Server rejected our stale version (e.g. the system prompt was
                // updated, or a turn finalized, elsewhere mid-flight). Adopt the
                // authoritative version and replay this turn once.
                if (ctx.shouldApplyChatResponse(chatBinding, errData)) ctx.noteSetVersionFromResponse(errData);
                if (CS.shouldRetryVersionOnce(opts.versionRetried)) {
                  return sendMessage({
                    reuseLastUser: true,
                    message: fullMessage,
                    versionRetried: true
                  });
                }
                throw new Error('Chat state changed elsewhere; please try again.');
              }
              throw new Error(apiErrorText(t, 'Network response was not ok'));
            });
          }
          $userInputElement.val('');
          if (pendingImagePreview) {
            pendingImagePreview.remove();
            pendingImagePreview = null;
          }
          pendingImageData = null;
          $('#image-input').val('');
          if ($pendingUserMessage.length) $pendingUserMessage.removeAttr('data-local-only');
          return response;
        })
        .then(response => {
          if (!response) return;
          if (!isLiveChatRequest(seq) || !isLiveConversation(chatBinding)) {
            try { if (response.body && typeof response.body.cancel === 'function') swallowCancel(response.body.cancel()); } catch (e) {}
            return;
          }
          const reader = response.body.getReader();
          const decoder = new TextDecoder('utf-8');
          appendMessage(null, 'ai-message');

          const $targetElement = $('.ai-message:last-child');
          // Bind this bubble's playback source to the new request sequence
          // before any text streams or autoplay fires.
          liveStreamPlaybackSource = deps.bindMessagePlaybackSource($targetElement[0], { original: '', visible: '', boundSeq: seq });

          if (deps.getAppData().autoplayTTS || deps.isVoiceModeActive()) {
            const playBtn = $targetElement.find('.play-button')[0];
            // The timer fires a task later; recheck the initiating binding so a
            // queued timer cannot start playback after a switch or replacement.
            if (playBtn) deps.setTimeout(() => { if (isLiveChatRequest(seq) && isLiveConversation(chatBinding)) deps.playMessageTts(playBtn); }, 50);
          }

          // Initial scroll to bottom when AI starts responding
          deps.scrollToBottom();
          const $messageTextElement = $targetElement.find('.ai-message-text');
          const $thinkingContainerWrapper = $targetElement.find('.thinking-container');
          const $thinkingContentElement = $targetElement.find('.thinking-content');
          // Chat adapter: strips console detail to the console and flushes the
          // residual at EOF/interrupt.
          const streamState = deps.streamDecoder.createStreamState();
          let hasWrittenToDOM = false;
          let fullVisibleText = '';
          let fullThinkingText = '';
          let wasSearching = false;
          let wasRateLimited = false;
          let visibleDirty = false;
          let thinkingDirty = false;
          let originalDirty = false;
          // One frame writes data-original, publishes to playback, renders, and
          // pins to the bottom once for every chunk since the last frame.
          const frame = frameRenderer(function () {
            if (!isLiveChatRequest(seq) || !isLiveConversation(chatBinding)) return;
            const nearBottom = deps.shouldStickChatToBottom();
            if (originalDirty) {
              const aiOriginal = combinedAiOriginal(fullVisibleText, fullThinkingText);
              $targetElement.attr('data-original', aiOriginal);
              deps.publishMessagePlaybackText($targetElement, aiOriginal, fullVisibleText);
            }
            if (visibleDirty) $messageTextElement.html(deps.renderMarkdown(fullVisibleText));
            if (thinkingDirty) $thinkingContentElement.text(fullThinkingText);
            visibleDirty = thinkingDirty = originalDirty = false;
            if (nearBottom) deps.scrollToBottom();
          });

          function appendVisible(content) {
            if (!content) return;
            if (!isLiveConversation(chatBinding)) return;
            fullVisibleText += content;
            visibleDirty = true;
            frame.request();
            hasWrittenToDOM = true;
            if (wasSearching) {
              const $toggle = $targetElement.find('.toggle-thinking');
              if ($targetElement.find('.thinking-content').css('display') === 'none') {
                $toggle.html('<i class="bi bi-caret-right-fill"></i> Search completed.');
              }
            } else if (wasRateLimited) {
              const $toggle = $targetElement.find('.toggle-thinking');
              if ($targetElement.find('.thinking-content').css('display') === 'none') {
                $toggle.html('<i class="bi bi-caret-right-fill"></i> Show Thinking');
              }
            }
            originalDirty = true;
          }
          function appendThinking(content) {
            if (!content) return;
            if (!isLiveConversation(chatBinding)) return;
            fullThinkingText += content;
            $thinkingContainerWrapper.show();
            const $toggle = $thinkingContainerWrapper.find('.toggle-thinking');
            $toggle.show();

            if (!wasSearching && (content.includes('Searching') || content.includes('web search'))) {
              wasSearching = true;
              if ($thinkingContentElement.css('display') === 'none') {
                $toggle.html('<i class="bi bi-caret-right-fill"></i> Searching the web...');
              }
            }

            if (content.toLowerCase().includes('rate limited')) {
              wasRateLimited = true;
              if ($thinkingContentElement.css('display') === 'none') {
                $toggle.html('<i class="bi bi-caret-right-fill"></i> Rate limited — retrying...');
              }
            }

            thinkingDirty = true;
            frame.request();
            if (!hasWrittenToDOM) { $messageTextElement.text(''); hasWrittenToDOM = true; }
            originalDirty = true;
          }
          function processChunk(chunk) {
            deps.streamDecoder.pushChunk(streamState, chunk, {
              onVisible: appendVisible,
              onThinking: appendThinking,
              stripConsoleDetail: true,
              onConsoleDetail(detail) { try { deps.console.error(detail); } catch (e) {} }
            });
          }
          function flushStreamRemainder() {
            deps.streamDecoder.flushRemainder(streamState, {
              onVisible: appendVisible,
              onThinking: appendThinking
            });
          }
          function readStream() {
            return reader.read().then(({ done, value }) => {
              if (!isLiveChatRequest(seq) || !isLiveConversation(chatBinding)) {
                frame.cancel();
                try { if (typeof reader.cancel === 'function') swallowCancel(reader.cancel()); } catch (e) {}
                return;
              }
              if (done) {
                flushStreamRemainder();
                frame.flush();

                const finalAiOriginal = combinedAiOriginal(fullVisibleText, fullThinkingText);
                $targetElement.attr('data-original', finalAiOriginal);
                settleButtons($targetElement);
                finishChatRequest(seq);
                deps.finishMessagePlayback($targetElement);
                historyWindow.noteChatPersisted(pairIndex);
                deps.clearLocalOnlyTurn($pendingUserMessage, $targetElement);
                loadSetsQuietly();
                return;
              }
              const chunk = decoder.decode(value, { stream: true });
              processChunk(chunk);
              // Hidden pages get no animation frames; publish per chunk so
              // background voice playback still receives text.
              if (deps.isDocumentHidden()) frame.flush();
              return readStream();
            }).catch(err => {
              if (!isLiveChatRequest(seq) || !isLiveConversation(chatBinding)) return;
              settleButtons($targetElement);
              try { deps.console.error('Stream read failed:', err); } catch (e) {}
              const errText = err && err.message ? err.message : String(err);
              flushStreamRemainder();
              appendVisible('\n[Error] The response stream was interrupted.');
              frame.flush();
              if (deps.activitySync.interrupted()) deps.paintFailedAiTurn($pendingUserMessage, errText);
              finishChatRequest(seq);
              deps.finishMessagePlayback($targetElement);
            });
          }
          readStream();
        })
        .catch(error => {
          if (!isLiveChatRequest(seq) || !isLiveConversation(chatBinding)) return;
          try { deps.console.error('Chat request failed:', error); } catch (e) {}
          if (error.name === 'AbortError') {
            const $lastAI = $('.ai-message:last-child');
            $lastAI.find('.ai-message-text').append(' [Stopped]');
            settleButtons($lastAI);
            // Visible-only suffix; the source keeps the last published
            // original so it is never spoken.
            deps.finishMessagePlayback($lastAI);
          } else {
            const errText = error && error.message ? error.message : String(error);
            if ($pendingUserMessage.length) {
              deps.paintFailedAiTurn($pendingUserMessage, errText);
              if (deps.isVoiceModeActive() && !opts.voiceRetried) {
                sendMessage({
                  reuseLastUser: true,
                  message: fullMessage,
                  voiceRetried: true
                });
                return;
              }
            } else {
              appendMessage(errText, 'error-message');
            }
          }
          finishChatRequest(seq);
        });
    }

    // Remote prompt: POST the plain-text stream endpoint and drive the same
    // render/TTS machinery as durable chat. Turns stay local-only (nothing
    // is saved or regenerated through history); client disconnect never
    // aborts OpenCode — only stopRemote (abort route) does.
    function sendRemoteMessage(ctxRemote) {
      var seq = ctxRemote.seq;
      var chatBinding = ctxRemote.chatBinding;
      var fullMessage = ctxRemote.fullMessage;
      var $pendingUserMessage = ctxRemote.$pendingUserMessage;
      var opts = ctxRemote.opts || {};
      var remoteId = remoteSessionId();
      var started = false;
      var $targetElement = null;

      function live() { return isLiveChatRequest(seq) && isLiveConversation(chatBinding); }

      // Exactly one end per start, and none once a newer prompt has started.
      var promptRun = ++remotePromptRun;
      var promptEnded = false;
      function endPrompt(outcome) {
        if (promptEnded || promptRun !== remotePromptRun) return;
        promptEnded = true;
        if (typeof deps.onRemotePromptEnd !== 'function') return;
        try { deps.onRemotePromptEnd(remoteId, outcome); } catch (e) {}
      }

      if (typeof deps.onRemotePromptStart === 'function') {
        try { deps.onRemotePromptStart(remoteId); } catch (e) {}
      }
      remoteFetch('/remote/sessions/' + encodeURIComponent(remoteId) + '/prompt', {
        method: 'POST',
        headers: deps.withCsrf({ 'Content-Type': 'application/json' }),
        signal: chatRequests.signal(),
        body: JSON.stringify({ message: ctxRemote.message != null ? ctxRemote.message : fullMessage })
      }).then(function (response) {
        if (!live()) {
          try { if (response.body && typeof response.body.cancel === 'function') swallowCancel(response.body.cancel()); } catch (e) {}
          endPrompt();
          return;
        }
        if (response.status === 401) throw new Error(deps.sessionExpiredSendMessage);
        if (!response.ok) {
          return response.text().then(function (t) { throw new Error(apiErrorText(t, 'Network response was not ok')); });
        }
        started = true;
        $('#user-input').val('');
        if (pendingImagePreview) { pendingImagePreview.remove(); pendingImagePreview = null; }
        pendingImageData = null;
        try { $('#image-input').val(''); } catch (e) {}

        appendMessage(null, 'ai-message');
        $targetElement = $('.ai-message:last-child');
        liveStreamPlaybackSource = deps.bindMessagePlaybackSource($targetElement[0], { original: '', visible: '', boundSeq: seq });
        if (deps.getAppData().autoplayTTS || deps.isVoiceModeActive()) {
          const playBtn = $targetElement.find('.play-button')[0];
          if (playBtn) deps.setTimeout(() => { if (live()) deps.playMessageTts(playBtn); }, 50);
        }
        deps.scrollToBottom();
        const $messageTextElement = $targetElement.find('.ai-message-text');
        const $thinkingContainerWrapper = $targetElement.find('.thinking-container');
        const $thinkingContentElement = $targetElement.find('.thinking-content');
        const reader = response.body.getReader();
        const decoder = new TextDecoder('utf-8');
        const streamState = deps.streamDecoder.createStreamState();
        let hasWrittenToDOM = false;
        let fullVisibleText = '';
        let fullThinkingText = '';
        let visibleDirty = false;
        let thinkingDirty = false;
        let originalDirty = false;
        const frame = frameRenderer(function () {
          if (!live()) return;
          const nearBottom = deps.shouldStickChatToBottom();
          if (originalDirty) {
            const aiOriginal = combinedAiOriginal(fullVisibleText, fullThinkingText);
            $targetElement.attr('data-original', aiOriginal);
            deps.publishMessagePlaybackText($targetElement, aiOriginal, fullVisibleText);
          }
          if (visibleDirty) $messageTextElement.html(deps.renderMarkdown(fullVisibleText));
          if (thinkingDirty) $thinkingContentElement.text(fullThinkingText);
          visibleDirty = thinkingDirty = originalDirty = false;
          if (nearBottom) deps.scrollToBottom();
        });
        function appendVisible(content) {
          if (!content || !isLiveConversation(chatBinding)) return;
          fullVisibleText += content; visibleDirty = true; frame.request(); hasWrittenToDOM = true; originalDirty = true;
        }
        function appendThinking(content) {
          if (!content || !isLiveConversation(chatBinding)) return;
          fullThinkingText += content;
          $thinkingContainerWrapper.show();
          $thinkingContainerWrapper.find('.toggle-thinking').show();
          thinkingDirty = true; frame.request(); originalDirty = true;
          if (!hasWrittenToDOM) { $messageTextElement.text(''); hasWrittenToDOM = true; }
        }
        function flushStreamRemainder() {
          deps.streamDecoder.flushRemainder(streamState, { onVisible: appendVisible, onThinking: appendThinking });
        }
        function settleRemote() {
          frame.flush();
          // An empty reply (stream ended with no visible text) must never
          // leave a stuck "Thinking…": show a short empty-reply notice.
          if (!fullVisibleText.trim()) {
            appendVisible('(empty reply from OpenCode)');
          }
          const finalAiOriginal = combinedAiOriginal(fullVisibleText, fullThinkingText);
          $targetElement.attr('data-original', finalAiOriginal);
          settleButtons($targetElement);
          markRemoteLocalOnly($pendingUserMessage, $targetElement);
          finishChatRequest(seq);
          deps.finishMessagePlayback($targetElement);
          endPrompt();
        }
        function readStream() {
          return reader.read().then(function (result) {
            if (!live()) {
              frame.cancel();
              try { if (typeof reader.cancel === 'function') swallowCancel(reader.cancel()); } catch (e) {}
              endPrompt();
              return;
            }
            if (typeof deps.onRemotePromptProgress === 'function') {
              try { deps.onRemotePromptProgress(remoteId); } catch (e) {}
            }
            if (result.done) {
              flushStreamRemainder();
              settleRemote();
              return;
            }
            const chunk = decoder.decode(result.value, { stream: true });
            deps.streamDecoder.pushChunk(streamState, chunk, {
              onVisible: appendVisible, onThinking: appendThinking,
              stripConsoleDetail: true,
              onConsoleDetail: function (detail) { try { deps.console.error(detail); } catch (e) {} }
            });
            if (deps.isDocumentHidden()) frame.flush();
            return readStream();
          }).catch(function (err) {
            if (!live()) { endPrompt(); return; }
            settleButtons($targetElement);
            try { deps.console.error('Remote stream read failed:', err); } catch (e) {}
            flushStreamRemainder();
            appendVisible('\n[Error] The response stream was interrupted.');
            settleRemote();
          });
        }
        readStream();
      }).catch(function (error) {
        if (!live()) { endPrompt(); return; }
        try { deps.console.error('Remote chat request failed:', error); } catch (e) {}
        if (error && error.name === 'AbortError') {
          const $lastAI = $('.ai-message:last-child');
          $lastAI.find('.ai-message-text').append(' [Stopped]');
          settleButtons($lastAI);
          markRemoteLocalOnly($pendingUserMessage, $lastAI);
          deps.finishMessagePlayback($lastAI);
          endPrompt();
        } else {
          endPrompt({ failed: true });
          const errText = error && error.message ? error.message : String(error);
          if ($pendingUserMessage && $pendingUserMessage.length) {
            deps.paintFailedAiTurn($pendingUserMessage, errText);
            if (deps.isVoiceModeActive() && !opts.voiceRetried) {
              sendMessage({ reuseLastUser: true, message: fullMessage, voiceRetried: true });
              return;
            }
            markRemoteLocalOnly($pendingUserMessage, $pendingUserMessage.next && $pendingUserMessage.next('.message.ai-message'));
          } else {
            appendMessage(errText, 'error-message');
          }
        }
        finishChatRequest(seq);
      });
    }

    // Explicit remote abort (Stop / voice barge-in while remote selected).
    async function stopRemote() {
      const remoteId = remoteSessionId();
      if (!remoteId) return;
      try {
        await requestPlain('/remote/sessions/' + encodeURIComponent(remoteId) + '/abort', {
          method: 'POST',
          headers: deps.withCsrf({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({})
        });
      } catch (e) { /* abort is best-effort; the stream ends on done/error/close */ }
    }

    // Voice amend while remote selected: amend-by-regenerate cannot rewrite
    // an OpenCode turn, so send the amended text as a fresh remote prompt
    // instead of calling /regenerate (smallest correct option).
    function amendRemoteTurn($user, finalText) {
      if (!$user || !$user.length) return false;
      sendMessage({ reuseLastUser: false, message: String(finalText || '') });
      return true;
    }

    return {
      sendRemoteMessage: sendRemoteMessage,
      stopRemote: stopRemote,
      amendRemoteTurn: amendRemoteTurn,
      isRemoteSelected: isRemoteSelected,
      remoteSessionId: remoteSessionId,
      beginChatRequest: beginChatRequest,
      finishChatRequest: finishChatRequest,
      settleForSetSwitch: settleForSetSwitch,
      finishLiveStreamSource: finishLiveStreamSource,
      dropLiveStreamSource: dropLiveStreamSource,
      setPendingImage: setPendingImage,
      pendingImage: pendingImage,
      generationResponse: generationResponse,
      renderRecoveredActivity: renderRecoveredActivity,
      renderInterruptedActivity: renderInterruptedActivity,
      discoverActivity: discoverActivity,
      regenerateMessage: regenerateMessage,
      performRegeneration: performRegeneration,
      sendMessage: sendMessage
    };
  }

  return {
    combinedAiOriginal: combinedAiOriginal,
    createFrameRenderer: createFrameRenderer,
    apiErrorText: apiErrorText,
    createChatGeneration: createChatGeneration
  };
}));
