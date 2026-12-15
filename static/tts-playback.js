(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.ChatTtsPlayback = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var sentenceSerial = 0;
  function sentenceOperationId() {
    return 'tts-' + Date.now().toString(36) + '-' + (++sentenceSerial).toString(36) + '-' + Math.floor(Math.random() * 0x100000000).toString(36);
  }

  // Owned desktop/native TTS sentence queues and desktop clip pipeline.
  // Single owner for the streaming discover/pump/retry loops; chat keeps
  // DOM/event composition (button UI, STT abort, VAD reset, text-change
  // wakeup via observeChanges) and wires explicit adapters to the shared
  // single voice lifecycle (isLive/onComplete/preload cache/adopt/release),
  // voice-text (split/sanitize/terminator) and HTTP/native/platform helpers.
  // Answer text/progress arrive ONLY through the explicit per-message source
  // (static/playback-source.js), published at chat's generation/rendering
  // transitions; queues wake on source.subscribe plus the observeChanges
  // backstop and poll fallback, and never infer progress from buttons/DOM.
  // No globals, no duplicate mutable authority, no new locks. Existing retry
  // bounds/backoffs, callback order and generation guards are retained; native
  // expired-token recovery restarts the closed queue from its logical jobs.
  //
  // Desktop clip pipeline deps (createDesktopClipPipeline):
  // isLive(sessionId), sanitize(text), hasPreload(key), getPreload(key),
  // setPreload(key, promise), deletePreload(key), getAbortSignal(),
  // fetchVoiceRetry(url, options, attempts), withCsrf(headers),
  // getAudio(), createObjectUrl(blob), adoptBlobUrl(url),
  // releaseBlobUrl(url), isVoiceModeActive(), noteClipStarted(),
  // noteClipFinished(), notifyStarted(), notifyEnded(), logError(msg...),
  // setTimeout(fn, ms), clearTimeout(id),
  // registerClipCanceller(entry), unregisterClipCanceller(entry),
  // deferWhilePaused(start) -> true when a barge-in pause holds the start.
  //
  // Desktop queue deps (playFixedSentenceList / playMessageBodyTts):
  // isLive(sessionId), onComplete(button), source (explicit per-message
  // playback source: getText()/isGenerating()/subscribe()),
  // split(text), terminator(text), preload(sessionId, text),
  // playOne(sessionId, text) -> true | false (transient failure) |
  // TTS_PLAY_PERMANENT_FAILURE, reportVoice(kind, msg), appendMessage(text, cls),
  // logError(msg...), setTimeout(fn, ms), clearTimeout(id),
  // isVoiceModeActive(), observeChanges(onChange) -> disconnect|null,
  // registerClipCanceller(entry), unregisterClipCanceller(entry).
  //
  // Native queue deps (playNativeVoiceModeTts):
  // voiceLifecycle (single owner for generation guards/notes), split,
  // terminator, sanitize, source (explicit per-message playback source set by
  // initMessageContext at the original point; getText/isGenerating/subscribe
  // read the initialized source),
  // initMessageContext() (message association at the original
  // point; source reads the initialized context),
  // observeChanges(onChange),
  // fetchVoiceRetry, withCsrf, sleepMs(ms), isRetryableVoiceStatus(status),
  // getNativeBridge() -> NativeVoiceTts|null, streamUrl(token),
  // cancelToken(token), stopDesktop(), stopAll(opts), abortStt(), vadReset(),
  // resetPlayButton(btn), clearMessageUi(), syncSendButton(),
  // setButtonPlaying(button), notifyStarted(), notifyEnded(), reportVoice(),
  // appendMessage(), logError(), setTimeout(), clearTimeout(),
  // isVoiceModeActive(), getSessionPromise(), setSessionPromise(p),
  // setSessionListener(l), nativeStop() -> promise,
  // invalidateNative(), finishNative(gen, button), fallbackPlay(button, opts),
  // createAbortController().

  const MAX_TTS_SENTENCE_RETRIES = 3;
  const MAX_NATIVE_TTS_LOOKAHEAD = 4;
  const MAX_TTS_OUTSTANDING_BATCHES = 2;
  const MAX_TTS_BATCH_CHARS = 600;
  const MAX_TTS_CLIP_ATTEMPTS = 2;
  const TTS_CLIP_RETRY_BACKOFF_MS = 400;
  // playOne outcome for a failure that replaying the sentence cannot fix
  // (HTTP 4xx other than 408/429, autoplay block, undecodable clip).
  const TTS_PLAY_PERMANENT_FAILURE = 'permanent-failure';

  function isPermanentHttpStatus(status) {
    return status >= 400 && status < 500 && status !== 408 && status !== 429;
  }

  // Leading sentences joined with single spaces up to maxChars; always at
  // least one sentence, never split.
  function takeTtsBatch(sentences, maxChars) {
    var limit = (maxChars == null) ? MAX_TTS_BATCH_CHARS : maxChars;
    var text = '';
    var count = 0;
    while (count < sentences.length) {
      var sentence = String(sentences[count] || '').trim();
      var joined = (text && sentence) ? text + ' ' + sentence : (text || sentence);
      if (text && joined.length > limit) break;
      text = joined;
      count++;
    }
    return { count: count, text: text };
  }

  // Per-play batch former. The first batch is one sentence; later batches
  // take every queued sentence up to MAX_TTS_BATCH_CHARS. With a source, the
  // batches requested are recorded as source.ttsBatchPlan, and a play starts
  // by regrouping along a recorded plan while its texts match, so a replay
  // requests the same texts as the play that recorded it. A play that
  // follows the plan only replaces it once it goes further; one that
  // diverged records its own batches.
  function createTtsBatcher(source) {
    var recorded = (source && Array.isArray(source.ttsBatchPlan)) ? source.ttsBatchPlan : [];
    var following = recorded.length > 0;
    var plan = [];
    function next(queue) {
      var batch = null;
      if (following && plan.length < recorded.length) {
        var step = recorded[plan.length];
        if (step && step.count <= queue.length) {
          var candidate = takeTtsBatch(queue.slice(0, step.count), Infinity);
          if (candidate.text === step.text) batch = candidate;
        }
        if (!batch) following = false;
      }
      if (!batch) batch = takeTtsBatch(plan.length === 0 ? queue.slice(0, 1) : queue);
      queue.splice(0, batch.count);
      plan.push({ count: batch.count, text: batch.text });
      if (source && (!following || plan.length > recorded.length)) source.ttsBatchPlan = plan.slice();
      return batch.text;
    }
    return { next: next };
  }

  function desktopSentenceRetryDelay(retries, isVoiceModeActive, isLive, outcome) {
    if (outcome === TTS_PLAY_PERMANENT_FAILURE) return null;
    if (!(retries < MAX_TTS_SENTENCE_RETRIES || (isVoiceModeActive() && isLive()))) return null;
    retries += 1;
    return isVoiceModeActive()
      ? Math.min(400 * retries, 3000)
      : 400 * retries;
  }

  function createDesktopClipPipeline(deps) {
    deps = deps || {};
    var isLive = deps.isLive;
    var sanitize = deps.sanitize;
    var hasPreload = deps.hasPreload;
    var getPreload = deps.getPreload;
    var setPreload = deps.setPreload;
    var deletePreload = deps.deletePreload;
    var getAbortSignal = deps.getAbortSignal;
    var fetchVoiceRetry = deps.fetchVoiceRetry;
    var withCsrf = deps.withCsrf;
    var getSetId = deps.getSetId;
    var getAudio = deps.getAudio;
    var createObjectUrl = deps.createObjectUrl;
    var adoptBlobUrl = deps.adoptBlobUrl;
    var releaseBlobUrl = deps.releaseBlobUrl;
    var isVoiceModeActive = deps.isVoiceModeActive;
    var noteClipStarted = deps.noteClipStarted;
    var noteClipFinished = deps.noteClipFinished;
    var notifyStarted = deps.notifyStarted;
    var notifyEnded = deps.notifyEnded;
    var logError = deps.logError;
    var setTimeoutFn = deps.setTimeout;
    var revokeObjectUrl = deps.revokeObjectUrl;
    var clearTimeoutFn = deps.clearTimeout;
    var registerClipCanceller = deps.registerClipCanceller;
    var unregisterClipCanceller = deps.unregisterClipCanceller;
    var deferWhilePaused = deps.deferWhilePaused;
    var activeClips = new Set();
    var sentenceOperations = new Map();

    // Session cancellation: silently settle every active clip for the session
    // (all when sessionId is null). Silent skips note/notify; stop owns those.
    function cancelSession(sessionId) {
      sentenceOperations.forEach(function (operation, key) {
        if (sessionId == null || key.indexOf(sessionId + ':') === 0) sentenceOperations.delete(key);
      });
      var targets = [];
      activeClips.forEach(function (entry) {
        if (sessionId == null || !entry || entry.sessionId === sessionId) targets.push(entry);
      });
      targets.forEach(function (entry) {
        entry.cancel();
      });
    }

    function fetchClip(sessionId, text) {
      if (!isLive(sessionId)) return Promise.resolve(null);
      var cleaned = sanitize(text);
      if (!cleaned) return Promise.resolve(null);

      var cacheKey = sessionId + ':' + cleaned;
      if (hasPreload(cacheKey)) {
        return getPreload(cacheKey);
      }

      var signal = getAbortSignal();
      var sentenceOperation = sentenceOperations.get(cacheKey);
      if (!sentenceOperation) { sentenceOperation = sentenceOperationId(); sentenceOperations.set(cacheKey, sentenceOperation); }
      function admit() { return fetchVoiceRetry('/tts', {
        method: 'POST',
        headers: withCsrf({ 'Content-Type': 'application/json', 'Idempotency-Key': sentenceOperation }),
        body: JSON.stringify(Object.assign({ text: cleaned }, getSetId && getSetId() ? { set_id: getSetId() } : {})),
        signal: signal
      }).then(function (r) { return r.json(); }); }
      function download(data, renewed) {
        if (!isLive(sessionId) || !data || !data.token) return null;
        return fetchVoiceRetry('/tts_stream/' + encodeURIComponent(data.token), {
          method: 'GET', headers: withCsrf({}), signal: signal
        }, MAX_TTS_CLIP_ATTEMPTS).catch(function (err) {
          if (!renewed && err && err.status === 404 && isLive(sessionId)) return admit().then(function (fresh) { return download(fresh, true); });
          throw err;
        });
      }
      var promise = admit().then(function (data) { return download(data, false); })
      .then(function (res) {
        if (!res || !isLive(sessionId)) return null;
        return res.blob();
      })
      .then(function (blob) {
        if (!blob || !isLive(sessionId)) return null;
        var clip = {
          blobUrl: null,
          blob: blob,
          cleanUp: function () {
            if (clip.blobUrl) {
              try { revokeObjectUrl(clip.blobUrl); } catch (e) { /* ignore */ }
              clip.blobUrl = null;
            }
          }
        };
        return clip;
      })
      .catch(function (err) {
        deletePreload(cacheKey);
        throw err;
      });

      setPreload(cacheKey, promise);
      return promise;
    }

    function preloadSentence(sessionId, text) {
      if (!isLive(sessionId) || !text) return;
      var cleaned = sanitize(text);
      if (!cleaned) return;
      var cacheKey = sessionId + ':' + cleaned;
      if (hasPreload(cacheKey)) return;
      fetchClip(sessionId, text).catch(function () {});
    }

    function playOne(sessionId, text) {
      if (!isLive(sessionId)) return Promise.resolve(false);
      var cleaned = sanitize(text);
      if (!cleaned) return Promise.resolve(true);

      var cacheKey = sessionId + ':' + cleaned;
      var cached = getPreload(cacheKey);

      var getClipPromise = cached
        ? Promise.resolve(cached)
        : fetchClip(sessionId, text);
      deletePreload(cacheKey);

      return getClipPromise.then(function (clip) {
        if (!isLive(sessionId) || !clip || !clip.blob) return false;
        var audio = getAudio();
        return new Promise(function (resolve) {
          if (!isLive(sessionId)) {
            clip.cleanUp();
            resolve(false);
            return;
          }
          var settled = false;
          var clipAttempt = 0;
          var retryTimer = null;
          var onEndedHandler = null;
          var onErrorHandler = null;
          var clipEntry = null;

          var finish = function (ok, opts) {
            opts = opts || {};
            if (settled) return;
            settled = true;
            if (retryTimer != null) {
              try { clearTimeoutFn(retryTimer); } catch (e) { /* ignore */ }
              retryTimer = null;
            }
            if (clipEntry) {
              activeClips.delete(clipEntry);
              unregisterClipCanceller(clipEntry);
              clipEntry = null;
            }
            // Guarded clear: a replacement clip may already own the shared
            // element when an old session settles late; never clear foreign
            // handlers.
            if (audio) {
              try {
                if (!onEndedHandler || audio.onended === onEndedHandler) audio.onended = null;
              } catch (e) { /* ignore */ }
              try {
                if (!onErrorHandler || audio.onerror === onErrorHandler) audio.onerror = null;
              } catch (e) { /* ignore */ }
            }
            var playedUrl = clip.blobUrl;
            // Original finish owns the URL from here on via cleanUp +
            // releaseBlobUrlIfCurrent; preserve order exactly.
            if (clip.cleanUp) clip.cleanUp();
            if (typeof releaseBlobUrl === 'function') releaseBlobUrl(playedUrl);
            if (!opts.silent && isVoiceModeActive()) {
              noteClipFinished();
              if (typeof notifyEnded === 'function') notifyEnded();
            }
            if (opts.silent || opts.forceFalse) resolve(false);
            else if (opts.permanent && isLive(sessionId)) resolve(TTS_PLAY_PERMANENT_FAILURE);
            else resolve(!!ok && isLive(sessionId));
          };

          clipEntry = {
            sessionId: sessionId,
            cancel: function () { finish(false, { silent: true, forceFalse: true }); }
          };
          activeClips.add(clipEntry);
          registerClipCanceller(clipEntry);

          var startClip = function () {
            if (settled) return;
            // Barge-in pause: a fetched clip waits for resume.
            if (typeof deferWhilePaused === 'function' && deferWhilePaused(startClip)) return;
            clipAttempt += 1;
            var myAttempt = clipAttempt;
            var attemptFailed = false;
            var failAttempt = function (err) {
              if (settled || attemptFailed || myAttempt !== clipAttempt) return;
              attemptFailed = true;
              if (err && err.name === 'NotAllowedError') {
                logError('TTS audio.play() failed:', err);
                finish(false, { permanent: true });
                return;
              }
              if (clipAttempt >= MAX_TTS_CLIP_ATTEMPTS || !isLive(sessionId)) {
                finish(false, { permanent: !!(err && err.undecodable) });
                return;
              }
              retryTimer = setTimeoutFn(function () {
                retryTimer = null;
                if (settled || !isLive(sessionId)) return;
                startClip();
              }, TTS_CLIP_RETRY_BACKOFF_MS * clipAttempt);
            };
            if (clip.cleanUp) clip.cleanUp();
            var freshUrl = null;
            try {
              if (isLive(sessionId) && clip.blob) {
                freshUrl = createObjectUrl(clip.blob);
              }
            } catch (e) { /* fall through to failAttempt */ }
            if (!freshUrl) {
              failAttempt(null);
              return;
            }
            clip.blobUrl = freshUrl;
            adoptBlobUrl(clip.blobUrl);
            onEndedHandler = function () { finish(true); };
            onErrorHandler = function () {
              var undecodable = false;
              try {
                var mediaErr = audio.error;
                logError('TTS clip media error:',
                  mediaErr && mediaErr.code, mediaErr && mediaErr.message);
                // MEDIA_ERR_DECODE (3) / MEDIA_ERR_SRC_NOT_SUPPORTED (4).
                undecodable = !!mediaErr && (mediaErr.code === 3 || mediaErr.code === 4);
              } catch (e) { /* ignore */ }
              failAttempt(undecodable ? { undecodable: true } : null);
            };
            audio.onended = onEndedHandler;
            audio.onerror = onErrorHandler;
            audio.src = clip.blobUrl;
            if (isVoiceModeActive()) {
              noteClipStarted();
              if (typeof notifyStarted === 'function') notifyStarted();
            }
            var playPromise = audio.play();
            if (playPromise && typeof playPromise.then === 'function') {
              playPromise.catch(function (err) {
                if (!err || err.name !== 'NotAllowedError') {
                  logError('TTS audio.play() rejected:',
                    err && err.name, err && err.message);
                }
                failAttempt(err);
              });
            }
          };
          startClip();
        });
      }).catch(function (err) {
        if (err && (err.name === 'AbortError' || (err.message && err.message.indexOf('aborted') !== -1))) {
          return false;
        }
        logError('TTS error:', err && err.name);
        return (err && isPermanentHttpStatus(err.status)) ? TTS_PLAY_PERMANENT_FAILURE : false;
      });
    }

    return {
      fetchClip: fetchClip,
      preloadSentence: preloadSentence,
      playOne: playOne,
      cancelSession: cancelSession
    };
  }

  function playFixedSentenceList(deps, sessionId, button, sentences) {
    var isLive = deps.isLive;
    var onComplete = deps.onComplete;
    var preload = deps.preload;
    var playOne = deps.playOne;
    var reportVoice = deps.reportVoice;
    var appendMessage = deps.appendMessage;
    var logError = deps.logError;
    var setTimeoutFn = deps.setTimeout;
    var clearTimeoutFn = (typeof deps.clearTimeout === 'function') ? deps.clearTimeout
      : ((typeof clearTimeout === 'function') ? function (id) { try { clearTimeout(id); } catch (e) { /* ignore */ } } : function () {});
    var isVoiceModeActive = deps.isVoiceModeActive;

    var queue = (sentences || []).slice();
    var batcher = createTtsBatcher(null);
    var batches = [];
    var sentenceRetries = 0;
    var cancelled = false;
    var retryTimer = null;
    var queueEntry = { sessionId: sessionId, cancel: function () { dispose(); } };

    function issueBatch() {
      if (batches.length || !queue.length) return;
      batches.push(batcher.next(queue));
      preload(sessionId, batches[0]);
    }

    function dispose() {
      cancelled = true;
      if (retryTimer != null) {
        try { clearTimeoutFn(retryTimer); } catch (e) { /* ignore */ }
        retryTimer = null;
      }
      unregisterQueue();
    }

    function unregisterQueue() {
      if (deps.unregisterClipCanceller) {
        try { deps.unregisterClipCanceller(queueEntry); } catch (e) { /* ignore */ }
      }
    }

    function pump() {
      if (cancelled || !isLive(sessionId)) return;
      issueBatch();
      if (!batches.length) {
        unregisterQueue();
        onComplete(button);
        return;
      }
      var next = batches.shift();
      issueBatch();
      playOne(sessionId, next).then(function (ok) {
        if (cancelled || !isLive(sessionId)) return;
        if (ok !== true) {
          var delay = desktopSentenceRetryDelay(sentenceRetries, isVoiceModeActive, function () { return isLive(sessionId); }, ok);
          if (delay !== null) {
            sentenceRetries += 1;
            batches.unshift(next);
            retryTimer = setTimeoutFn(function () {
              retryTimer = null;
              if (cancelled || !isLive(sessionId)) return;
              pump();
            }, delay);
            return;
          }
          sentenceRetries = 0;
          queue.length = 0;
          batches.length = 0;
          logError('Desktop TTS sentence failed after retries');
          reportVoice('VOICE-ERROR', 'TTS sentence failed (fixed list)');
          appendMessage('Voice output failed. Try again.', 'error-message');
          unregisterQueue();
          onComplete(button);
          return;
        }
        sentenceRetries = 0;
        pump();
      });
    }

    issueBatch();
    if (deps.registerClipCanceller) {
      try { deps.registerClipCanceller(queueEntry); } catch (e) { /* ignore */ }
    }
    pump();
    return { cancel: dispose, dispose: dispose };
  }

  function playMessageBodyTts(deps, sessionId, button) {
    var isLive = deps.isLive;
    var onComplete = deps.onComplete;
    var source = deps.source;
    var getText = function () { return source.getText(); };
    var isGenerating = function () { return source.isGenerating(); };
    var split = deps.split;
    var terminator = deps.terminator;
    var preload = deps.preload;
    var playOne = deps.playOne;
    var reportVoice = deps.reportVoice;
    var appendMessage = deps.appendMessage;
    var logError = deps.logError;
    var setTimeoutFn = deps.setTimeout;
    var clearTimeoutFn = deps.clearTimeout;
    var isVoiceModeActive = deps.isVoiceModeActive;
    var observeChanges = deps.observeChanges;

    var consumedLen = 0;
    // Start of the last queued sentence: text before it is never re-split,
    // so discovery cost tracks unconsumed text, not the whole reply.
    var windowStart = 0;
    var queue = [];
    var batcher = createTtsBatcher(source);
    var batches = [];
    var running = false;
    var disconnectObserver = null;
    var disconnectSource = null;
    var pollTimer = null;
    var sentenceRetries = 0;
    var retryScheduled = false;
    var retryTimer = null;
    var cancelled = false;
    var queueEntry = { sessionId: sessionId, cancel: function () { dispose(); } };

    function discoverAbsolute() {
      if (cancelled || !isLive(sessionId)) return;
      var full = getText();
      if (!full || full.length <= consumedLen) return;
      if (windowStart > full.length) windowStart = 0;
      var base = windowStart;
      var sentences = split(base ? full.slice(base) : full);
      for (var i = 0; i < sentences.length; i++) {
        var s = sentences[i];
        s.start += base;
        s.end += base;
        if (s.end <= consumedLen) continue;
        if (consumedLen > s.start) {
          var spoken = full.slice(s.start, consumedLen);
          var tail = s.text.slice(spoken.length);
          if (tail && /^[\.\!\?…\"'”’\)\]]+$/.test(tail) && spoken + tail === s.text) continue;
        }
        var isTrailingFragment = (i === sentences.length - 1);
        if (isTrailingFragment && !terminator(s.text) && isGenerating()) break;
        queue.push(s.text);
        consumedLen = s.end;
        windowStart = s.start;
      }
      issueBatch();
    }

    function issueBatch() {
      if (batches.length || !queue.length) return;
      batches.push(batcher.next(queue));
      preload(sessionId, batches[0]);
    }

    function onTextChanged() {
      if (cancelled || !isLive(sessionId)) {
        teardownObserver();
        return;
      }
      discoverAbsolute();
      if (!running && batches.length) pump();
    }

    function teardownObserver() {
      if (disconnectObserver) {
        try { disconnectObserver(); } catch (e) { /* ignore */ }
        disconnectObserver = null;
      }
      if (disconnectSource) {
        try { disconnectSource(); } catch (e) { /* ignore */ }
        disconnectSource = null;
      }
      if (pollTimer) {
        clearTimeoutFn(pollTimer);
        pollTimer = null;
      }
    }

    // Queue disposal clears poll/retry timers and disconnects the source
    // subscription plus observer backstop; the active clip settles separately.
    function dispose() {
      cancelled = true;
      retryScheduled = false;
      if (retryTimer != null) {
        try { clearTimeoutFn(retryTimer); } catch (e) { /* ignore */ }
        retryTimer = null;
      }
      unregisterQueue();
      teardownObserver();
    }

    function unregisterQueue() {
      if (deps.unregisterClipCanceller) {
        try { deps.unregisterClipCanceller(queueEntry); } catch (e) { /* ignore */ }
      }
    }

    function finishIfIdle() {
      if (cancelled || !isLive(sessionId)) {
        teardownObserver();
        return;
      }
      if (running || batches.length) return;
      if (isGenerating()) {
        // Source notifications wake the queue; the timer is a backstop.
        pollTimer = setTimeoutFn(function () {
          pollTimer = null;
          if (cancelled || !isLive(sessionId)) return;
          discoverAbsolute();
          pump();
        }, disconnectSource ? 1000 : 60);
        return;
      }
      discoverAbsolute();
      if (batches.length) {
        pump();
        return;
      }
      unregisterQueue();
      teardownObserver();
      onComplete(button);
    }

    function pump() {
      if (cancelled || !isLive(sessionId) || running || retryScheduled) return;
      discoverAbsolute();
      if (!batches.length) {
        finishIfIdle();
        return;
      }
      running = true;
      var next = batches.shift();
      issueBatch();
      playOne(sessionId, next).then(function (ok) {
        running = false;
        if (cancelled || !isLive(sessionId)) {
          teardownObserver();
          return;
        }
        if (ok !== true) {
          var delay = desktopSentenceRetryDelay(sentenceRetries, isVoiceModeActive, function () { return isLive(sessionId); }, ok);
          if (delay !== null) {
            sentenceRetries += 1;
            batches.unshift(next);
            retryScheduled = true;
            retryTimer = setTimeoutFn(function () {
              retryTimer = null;
              retryScheduled = false;
              if (cancelled) return;
              pump();
            }, delay);
            return;
          }
          sentenceRetries = 0;
          queue.length = 0;
          batches.length = 0;
          logError('Desktop TTS sentence failed after retries');
          reportVoice('VOICE-ERROR', 'TTS sentence failed (desktop)');
          appendMessage('Voice output failed. Try again.', 'error-message');
          unregisterQueue();
          teardownObserver();
          onComplete(button);
          return;
        }
        sentenceRetries = 0;
        pump();
      });
    }

    if (typeof observeChanges === 'function') {
      disconnectObserver = observeChanges(onTextChanged) || null;
    }
    // Primary wakeup is the event-fed source; the DOM observer above stays
    // only as a text-change backstop and never supplies progress.
    if (source && typeof source.subscribe === 'function') {
      disconnectSource = source.subscribe(onTextChanged) || null;
    }

    if (deps.registerClipCanceller) {
      try { deps.registerClipCanceller(queueEntry); } catch (e) { /* ignore */ }
    }
    pump();
    return { cancel: dispose, dispose: dispose };
  }

  function playNativeVoiceModeTts(deps, button, options) {
    options = options || {};
    var voiceLifecycle = deps.voiceLifecycle;
    var split = deps.split;
    var terminator = deps.terminator;
    var sanitize = deps.sanitize;
    // Explicit per-message source, initialized by initMessageContext at the
    // original point below; local wrappers keep discover/pump call sites
    // unchanged while text/progress come from the shared owner.
    var source = deps.source || null;
    var getText = function () { return source.getText(); };
    var isGenerating = function () { return source.isGenerating(); };
    var observeChanges = deps.observeChanges;
    var fetchVoiceRetry = deps.fetchVoiceRetry;
    var withCsrf = deps.withCsrf;
    var sleepMs = deps.sleepMs;
    var isRetryableVoiceStatus = deps.isRetryableVoiceStatus;
    var getNativeBridge = deps.getNativeBridge;
    var streamUrl = deps.streamUrl;
    var cancelToken = deps.cancelToken;
    var stopDesktop = deps.stopDesktop;
    var stopAll = deps.stopAll;
    var abortStt = deps.abortStt;
    var vadReset = deps.vadReset;
    var resetPlayButton = deps.resetPlayButton;
    var clearMessageUi = deps.clearMessageUi;
    var syncSendButton = deps.syncSendButton;
    var setButtonPlaying = deps.setButtonPlaying;
    var notifyStarted = deps.notifyStarted;
    var notifyEnded = deps.notifyEnded;
    var reportVoice = deps.reportVoice;
    var appendMessage = deps.appendMessage;
    var logError = deps.logError;
    var setTimeoutFn = deps.setTimeout;
    var clearTimeoutFn = deps.clearTimeout;
    var isVoiceModeActive = deps.isVoiceModeActive;
    var getSessionPromise = deps.getSessionPromise;
    var setSessionPromise = deps.setSessionPromise;
    var setSessionListener = deps.setSessionListener;
    var nativeStop = deps.nativeStop;

    var bridge = (typeof getNativeBridge === 'function') ? getNativeBridge() : null;
    if (!bridge) {
      if (typeof deps.fallbackPlay === 'function') deps.fallbackPlay(button, options);
      return;
    }
    if (voiceLifecycle.isCurrentButton(button)) {
      stopAll();
      return;
    }
    if (voiceLifecycle.hasCurrentAudio()) stopAll();

    if (typeof deps.invalidateNative === 'function') deps.invalidateNative();
    else voiceLifecycle.invalidateNativeSession();
    var stopPromise = nativeStop();
    stopDesktop();

    if (typeof vadReset === 'function') vadReset();
    if (typeof abortStt === 'function') abortStt();

    var createAbortController = deps.createAbortController;
    var voiceTtsAbortController = (typeof createAbortController === 'function')
      ? createAbortController()
      : new AbortController();
    var ttsSignal = voiceTtsAbortController ? voiceTtsAbortController.signal : undefined;
    // Message context initializes here — the exact original point of the
    // $(button).closest('.message') read (after teardown/stop/reset, before
    // queue fields) — so bridge-availability/toggle early paths touch no DOM
    // and later reads cannot shift. The adapter publishes the explicit
    // per-message source on deps at this point.
    if (typeof deps.initMessageContext === 'function') deps.initMessageContext();
    source = deps.source || source;
    var binding = deps.binding;
    if (deps.isBindingLive && !deps.isBindingLive(binding)) return;
    var pendingNativeTtsTokens = new Set();
    var stopped = false;
    var consumedSentences = 0;
    var consumedTotal = 0;
    var windowStart = 0;
    var sentenceQueue = [];
    var endRequested = false;
    var inFlightSentences = 0;
    var pendingEnqueues = 0;
    var enqueueTail = Promise.resolve();
    var sessionReady = false;
    var sessionStarting = false;
    var nativeBackpressure = false;
    var lookahead = MAX_NATIVE_TTS_LOOKAHEAD;
    var queuedNativeClips = new Map();
    var nativeJobs = [];
    var nativeRestarting = false;
    var nativeRestartPromise = null;
    var isFixedList = !!(options.sentences && options.sentences.length);
    var batcher = createTtsBatcher(isFixedList ? null : source);

    var generation = voiceLifecycle.beginNativePlayback(button, function () {
      stopped = true;
      teardownObserver();
      pendingNativeTtsTokens.forEach(function (token) {
        cancelToken(token);
      });
      pendingNativeTtsTokens.clear();
      try { if (voiceTtsAbortController) voiceTtsAbortController.abort(); } catch (e) { /* ignore */ }
      if (typeof deps.invalidateNative === 'function') deps.invalidateNative();
      else voiceLifecycle.invalidateNativeSession();
      voiceLifecycle.noteNativeManualStop();
      resetPlayButton(button);
      clearMessageUi();
      nativeStop().catch(function () {});
    });
    setButtonPlaying(button);
    syncSendButton();

    function live() {
      return !stopped && voiceLifecycle.isLiveNativeGeneration(generation)
        && (!deps.isBindingLive || deps.isBindingLive(binding));
    }

    function discoverSentences() {
      if (!live() || isFixedList) return;
      var fullText = getText();
      if (!fullText) return;
      if (windowStart > fullText.length) { windowStart = 0; consumedSentences = consumedTotal; }
      var base = windowStart;
      var parts = split(base ? fullText.slice(base) : fullText);
      var last = null;
      for (var i = consumedSentences; i < parts.length; i++) {
        var part = parts[i];
        var isTrailingFragment = (i === parts.length - 1);
        if (isTrailingFragment && !terminator(part.text) && isGenerating()) break;
        pushSentence(part.text);
        consumedSentences++;
        consumedTotal++;
        last = part;
      }
      // Splitters reporting offsets let the next pass start at the last
      // queued sentence (index 0 of the new window); otherwise count from the top.
      if (last && typeof last.start === 'number') {
        windowStart = base + last.start;
        consumedSentences = 1;
      }
    }

    function pushSentence(text) {
      var cleaned = sanitize(text || '').trim();
      if (cleaned) sentenceQueue.push(cleaned);
    }

    function ensureSession() {
      var existing = getSessionPromise ? getSessionPromise() : null;
      if (existing) return existing;
      var created = stopPromise.then(function () {
        if (!live()) return null;
        return bridge.beginSession();
      }).then(function (res) {
        if (!live()) return;
        var nativeSessionGen = (res && res.generation) || 0;
        nativeBackpressure = !!(res && res.maxQueuedClips > 0);
        if (nativeBackpressure) lookahead = Math.min(MAX_TTS_OUTSTANDING_BATCHES, res.maxQueuedClips);
        var nativeStarted = false;
        var listenerPromise = bridge.addListener('playbackState', function (data) {
          if (!data || !live()) return;
          if (nativeSessionGen && data.generation !== nativeSessionGen) return;
          if (data.type === 'started') {
            nativeStarted = true;
            notifyStarted();
          } else if (data.type === 'clipConsumed') {
            var job = queuedNativeClips.get(data.url);
            if (job) {
              queuedNativeClips.delete(data.url);
              pendingNativeTtsTokens.delete(job.token);
              var outcome = data.outcome;
              if (outcome === 'expired') {
                if (job.renewals < 1) {
                  job.renewals++;
                  restartExpiredNativeQueue(job);
                } else {
                  failNativeJob(job, new Error('Native TTS token expired after renewal'), 'token-expired');
                }
              } else if (outcome === 'failed') {
                failNativeJob(job, new Error('Native TTS clip failed'), 'clip-failed');
              } else if (outcome === 'played') {
                job.completed = true;
                var jobIndex = nativeJobs.indexOf(job);
                if (jobIndex >= 0) nativeJobs.splice(jobIndex, 1);
                releaseSlot(job);
              } else {
                // Backpressured native sessions must report the final outcome;
                // treating a missing/unknown value as played would skip speech.
                failNativeJob(job, new Error('Native TTS clip returned an unknown outcome'), 'unknown-outcome');
              }
            }
          } else if (data.type === 'ended') {
            if (!nativeStarted && !endRequested) {
              return;
            }
            if (typeof deps.finishNative === 'function') deps.finishNative(generation, button);
            else voiceLifecycle.finishNativePlayback(generation, button);
          } else if (data.type === 'error') {
            logError('Native voice TTS error:', data.message);
          }
        });
        if (setSessionListener) setSessionListener(listenerPromise);
        return listenerPromise;
      });
      if (setSessionPromise) setSessionPromise(created);
      return created;
    }

    function markEndOfQueue() {
      if (!live() || endRequested) return;
      endRequested = true;
      ensureSession().then(function () {
        if (live()) return bridge.markEndOfQueue();
      }).catch(function (err) {
        if (live()) {
          logError('Native voice TTS session failed:', err);
          if (typeof deps.finishNative === 'function') deps.finishNative(generation, button);
          else voiceLifecycle.finishNativePlayback(generation, button);
        }
      });
    }

    function onTextChanged() {
      if (!live()) {
        teardownObserver();
        return;
      }
      discoverSentences();
      pump();
    }

    var disconnectObserver = null;
    var disconnectSource = null;
    var pollTimer = null;

    function teardownObserver() {
      if (disconnectObserver) {
        try { disconnectObserver(); } catch (e) { /* ignore */ }
        disconnectObserver = null;
      }
      if (disconnectSource) {
        try { disconnectSource(); } catch (e) { /* ignore */ }
        disconnectSource = null;
      }
      if (pollTimer) {
        clearTimeoutFn(pollTimer);
        pollTimer = null;
      }
    }

    function postOneToken(rawText, sentenceOperation) {
      var cleaned = sanitize(rawText || '').trim();
      if (!cleaned) return Promise.resolve(null);
      return ensureSession().then(function () {
        if (!live()) return null;
        return fetchVoiceRetry('/tts', {
          method: 'POST',
          headers: withCsrf({ 'Content-Type': 'application/json', 'Idempotency-Key': sentenceOperation }),
          body: JSON.stringify(Object.assign({ text: cleaned }, deps.isAuthenticated && deps.isAuthenticated() && binding && binding.setId ? { set_id: binding.setId } : {})),
          signal: ttsSignal
        });
      }).then(function (response) {
        if (!response) return null;
        var responseToken = response.headers && response.headers.get('X-TTS-Token');
        if (responseToken) {
          var token = String(responseToken);
          pendingNativeTtsTokens.add(token);
          if (!live()) {
            pendingNativeTtsTokens.delete(token);
            cancelToken(token);
            return null;
          }
          if (response.body) response.body.cancel().catch(function () {});
          return { token: token };
        }
        return response.json();
      }).then(function (data) {
        if (!data || !data.token) return null;
        var token = String(data.token);
        pendingNativeTtsTokens.add(token);
        if (!live()) {
          pendingNativeTtsTokens.delete(token);
          cancelToken(token);
          return null;
        }
        return token;
      });
    }

    function requestToken(text, sentenceOperation) {
      sentenceOperation = sentenceOperation || sentenceOperationId();
      function attempt(n) {
        if (!live()) return Promise.resolve(null);
        return postOneToken(text, sentenceOperation).catch(function (err) {
          if (!live() || (err && err.message === 'Session expired')) throw err;
          var status = (err && err.status) || 0;
          if (n >= MAX_TTS_SENTENCE_RETRIES || (status && !isRetryableVoiceStatus(status))) throw err;
          return sleepMs(400 * (n + 1)).then(function () { return attempt(n + 1); });
        });
      }
      return attempt(0);
    }

    function releaseSlot(job) {
      if (job.released) return;
      job.released = true;
      inFlightSentences--;
      if (live()) pump();
    }

    function failNativeJob(job, err, reason) {
      if (job.failed || !live()) return;
      var detail = reason;
      if (reason === 'request' || reason === 'restart') {
        detail += (err && err.status)
          ? ' status=' + Number(err.status)
          : ' name=' + String((err && err.name) || 'none').replace(/[^A-Za-z0-9_]/g, '');
      }
      detail += ' textLen=' + ((job.text && job.text.length) || 0) + ' outstanding=' + inFlightSentences;
      job.failed = true;
      nativeJobs.forEach(function (pending) {
        pending.failed = true;
        queuedNativeClips.delete(pending.url);
        if (pending.token) {
          pendingNativeTtsTokens.delete(pending.token);
          cancelToken(pending.token);
        }
      });
      nativeJobs.length = 0;
      queuedNativeClips.clear();
      logError('Native voice TTS sentence failed after retries:', err && err.name);
      reportVoice('VOICE-ERROR', 'TTS sentence failed (native): ' + detail);
      appendMessage('Voice output failed. Try again.', 'error-message');
      stopped = true;
      teardownObserver();
      bridge.stop().catch(function () {});
      releaseSlot(job);
      if (typeof deps.finishNative === 'function') deps.finishNative(generation, button);
      else voiceLifecycle.finishNativePlayback(generation, button);
    }

    function restartExpiredNativeQueue(expiredJob) {
      if (nativeRestartPromise) return nativeRestartPromise;
      nativeRestarting = true;
      nativeRestartPromise = (async function () {
        // Drain already-started JS enqueue/admission work before opening the
        // replacement native generation. The closed native queue will reject
        // some of these calls; their jobs remain in nativeJobs for replay.
        await enqueueTail;
        if (!live()) return;
        var replay = nativeJobs.filter(function (job) { return !job.completed && !job.failed && !job.released; });
        if (replay.indexOf(expiredJob) < 0) replay.unshift(expiredJob);
        var token = await requestToken(expiredJob.text, expiredJob.operation);
        if (!live()) {
          if (token) cancelToken(token);
          return;
        }
        if (!token) throw new Error('Native TTS renewal returned no token');
        expiredJob.token = token;
        expiredJob.url = streamUrl(token);
        if (typeof deps.resetNativeSession === 'function') await deps.resetNativeSession();
        else {
          if (setSessionPromise) setSessionPromise(null);
          if (setSessionListener) setSessionListener(null);
        }
        if (!live()) { cancelToken(token); return; }
        sessionReady = false;
        sessionStarting = false;
        endRequested = false;
        queuedNativeClips.clear();
        await ensureSession();
        if (!live()) return;
        sessionReady = true;
        for (var i = 0; i < replay.length; i++) {
          var job = replay[i];
          if (job === expiredJob) job.url = streamUrl(job.token);
          if (!job.url || !job.token || job.completed || job.failed || job.released) continue;
          queuedNativeClips.set(job.url, job);
          await bridge.enqueue(job.url);
        }
        // The new native session starts unpaused; keep a barge-in pause.
        if (live() && voiceLifecycle.isPausedForBargeIn() && typeof bridge.pause === 'function') {
          await Promise.resolve(bridge.pause()).catch(function () {});
        }
      }()).catch(function (err) {
        failNativeJob(expiredJob, err, 'restart');
      }).finally(function () {
        nativeRestartPromise = null;
        nativeRestarting = false;
        if (live()) pump();
      });
      return nativeRestartPromise;
    }

    function queueSentence(text) {
      var job = { token: null, text: text, operation: sentenceOperationId(), renewals: 0, released: false, failed: false, completed: false, url: null };
      nativeJobs.push(job);
      inFlightSentences++;
      pendingEnqueues++;
      var prepared = requestToken(text, job.operation).then(function (token) {
        return { token: token };
      }, function (error) { return { error: error }; });
      enqueueTail = enqueueTail.then(function () { return prepared; }).then(function (result) {
        if (!live()) return;
        if (result.error) throw result.error;
        if (!result.token) { releaseSlot(job); return; }
        job.token = result.token;
        var url = streamUrl(job.token);
        job.url = url;
        if (nativeBackpressure) queuedNativeClips.set(url, job);
        var attemptEnqueue = function (attempt) {
          if (!live()) return Promise.resolve();
          // Normalize a synchronous bridge throw into a rejection so the
          // bounded retry below applies to every enqueue failure mode.
          return Promise.resolve().then(function () { return bridge.enqueue(url); }).then(function () {
            if (!nativeBackpressure) releaseSlot(job);
            return;
          }).catch(function (err) {
            if (attempt >= MAX_TTS_SENTENCE_RETRIES) throw err;
            return sleepMs(400 * (attempt + 1)).then(function () { return attemptEnqueue(attempt + 1); });
          });
        };
        return attemptEnqueue(0);
      }).catch(function (err) {
        if (nativeRestarting) return;
        if (job.failed) return;
        if (job.token) {
          queuedNativeClips.delete(streamUrl(job.token));
          pendingNativeTtsTokens.delete(job.token);
          cancelToken(job.token);
        }
        if (!live()) return;
        failNativeJob(job, err, 'request');
      }).then(function () {
        pendingEnqueues--;
        if (live()) pump();
      });
    }

    function pump() {
      if (!live() || endRequested || nativeRestarting) return;
      if (!sessionReady) {
        if (sessionStarting) return;
        sessionStarting = true;
        ensureSession().then(function () {
          sessionReady = true;
          if (live()) pump();
        }).catch(function (err) {
          if (!live()) return;
          stopped = true;
          teardownObserver();
          logError('Native voice TTS session failed:', err && err.name);
          bridge.stop().catch(function () {});
          if (typeof deps.finishNative === 'function') deps.finishNative(generation, button);
          else voiceLifecycle.finishNativePlayback(generation, button);
        });
        return;
      }
      discoverSentences();
      while (sentenceQueue.length > 0 && inFlightSentences < lookahead) {
        queueSentence(batcher.next(sentenceQueue));
      }
      if (!isFixedList && isGenerating()) {
        // Source notifications and clip consumption wake the queue; the timer is a backstop.
        if (!pollTimer) pollTimer = setTimeoutFn(function () {
          pollTimer = null;
          pump();
        }, disconnectSource ? 1000 : 80);
      } else if (sentenceQueue.length === 0 && pendingEnqueues === 0
        && (!nativeBackpressure || inFlightSentences === 0)) {
        teardownObserver();
        markEndOfQueue();
      }
    }

    if (isFixedList) {
      options.sentences.forEach(function (sentence) {
        if (sentence) pushSentence(String(sentence));
      });
    }

    if (typeof observeChanges === 'function') {
      disconnectObserver = observeChanges(onTextChanged) || null;
    }
    // Primary wakeup is the event-fed source; the DOM observer above stays
    // only as a text-change backstop and never supplies progress.
    if (source && typeof source.subscribe === 'function') {
      disconnectSource = source.subscribe(onTextChanged) || null;
    }

    pump();
  }

  // Desktop playback owner: one clip pipeline plus the active queue handle.
  // Queues and clips register their disposers with the voice lifecycle, so a
  // direct lifecycle stop also clears them. stop/stopAll dispose the active
  // queue and settle the session's clip before the lifecycle bumps the session.
  function createDesktopPlaybackController(deps) {
    var voiceLifecycle = deps.voiceLifecycle;
    var activeQueue = null;

    function withSessionDeps(base) {
      var merged = {};
      Object.keys(base).forEach(function (key) { merged[key] = base[key]; });
      merged.setTimeout = deps.setTimeout;
      merged.clearTimeout = deps.clearTimeout;
      merged.registerClipCanceller = function (entry) { voiceLifecycle.registerDesktopClipCanceller(entry); };
      merged.unregisterClipCanceller = function (entry) { voiceLifecycle.unregisterDesktopClipCanceller(entry); };
      merged.deferWhilePaused = function (start) { return voiceLifecycle.deferWhilePaused(start); };
      return merged;
    }

    var clip = createDesktopClipPipeline(withSessionDeps(deps.clip));

    function complete(button) {
      activeQueue = null;
      voiceLifecycle.completeDesktopPlayback(button);
    }

    function queueDeps(base) {
      var merged = withSessionDeps(base);
      merged.onComplete = complete;
      return merged;
    }

    function cancelActive() {
      var sessionId = voiceLifecycle.currentDesktopSession();
      var handle = activeQueue;
      activeQueue = null;
      if (handle) handle.cancel();
      clip.cancelSession(sessionId);
    }

    return {
      clip: clip,
      stop: function () {
        cancelActive();
        voiceLifecycle.stopDesktopPlayback();
      },
      stopAll: function (opts) {
        cancelActive();
        voiceLifecycle.stopAllPlayback(opts);
      },
      playFixedSentenceList: function (base, sessionId, button, sentences) {
        activeQueue = playFixedSentenceList(queueDeps(base), sessionId, button, sentences) || null;
        return activeQueue;
      },
      playMessageBodyTts: function (base, sessionId, button) {
        activeQueue = playMessageBodyTts(queueDeps(base), sessionId, button) || null;
        return activeQueue;
      }
    };
  }

  return {
    MAX_TTS_SENTENCE_RETRIES: MAX_TTS_SENTENCE_RETRIES,
    MAX_NATIVE_TTS_LOOKAHEAD: MAX_NATIVE_TTS_LOOKAHEAD,
    MAX_TTS_OUTSTANDING_BATCHES: MAX_TTS_OUTSTANDING_BATCHES,
    MAX_TTS_BATCH_CHARS: MAX_TTS_BATCH_CHARS,
    takeTtsBatch: takeTtsBatch,
    MAX_TTS_CLIP_ATTEMPTS: MAX_TTS_CLIP_ATTEMPTS,
    TTS_CLIP_RETRY_BACKOFF_MS: TTS_CLIP_RETRY_BACKOFF_MS,
    TTS_PLAY_PERMANENT_FAILURE: TTS_PLAY_PERMANENT_FAILURE,
    createDesktopClipPipeline: createDesktopClipPipeline,
    createDesktopPlaybackController: createDesktopPlaybackController,
    playFixedSentenceList: playFixedSentenceList,
    playMessageBodyTts: playMessageBodyTts,
    playNativeVoiceModeTts: playNativeVoiceModeTts
  };
}));
