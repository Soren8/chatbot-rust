(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.ChatVoiceMode = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Owned voice-mode session: start/stop/retry, phone-call pause/resume,
  // speakerphone route, screen wake lock, per-account preference, native
  // bridge ownership, STT upload and voice turn routing (amend, barge-in,
  // new turn). Chat keeps DOM rendering and wires explicit adapters; no
  // window/document access inside.
  //
  // deps: voicePathReady(path), useNativeMic(), nativeMic() -> NativeMic|null,
  // getRecoverNativeVoice() -> fn|null, createNativeBridge(registry, onError),
  // getUserMedia(constraints), createDesktopVAD(stream), isActive(),
  // setActive(on), getAppData(), withCsrfAsync(headers), withCsrf(headers),
  // request(url, init), getWakeLock() -> navigator.wakeLock|null,
  // isDocumentHidden(), setVoiceUi(active), appendMessage(text, cls),
  // reportVoice(kind, msg), reportVoiceThrottled(key, windowMs, kind, msg),
  // log(tag, msg), stopAllTtsPlayback(opts), voiceLifecycle, transitionGate,
  // syncSendButtonState(), getSttAbort(), setSttAbort(controller),
  // createAbortController(), setTimeout(fn, ms), clearTimeout(id), now(),
  // nativeAudio, postVoiceSttXhr(url, buildOptions), createFormData(),
  // abortSpeechStreams(),
  // appendVoiceSetId(form, binding), isLiveVoiceBinding(binding), voiceText,
  // chatRequests, isSendButtonGenerating(), lastUserMessage() -> handle|null,
  // nextAiMessage(userHandle) -> element|null, applyVoiceAmend(handle, text),
  // liveUserPairIndex(handle), appendAiPlaceholder(),
  // performRegeneration(ai, text, pairIndex), setUserInput(text),
  // sendMessage(opts), scrollToBottom(), abortChatRequestQuietly(),
  // finalizeInterruptedReply(), stopActivity().

  var VOICE_AMEND_WINDOW_MS = 2000;
  // After a barge-in pause, resume TTS if no utterance has begun by then.
  // Speech that fired the gate needs SPEECH_START_MS (120 ms) of >=0.3
  // scores to begin one; frames between 0.25 and 0.3 neither add nor reset
  // that evidence, and native PCM reaches the page in bursts, so allow a
  // dozen 32 ms frames on top. A cough stays a short gap.
  var VOICE_BARGE_IN_RESUME_MS = 500;

  // Release native capture, route and playback left by a replaced document.
  function releaseNativeVoice(nativeMic, nativeTts) {
    var tasks = [];
    tasks.push(nativeMic.stop().catch(function () {}));
    if (nativeMic.exitVoiceRoute) {
      tasks.push(nativeMic.exitVoiceRoute().catch(function () {}));
    }
    if (nativeTts) {
      tasks.push(nativeTts.stop().catch(function () {}));
    }
    return Promise.all(tasks);
  }

  function createVoiceMode(deps) {
    var voiceModeVAD = null;
    var voiceModeStream = null;
    var vadSttInProgress = false;
    var voiceModeSessionGeneration = 0;
    var nativeMicBridge = null;
    var nativeMicStopPromise = null;
    var voiceScreenWakeLock = null;
    var lastVoiceSpeechEndedAt = 0;
    var lastVoiceUtteranceStartedAt = 0;
    var pendingVoiceAmend = '';
    var voiceAmendTimer = null;
    var pendingVoiceBinding = null;
    var bargeResumeTimer = null;
    var bargeResumeDeferReported = false;
    // Desktop utterance in progress (native reads the bridge's own state).
    var desktopUtteranceOpen = false;
    // One private controller per in-flight STT upload; stop and the
    // phone-call pause abort them all.
    var sttUploadControllers = new Set();

    var registry = {
      isCurrent: function (inst) { return nativeMicBridge === inst; },
      getStopPromise: function () { return nativeMicStopPromise; },
      setStopPromise: function (promise) { nativeMicStopPromise = promise; }
    };

    function nativeMic() {
      return deps.nativeMic();
    }

    function exitVoiceRoute() {
      var mic = nativeMic();
      if (mic && mic.exitVoiceRoute) {
        mic.exitVoiceRoute().catch(function () {});
      }
    }

    function abortStt() {
      var controller = deps.getSttAbort();
      if (controller) {
        try { controller.abort(); } catch (e) { /* ignore */ }
        deps.setSttAbort(null);
      }
    }

    function abortSttUploads() {
      var controllers = Array.from(sttUploadControllers);
      sttUploadControllers.clear();
      controllers.forEach(function (controller) {
        try { controller.abort(); } catch (e) { /* ignore */ }
      });
      deps.abortSpeechStreams();
    }

    // Text of an utterance recognized while it was spoken, or null when it
    // has to be uploaded.
    async function streamedTranscript(stream, signal) {
      if (!stream) return null;
      signal.addEventListener('abort', stream.abort, { once: true });
      try {
        var text = await stream.finish();
        deps.reportVoice('VOICE', 'STT streamed');
        return text;
      } catch (err) {
        if (signal.aborted) throw err;
        deps.reportVoice('VOICE', 'STT stream failed (' + err.message + '), uploading');
        return null;
      }
    }

    // Pending amend flush and barge-in resume check belong to the session.
    function cancelSessionTimers() {
      if (voiceAmendTimer) {
        deps.clearTimeout(voiceAmendTimer);
        voiceAmendTimer = null;
      }
      pendingVoiceAmend = '';
      pendingVoiceBinding = null;
      clearBargeResumeTimer();
    }

    function releaseWakeLock() {
      var lock = voiceScreenWakeLock;
      voiceScreenWakeLock = null;
      if (lock && lock.release) {
        try { lock.release(); } catch (e) { /* ignore */ }
      }
    }

    function acquireWakeLock() {
      var wakeLock = deps.getWakeLock();
      if (!wakeLock || typeof wakeLock.request !== 'function') {
        return Promise.resolve();
      }
      if (deps.isDocumentHidden() || !deps.isActive()) {
        return Promise.resolve();
      }
      return wakeLock.request('screen').then(function (lock) {
        if (!deps.isActive()) {
          try { lock.release(); } catch (e) { /* ignore */ }
          return;
        }
        releaseWakeLock();
        voiceScreenWakeLock = lock;
        lock.addEventListener('release', function () {
          if (voiceScreenWakeLock === lock) {
            voiceScreenWakeLock = null;
          }
        });
      }).catch(function () {
        voiceScreenWakeLock = null;
      });
    }

    function persistWanted(on) {
      var appData = deps.getAppData();
      appData.voiceMode = on;
      if (!appData || !appData.loggedIn) return;
      deps.withCsrfAsync({ 'Content-Type': 'application/json' }).then(function (headers) {
        return deps.request('/update_preferences', {
          method: 'POST',
          headers: headers,
          body: JSON.stringify({ voice_mode: on }),
        });
      }).catch(function (err) {
        console.debug('Failed to save voice mode preference:', err);
      });
    }

    function isWanted() {
      var appData = deps.getAppData();
      return !!(appData && appData.voiceMode);
    }

    function teardownDesktopCapture() {
      if (voiceModeVAD) {
        try { voiceModeVAD.pause(); } catch (e) { /* ignore */ }
        try { voiceModeVAD.destroy(); } catch (e) { /* ignore */ }
        voiceModeVAD = null;
      }
      if (voiceModeStream) {
        voiceModeStream.getTracks().forEach(function (track) { track.stop(); });
        voiceModeStream = null;
      }
    }

    async function start(attempt) {
      if (!deps.voicePathReady('stt') || !deps.voicePathReady('tts')) return;
      attempt = attempt || 0;
      var sessionGeneration = ++voiceModeSessionGeneration;
      var previousStt = deps.getSttAbort();
      if (previousStt) {
        try { previousStt.abort(); } catch (e) { /* ignore */ }
      }
      deps.setSttAbort(deps.createAbortController());
      vadSttInProgress = false;
      persistWanted(true);
      var startingNativeBridge = null;
      var candidateStream = null;
      var candidateVAD = null;
      try {
        var useNativeMicVAD = deps.useNativeMic();
        deps.reportVoice('VOICE', 'startVoiceMode attempt=' + attempt + ' gen=' + sessionGeneration
          + ' native=' + (!!useNativeMicVAD));

        if (useNativeMicVAD) {
          if (nativeMicBridge) {
            var previousBridge = nativeMicBridge;
            try { await previousBridge.stop(); } catch (e) { /* ignore */ }
            if (nativeMicBridge === previousBridge) nativeMicBridge = null;
          }
          var recoverNativeVoice = deps.getRecoverNativeVoice();
          if (recoverNativeVoice && attempt > 0) {
            await recoverNativeVoice();
          }
          var mic = nativeMic();
          await ensureNativeMicPermission(mic);
          if (mic && mic.enterVoiceRoute) {
            var routeRes = await mic.enterVoiceRoute();
            if (routeRes && routeRes.focusDenied) {
              throw new Error('Audio focus denied');
            }
            deps.reportVoice('VOICE', 'enterVoiceRoute ok active=' + (routeRes && routeRes.active)
              + ' bluetooth=' + (routeRes && routeRes.bluetooth)
              + ' foreground=' + (routeRes && routeRes.foreground)
              + ' foregroundConfirmed=' + (routeRes && routeRes.foregroundConfirmed));
          }
          startingNativeBridge = deps.createNativeBridge(registry, function (err) {
            if (sessionGeneration !== voiceModeSessionGeneration || nativeMicBridge !== startingNativeBridge) return;
            deps.log('VAD', err == null ? 'Native mic error' : String(err));
            deps.reportVoice('VOICE-ERROR', 'Native Silero VAD stopped');
            deps.appendMessage('Voice mode failed: Native Silero VAD stopped. Restart voice mode to try again.', 'error-message');
            stop();
          });
          nativeMicBridge = startingNativeBridge;
          await startingNativeBridge.start();
        } else {
          candidateStream = await deps.getUserMedia({
            audio: {
              echoCancellation: true,
              noiseSuppression: true,
              autoGainControl: true,
              channelCount: 1
            }
          });

          candidateVAD = await deps.createDesktopVAD(candidateStream);
          await candidateVAD.start();
        }

        if (sessionGeneration !== voiceModeSessionGeneration || !isWanted()) {
          deps.reportVoice('VOICE', 'startVoiceMode gen=' + sessionGeneration + ' superseded, tearing down');
          if (startingNativeBridge && nativeMicBridge === startingNativeBridge) {
            try { await startingNativeBridge.stop(); } catch (e) { /* ignore */ }
            if (nativeMicBridge === startingNativeBridge) nativeMicBridge = null;
          }
          if (candidateVAD) {
            try { candidateVAD.pause(); } catch (e) { /* ignore */ }
            try { candidateVAD.destroy(); } catch (e) { /* ignore */ }
            candidateVAD = null;
          }
          if (candidateStream) {
            candidateStream.getTracks().forEach(function (track) { track.stop(); });
            candidateStream = null;
          }
          if (sessionGeneration === voiceModeSessionGeneration) {
            teardownDesktopCapture();
            exitVoiceRoute();
          }
          return;
        }

        if (candidateVAD) {
          voiceModeVAD = candidateVAD;
          candidateVAD = null;
        }
        if (candidateStream) {
          voiceModeStream = candidateStream;
          candidateStream = null;
        }
        deps.setActive(true);
        deps.reportVoice('VOICE', 'voice session active gen=' + sessionGeneration);
        deps.setVoiceUi(true);
        acquireWakeLock();
      } catch (err) {
        var msg = err && err.message ? err.message : String(err);
        deps.log('VAD', 'startVoiceMode failed attempt=' + attempt + ' ' + msg);
        deps.reportVoice('VOICE-ERROR', 'startVoiceMode failed attempt=' + attempt + ' gen='
          + sessionGeneration + ' ' + msg);
        if (candidateVAD) {
          try { candidateVAD.pause(); } catch (e) { /* ignore */ }
          try { candidateVAD.destroy(); } catch (e) { /* ignore */ }
        }
        if (candidateStream) {
          candidateStream.getTracks().forEach(function (track) { track.stop(); });
        }
        if (startingNativeBridge && nativeMicBridge === startingNativeBridge) {
          try { await startingNativeBridge.stop(); } catch (e) { /* ignore */ }
          if (nativeMicBridge === startingNativeBridge) nativeMicBridge = null;
        }
        if (sessionGeneration !== voiceModeSessionGeneration) return;
        deps.setActive(false);
        deps.setVoiceUi(false);
        if (nativeMicBridge) {
          var failedBridge = nativeMicBridge;
          try { failedBridge.stop(); } catch (e) { /* ignore */ }
          if (nativeMicBridge === failedBridge) nativeMicBridge = null;
        }
        var permissionDenied = /permission/i.test(msg);
        var focusDenied = /audio focus denied/i.test(msg);
        if (!permissionDenied && !focusDenied && attempt < 5 && isWanted()) {
          deps.setTimeout(function () {
            if (sessionGeneration !== voiceModeSessionGeneration || !isWanted()) return;
            start(attempt + 1);
          }, 400 * (attempt + 1));
          return;
        }
        persistWanted(false);
        exitVoiceRoute();
        deps.appendMessage(permissionDenied
          ? ('Microphone access denied: ' + msg)
          : ('Voice mode failed: ' + msg), 'error-message');
      }
    }

    function recoverAndMaybeResume() {
      var resume = function () {
        if (isWanted() && !deps.isActive()) {
          start();
        }
      };
      var recoverNativeVoice = deps.getRecoverNativeVoice();
      if (recoverNativeVoice) {
        recoverNativeVoice().then(resume).catch(resume);
      } else {
        resume();
      }
    }

    async function reinitializeVAD() {
      if (!deps.isActive()) return;
      if (nativeMicBridge) {
        await nativeMicBridge.reinitialize();
        return;
      }
      if (!voiceModeStream || !voiceModeVAD) return;
      try {
        voiceModeVAD.pause();
        voiceModeVAD.start();
      } catch (e) {
        console.error('VAD reinitialize failed:', e);
        deps.log('VAD', 'VAD reinitialize failed: ' + (e && e.message ? e.message : e));
        if (deps.isActive()) start(1);
      }
    }

    function stopPlaybackOnly() {
      deps.stopAllTtsPlayback({ preserveListen: true });
    }

    function stopNativeBridge() {
      if (nativeMicBridge) {
        var bridge = nativeMicBridge;
        bridge.stop();
        if (nativeMicBridge === bridge) nativeMicBridge = null;
      }
    }

    function stop(transitionId) {
      // Dual delivery (listener + evalJs fallback) shares one coordinator
      // transition ID; the central gate applies each logical stop once.
      if (!deps.transitionGate.claim(transitionId)) return;
      voiceModeSessionGeneration += 1;
      deps.reportVoice('VOICE', 'voice session stopped');
      abortStt();
      abortSttUploads();
      cancelSessionTimers();
      deps.setActive(false);
      deps.stopAllTtsPlayback();
      stopNativeBridge();
      if (voiceModeVAD) {
        voiceModeVAD.pause();
        voiceModeVAD.destroy();
        voiceModeVAD = null;
      }
      if (voiceModeStream) {
        voiceModeStream.getTracks().forEach(function (track) { track.stop(); });
        voiceModeStream = null;
      }
      exitVoiceRoute();
      deps.voiceLifecycle.resetBargeFrames();
      desktopUtteranceOpen = false;
      lastVoiceSpeechEndedAt = 0;
      lastVoiceUtteranceStartedAt = 0;
      persistWanted(false);
      releaseWakeLock();
      deps.setVoiceUi(false);
      deps.syncSendButtonState();
    }

    function pauseForPhoneCall(transitionId) {
      // Dual delivery shares one coordinator transition ID; the gate applies
      // each logical pause once and rejects a reordered stale pause after a
      // newer resume.
      if (!deps.transitionGate.claim(transitionId)) return;
      if (!deps.isActive() && !isWanted()) return;
      voiceModeSessionGeneration += 1;
      abortStt();
      abortSttUploads();
      cancelSessionTimers();
      deps.stopAllTtsPlayback();
      stopNativeBridge();
      teardownDesktopCapture();
    }

    function resumeAfterPhoneCall(transitionId) {
      if (!deps.transitionGate.claim(transitionId)) return;
      if (!isWanted()) return;
      start(1);
    }

    function interruptReplyForNewTurn(opts) {
      opts = opts || {};
      if (!opts.ttsAlreadyStopped) {
        deps.stopAllTtsPlayback();
      }
      if (deps.chatRequests.interruptForVoiceTurn()) {
        deps.finalizeInterruptedReply();
      }
      if (voiceAmendTimer) {
        deps.clearTimeout(voiceAmendTimer);
        voiceAmendTimer = null;
        pendingVoiceAmend = '';
      }
      deps.syncSendButtonState();
    }

    // Full barge-in stop, used when TTS cannot be paused (older APK).
    function stopForBargeIn() {
      deps.stopActivity();
      deps.stopAllTtsPlayback({ preserveListen: true });
      var endedAt = lastVoiceSpeechEndedAt || 0;
      var startedAt = lastVoiceUtteranceStartedAt || deps.now();
      if (endedAt && (startedAt - endedAt) > VOICE_AMEND_WINDOW_MS) {
        interruptReplyForNewTurn({ ttsAlreadyStopped: true });
      }
    }

    function clearBargeResumeTimer() {
      if (bargeResumeTimer) {
        deps.clearTimeout(bargeResumeTimer);
        bargeResumeTimer = null;
      }
    }

    // The gate pauses TTS; the utterance outcome decides. Confirmed speech
    // stops it in submitUtterance; anything else resumes it.
    function handleBargeIn() {
      var paused = deps.voiceLifecycle.pauseForBargeIn(function () {
        deps.reportVoice('VOICE-ERROR', 'barge-in: native pause failed, stopping');
        stopForBargeIn();
      });
      if (!paused) {
        deps.reportVoice('VOICE', 'barge-in: nothing to pause, stopping');
        stopForBargeIn();
        return;
      }
      bargeResumeDeferReported = false;
      deps.reportVoice('VOICE', 'barge-in: TTS paused');
      clearBargeResumeTimer();
      bargeResumeTimer = deps.setTimeout(function () {
        bargeResumeTimer = null;
        resumeAfterNonSpeech('no utterance');
      }, VOICE_BARGE_IN_RESUME_MS);
    }

    function utteranceInProgress() {
      if (nativeMicBridge) {
        return !!nativeMicBridge.inSpeech
          || !!(nativeMicBridge.hasCompletedSpeechCapture && nativeMicBridge.hasCompletedSpeechCapture());
      }
      return desktopUtteranceOpen;
    }

    // Resume only once nothing pending can still turn out to be speech.
    function resumeAfterNonSpeech(reason) {
      if (!deps.voiceLifecycle.isPausedForBargeIn()) return;
      var deferredBy = utteranceInProgress() ? 'utterance' : (vadSttInProgress ? 'stt' : '');
      if (deferredBy) {
        if (!bargeResumeDeferReported) {
          bargeResumeDeferReported = true;
          deps.reportVoice('VOICE', 'barge-in: resume deferred (' + deferredBy + ')');
        }
        return;
      }
      clearBargeResumeTimer();
      deps.voiceLifecycle.resumeAfterBargeIn(function (resumed) {
        deps.reportVoice('VOICE', 'barge-in: native resume resumed=' + resumed);
      });
      deps.reportVoice('VOICE', 'barge-in: TTS resumed (' + reason + ')');
    }

    function noteUtteranceRejected() {
      desktopUtteranceOpen = false;
      resumeAfterNonSpeech('utterance too short');
    }

    function queueContinuation(text, binding) {
      if (!deps.isLiveVoiceBinding(binding)) return;
      pendingVoiceBinding = binding;
      pendingVoiceAmend = deps.voiceText.joinVoiceUtterances(pendingVoiceAmend, text);
      stopPlaybackOnly();
      deps.abortChatRequestQuietly();
      if (voiceAmendTimer) deps.clearTimeout(voiceAmendTimer);
      voiceAmendTimer = deps.setTimeout(flushContinuation, 350);
    }

    function flushContinuation() {
      voiceAmendTimer = null;
      var extra = pendingVoiceAmend;
      pendingVoiceAmend = '';
      var binding = pendingVoiceBinding;
      pendingVoiceBinding = null;
      if (!deps.isLiveVoiceBinding(binding)) return;
      if (!extra) return;
      var lastUser = deps.lastUserMessage();
      if (!lastUser) {
        deps.setUserInput(extra);
        deps.sendMessage();
        return;
      }
      var finalText = deps.applyVoiceAmend(lastUser, extra);
      deps.scrollToBottom();
      var pairIndex = deps.liveUserPairIndex(lastUser);
      deps.setUserInput('');

      function tryRegen(attempt) {
        if (!deps.isLiveVoiceBinding(binding) || (!deps.isActive() && !isWanted())) return;
        var ai = deps.nextAiMessage(lastUser);
        if (ai && pairIndex >= 0) {
          deps.performRegeneration(ai, finalText, pairIndex);
          return;
        }
        if (attempt < 8 && pairIndex >= 0) {
          deps.setTimeout(function () { tryRegen(attempt + 1); }, 200);
          return;
        }
        if (pairIndex >= 0 && !ai) {
          deps.appendAiPlaceholder();
          ai = deps.nextAiMessage(lastUser);
          if (ai) {
            deps.performRegeneration(ai, finalText, pairIndex);
            return;
          }
        }
        deps.sendMessage({ reuseLastUser: true, message: finalText });
      }
      tryRegen(0);
    }

    // True when the text was routed (sent, amended or queued).
    function submitUtterance(text, timing, binding) {
      if (!deps.isLiveVoiceBinding(binding)) return false;
      text = (text || '').trim();
      if (!text) return false;
      timing = timing || {};
      var lastUser = deps.lastUserMessage();
      var generating = deps.chatRequests.isGenerating() || deps.isSendButtonGenerating();
      var ttsActive = deps.voiceLifecycle.hasActiveVoiceSession();
      // Confirmed speech after a barge-in pause: the stop the gate used to do.
      var bargePaused = deps.voiceLifecycle.isPausedForBargeIn();
      if (bargePaused) {
        clearBargeResumeTimer();
        deps.stopActivity();
        deps.stopAllTtsPlayback({ preserveListen: true });
      }
      if (deps.voiceText.shouldAmendLastVoiceTurn({
        lastUserExists: !!lastUser,
        generating: generating,
        ttsActive: ttsActive,
        lastSpeechEndedAt: timing.lastSpeechEndedAt,
        utteranceStartedAt: timing.utteranceStartedAt
      }, VOICE_AMEND_WINDOW_MS)) {
        queueContinuation(text, binding);
        return true;
      }
      if (generating || ttsActive) {
        interruptReplyForNewTurn({ ttsAlreadyStopped: bargePaused });
      }
      deps.setUserInput(text);
      deps.sendMessage();
      deps.scrollToBottom();
      return true;
    }

    async function handleSpeechEnd(vadAudio, binding, stream) {
      binding = binding || (nativeMicBridge && nativeMicBridge.completedBinding);
      desktopUtteranceOpen = false;
      console.log('[VAD] handleSpeechEnd called, vadSttInProgress=', vadSttInProgress);
      if (vadSttInProgress) {
        // A stuck flag deadlocks voice with the button green; make it visible.
        deps.reportVoiceThrottled('stt-overlap', 30000, 'VOICE',
          'handleSpeechEnd skipped: STT already in flight');
        if (stream) stream.abort();
        return;
      }
      if (!stream && nativeMicBridge && nativeMicBridge.takeSpeechStream) {
        stream = nativeMicBridge.takeSpeechStream();
      }
      if (!deps.isActive()) {
        if (stream) stream.abort();
        deps.reportVoiceThrottled('stt-inactive', 30000, 'VOICE',
          'handleSpeechEnd skipped: voice mode inactive');
        return;
      }
      if (!deps.isLiveVoiceBinding(binding)) {
        if (stream) stream.abort();
        return;
      }
      var sessionGeneration = voiceModeSessionGeneration;
      // The upload owns its controller so stop() and pauseForPhoneCall()
      // always reach it. A live shared controller still aborts it as before;
      // a cleared or aborted one leaves it alone.
      var uploadController = deps.createAbortController();
      sttUploadControllers.add(uploadController);
      var sharedStt = deps.getSttAbort();
      var forwardSharedAbort = null;
      if (sharedStt && !sharedStt.signal.aborted) {
        forwardSharedAbort = function () {
          try { uploadController.abort(); } catch (e) { /* ignore */ }
        };
        sharedStt.signal.addEventListener('abort', forwardSharedAbort, { once: true });
      }
      var sttSignal = uploadController.signal;
      vadSttInProgress = true;
      var prevSpeechEndedAt = lastVoiceSpeechEndedAt;
      var utteranceStartedAt = (nativeMicBridge && nativeMicBridge.utteranceStartedAt)
        || lastVoiceUtteranceStartedAt
        || deps.now();
      lastVoiceSpeechEndedAt = deps.now();
      // Desktop only: pause VAD during STT; reinitializeVAD() resumes before TTS.
      // Native bridge must NEVER pause — Silero cannot restart in Android WebView, and
      // barge-in during TTS requires continuous VAD.
      if (voiceModeVAD) voiceModeVAD.pause();

      var nativeAudio = deps.nativeAudio;
      var routed = false;
      try {
        var speech;
        var source;
        if (nativeMicBridge && nativeMicBridge.hasSpeechCapture()) {
          var pcm16 = nativeMicBridge.takeSpeechPcm16 ? nativeMicBridge.takeSpeechPcm16() : null;
          if (!pcm16 || pcm16.length * 2 < nativeAudio.SPEECH_MIN_PCM_BYTES) {
            deps.log('VAD', 'STT skipped: utterance too short bytes=' + (pcm16 ? pcm16.length * 2 : 0));
            deps.reportVoice('VOICE', 'STT skipped: utterance too short bytes='
              + (pcm16 ? pcm16.length * 2 : 0));
            return;
          }
          speech = pcm16;
          source = 'native';
        } else if (vadAudio && vadAudio.length) {
          speech = vadAudio;
          source = 'desktop';
        } else {
          deps.reportVoice('VOICE-ERROR', 'STT skipped: no speech captured');
          return;
        }
        var transcript = await streamedTranscript(stream, sttSignal);
        if (transcript === null) {
          var audioPayload = await nativeAudio.encodeAudioForStt(speech, nativeAudio.NATIVE_MIC_SAMPLE_RATE);
          deps.log('VAD', 'STT ' + source + ' encoded format=' + audioPayload.filename + ' bytes=' + audioPayload.blob.size);
          deps.reportVoice('VOICE', 'STT upload start format=' + audioPayload.filename
            + ' bytes=' + audioPayload.blob.size);
          if (!deps.isLiveVoiceBinding(binding)) return;
          var sttOut = await deps.postVoiceSttXhr('/stt', function () {
            if (!deps.isLiveVoiceBinding(binding)) throw new Error('Conversation changed');
            var retryForm = deps.createFormData();
            deps.appendVoiceSetId(retryForm, binding);
            retryForm.append('audio', audioPayload.blob, audioPayload.filename);
            return {
              method: 'POST',
              headers: deps.withCsrf({}),
              body: retryForm,
              bodyBytes: audioPayload.blob.size,
              signal: sttSignal
            };
          });
          var sttNet = sttOut.net || { bytes: audioPayload.blob.size, upMs: 0 };
          deps.reportVoice('VOICE', 'STT net: bytes=' + sttNet.bytes
            + ' upMs=' + sttNet.upMs
            + ' upKbps=' + (sttNet.upMs > 0 ? ((sttNet.bytes * 8) / sttNet.upMs).toFixed(1) : 'n/a'));
        }
        if (!deps.isActive() || sessionGeneration !== voiceModeSessionGeneration || !deps.isLiveVoiceBinding(binding)) {
          deps.reportVoice('VOICE', 'STT response discarded: session ended mid-upload');
          return;
        }
        if (transcript === null) transcript = JSON.parse(sttOut.responseText).text;
        var text = (transcript || '').trim();

        if (text && deps.isActive()
            && sessionGeneration === voiceModeSessionGeneration && deps.isLiveVoiceBinding(binding)) {
          deps.reportVoice('VOICE', 'STT ok textLen=' + text.length);
          routed = submitUtterance(text, {
            lastSpeechEndedAt: prevSpeechEndedAt,
            utteranceStartedAt: utteranceStartedAt
          }, binding);
        } else if (!text) {
          deps.reportVoice('VOICE', 'STT empty result (heard nothing / unintelligible)');
        }
      } catch (err) {
        var sttErr = (err && err.message ? err.message : String(err));
        deps.log('VAD', 'STT failed');
        deps.reportVoice('VOICE-ERROR', 'STT failed');
        // A user-initiated stop aborts the upload; that is not a failure.
        // Anything else (truncated upload, timeout, 4xx/5xx) must be visible:
        // a silent green button is the failure mode being eliminated.
        if (!(sttSignal && sttSignal.aborted) && deps.isLiveVoiceBinding(binding)) {
          deps.appendMessage('Voice input failed (' + sttErr + '). Try again.', 'error-message');
        }
      } finally {
        sttUploadControllers.delete(uploadController);
        if (stream) stream.abort();
        if (forwardSharedAbort) sharedStt.signal.removeEventListener('abort', forwardSharedAbort);
        if (sessionGeneration === voiceModeSessionGeneration) {
          vadSttInProgress = false;
          if (!routed) resumeAfterNonSpeech('no speech in utterance');
        }
        if (deps.isActive() && sessionGeneration === voiceModeSessionGeneration) {
          await reinitializeVAD();
        }
        if (deps.isActive()
            && sessionGeneration === voiceModeSessionGeneration
            && nativeMicBridge && nativeMicBridge.hasCompletedSpeechCapture()) {
          deps.setTimeout(function () { handleSpeechEnd(); }, 0);
        }
      }
    }

    function onVisibilityChange(hidden) {
      if (deps.isActive() && !hidden) {
        acquireWakeLock();
      }
      // With native mic bridge, we don't pause - native mic continues
      if (nativeMicBridge) return;
      if (!voiceModeVAD) return;
      if (hidden) {
        voiceModeVAD.pause();
      } else if (deps.isActive()) {
        try {
          voiceModeVAD.start();
        } catch (e) {
          console.error('VAD resume failed after visibility change:', e);
          stop();
        }
      }
    }

    function noteUtteranceStartedAt(ts) {
      lastVoiceUtteranceStartedAt = ts;
      desktopUtteranceOpen = true;
    }

    function nativeBridge() {
      return nativeMicBridge;
    }

    return {
      start: start,
      stop: stop,
      pauseForPhoneCall: pauseForPhoneCall,
      resumeAfterPhoneCall: resumeAfterPhoneCall,
      recoverAndMaybeResume: recoverAndMaybeResume,
      reinitializeVAD: reinitializeVAD,
      stopPlaybackOnly: stopPlaybackOnly,
      interruptReplyForNewTurn: interruptReplyForNewTurn,
      handleBargeIn: handleBargeIn,
      submitUtterance: submitUtterance,
      handleSpeechEnd: handleSpeechEnd,
      onVisibilityChange: onVisibilityChange,
      noteUtteranceStartedAt: noteUtteranceStartedAt,
      noteUtteranceRejected: noteUtteranceRejected,
      nativeBridge: nativeBridge,
      isWanted: isWanted,
      persistWanted: persistWanted,
      acquireWakeLock: acquireWakeLock,
      releaseWakeLock: releaseWakeLock
    };
  }

  // Shared with push-to-talk: prompt for RECORD_AUDIO and fail closed on deny.
  function ensureNativeMicPermission(nativeMic) {
    if (!nativeMic || typeof nativeMic.requestPermission !== 'function') {
      return Promise.resolve();
    }
    return nativeMic.requestPermission().then(function (result) {
      if (!result || !result.granted) {
        throw new Error('Microphone permission denied');
      }
    });
  }

  return {
    VOICE_AMEND_WINDOW_MS: VOICE_AMEND_WINDOW_MS,
    VOICE_BARGE_IN_RESUME_MS: VOICE_BARGE_IN_RESUME_MS,
    releaseNativeVoice: releaseNativeVoice,
    ensureNativeMicPermission: ensureNativeMicPermission,
    createVoiceMode: createVoiceMode
  };
}));
