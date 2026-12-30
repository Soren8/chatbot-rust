'use strict';
// Voice-mode session and voice-turn behavior on the REAL owned unit
// (static/voice-mode.js) with the real voice lifecycle, transition gate,
// voice-text policy and chat request tracker. Native mic, wake lock, STT
// transport, timers and DOM sinks are fakes at the leaf.
// usage: node voice_mode_session_test.js <static dir> <session|turns>
const assert = require('node:assert/strict');
const path = require('node:path');

const dir = path.resolve(process.argv[2] || '');
const group = process.argv[3];
assert(dir && (group === 'session' || group === 'turns'),
  'usage: node voice_mode_session_test.js <static dir> <session|turns>');
const VoiceMode = require(path.join(dir, 'voice-mode.js'));
const lifecycleMod = require(path.join(dir, 'voice-lifecycle.js'));
const voiceEvents = require(path.join(dir, 'voice-events.js'));
const voiceText = require(path.join(dir, 'voice-text.js'));
const conversationState = require(path.join(dir, 'conversation-state.js'));
assert.equal(typeof VoiceMode.createVoiceMode, 'function', 'voice-mode.js must export createVoiceMode');

async function flush() {
  for (let i = 0; i < 5; i++) await new Promise(resolve => setImmediate(resolve));
}

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

function rig(opts) {
  opts = opts || {};
  const s = {
    clock: 10000, active: false, hidden: !!opts.hidden, ui: [], appended: [], reports: [],
    prefs: [], native: [], wakeLocks: [], bridges: [], timers: [], stopAlls: [], sttAbort: null,
    sttCalls: [], sent: [], inputs: [], scrolls: [], regenerations: [], amends: [], finalized: 0,
    activityStops: 0, quietAborts: 0, order: [],
    appData: { loggedIn: true, voiceMode: !!opts.wanted },
    lastUser: opts.lastUser === undefined ? { id: 'user-1' } : opts.lastUser,
    ai: opts.ai === undefined ? { id: 'ai-1' } : opts.ai,
  };
  const lifecycle = lifecycleMod.createVoiceLifecycle({
    now: () => s.clock, createAudio: () => null, isVoiceModeActive: () => s.active,
    stopNativePlayback() { s.native.push('ttsStop'); },
    pauseNativePlayback: opts.nativePause === null ? null : () => {
      s.native.push('ttsPause');
      return opts.nativePause ? opts.nativePause() : Promise.resolve({ paused: true });
    },
    resumeNativePlayback() { s.native.push('ttsResume'); return Promise.resolve({ resumed: true }); },
  });
  const chatRequests = conversationState.createChatRequestTracker();
  const nativeMic = opts.native === false ? null : {
    requestPermission: async () => {
      s.native.push('permission');
      return { granted: opts.permission !== 'denied' };
    },
    enterVoiceRoute: async () => {
      s.native.push('enterRoute');
      return opts.focusDenied ? { focusDenied: true } : { active: true };
    },
    exitVoiceRoute: async () => { s.native.push('exitRoute'); },
  };
  const startFailures = (opts.startFailures || []).slice();
  const deps = {
    voicePathReady: () => true,
    useNativeMic: () => opts.native !== false,
    nativeMic: () => nativeMic,
    getRecoverNativeVoice: () => (opts.recover ? async () => { s.native.push('recover'); } : null),
    createNativeBridge(registry, onError) {
      const bridge = {
        registry, onError, started: false, stops: 0, capture: false, completed: false,
        completedBinding: null, utteranceStartedAt: 0, inSpeech: false, pcmLength: 4000,
        async start() {
          s.native.push('bridgeStart');
          const failure = startFailures.shift();
          if (failure) throw new Error(failure);
          bridge.started = true;
        },
        async stop() { bridge.stops++; },
        async reinitialize() {},
        hasSpeechCapture: () => bridge.capture,
        takeSpeechPcm16() { bridge.capture = false; return new Int16Array(bridge.pcmLength); },
        takeSpeechStream() { const stream = bridge.stream; bridge.stream = null; return stream || null; },
        hasCompletedSpeechCapture: () => bridge.completed,
      };
      s.bridges.push(bridge);
      return bridge;
    },
    getUserMedia: async () => {
      if (opts.native !== false) throw new Error('desktop capture is not used in this rig');
      return { getTracks: () => [] };
    },
    createDesktopVAD: async () => {
      if (opts.native !== false) throw new Error('desktop capture is not used in this rig');
      return { start: async () => {}, pause() {}, destroy() {} };
    },
    isActive: () => s.active,
    setActive(on) { s.active = on; },
    getAppData: () => s.appData,
    withCsrfAsync: async headers => Object.assign({ 'X-CSRF-Token': 't' }, headers),
    withCsrf: headers => Object.assign({ 'X-CSRF-Token': 't' }, headers),
    request: async (url, init) => { s.prefs.push({ url, init, body: JSON.parse(init.body) }); return { ok: true }; },
    getWakeLock: () => (opts.noWakeLock ? null : {
      request: async type => {
        const lock = { type, released: false, listeners: {},
          release() { lock.released = true; },
          addEventListener(name, fn) { lock.listeners[name] = fn; } };
        s.wakeLocks.push(lock);
        return lock;
      },
    }),
    isDocumentHidden: () => s.hidden,
    setVoiceUi(active) { s.ui.push(active); },
    appendMessage(text, cls) { s.appended.push({ text, cls }); },
    reportVoice(kind, msg) { s.reports.push(kind + ':' + msg); },
    reportVoiceThrottled(key, windowMs, kind, msg) { s.reports.push(kind + ':' + msg); },
    log() {},
    stopAllTtsPlayback(stopOpts) { s.stopAlls.push(stopOpts || null); s.order.push('stopAll'); lifecycle.stopAllPlayback(stopOpts); },
    voiceLifecycle: lifecycle,
    transitionGate: voiceEvents.createTransitionGate(),
    syncSendButtonState() {},
    getSttAbort: () => s.sttAbort,
    setSttAbort(controller) { s.sttAbort = controller; },
    createAbortController: () => new AbortController(),
    setTimeout(fn, ms) { s.timers.push({ fn, ms, cancelled: false }); return s.timers.length; },
    clearTimeout(id) { if (s.timers[id - 1]) s.timers[id - 1].cancelled = true; },
    now: () => s.clock,
    nativeAudio: {
      SPEECH_MIN_PCM_BYTES: 4000, NATIVE_MIC_SAMPLE_RATE: 16000,
      encodeAudioForStt: async pcm => ({ blob: { size: pcm.length * 2 }, filename: 'recording.wav' }),
    },
    postVoiceSttXhr(url, buildOptions) {
      const call = deferred();
      call.url = url;
      call.options = buildOptions();
      s.sttCalls.push(call);
      return call.promise;
    },
    abortSpeechStreams() { s.streamAborts = (s.streamAborts || 0) + 1; },
    createFormData() {
      const fields = [];
      return { fields, append(name, value, filename) { fields.push([name, value, filename]); } };
    },
    appendVoiceSetId(form, binding) { form.append('set_id', binding.setId); },
    isLiveVoiceBinding: binding => !!binding && binding.live !== false,
    voiceText,
    chatRequests,
    isSendButtonGenerating: () => false,
    lastUserMessage: () => s.lastUser,
    nextAiMessage: () => s.ai,
    applyVoiceAmend(user, extra) { s.amends.push(extra); s.order.push('amend'); return 'first part ' + extra; },
    liveUserPairIndex: () => 3,
    appendAiPlaceholder() {},
    performRegeneration(ai, text, pairIndex) { s.regenerations.push({ ai, text, pairIndex }); },
    setUserInput(text) { s.inputs.push(text); },
    sendMessage(sendOpts) { s.sent.push(sendOpts || null); s.order.push('send'); },
    scrollToBottom() { s.scrolls.push(true); s.order.push('scroll'); },
    abortChatRequestQuietly() { s.quietAborts++; chatRequests.abortQuietly(); },
    finalizeInterruptedReply() { s.finalized++; },
    stopActivity() { s.activityStops++; },
  };
  const voiceMode = VoiceMode.createVoiceMode(deps);
  function runTimers(filter) {
    const pending = s.timers.filter(t => !t.cancelled && !t.ran && (!filter || filter(t)));
    pending.forEach(t => { t.ran = true; t.fn(); });
    return pending.length;
  }
  return { voiceMode, s, lifecycle, chatRequests, runTimers };
}

async function startedRig(opts) {
  const r = rig(Object.assign({ wanted: true }, opts));
  await r.voiceMode.start();
  await flush();
  assert.equal(r.s.active, true, 'rig session must start');
  return r;
}

const binding = { setId: 'set-A' };

const sessionCases = [
  ['one voice-mode tap prompts for the microphone and starts after the grant', async () => {
    const r = rig();
    await r.voiceMode.start();
    await flush();
    assert.deepEqual(r.s.native, ['permission', 'enterRoute', 'bridgeStart']);
    assert.equal(r.s.active, true);
    assert.deepEqual(r.s.ui, [true]);
    assert.deepEqual(r.s.prefs.map(p => [p.url, p.body]), [['/update_preferences', { voice_mode: true }]]);
    assert.equal(r.s.bridges[0].registry.isCurrent(r.s.bridges[0]), true, 'started bridge owns the recorder');
    assert.deepEqual(r.s.appended, []);
  }],
  ['microphone denial is shown and never retried', async () => {
    const r = rig({ permission: 'denied' });
    await r.voiceMode.start();
    await flush();
    assert.deepEqual(r.s.native, ['permission', 'exitRoute'], 'denied permission never starts capture');
    assert.equal(r.s.active, false);
    assert.deepEqual(r.s.timers, [], 'denial schedules no retry');
    assert.deepEqual(r.s.appended, [{ text: 'Microphone access denied: Microphone permission denied', cls: 'error-message' }]);
    assert.equal(r.s.appData.voiceMode, false, 'denial turns the preference off');
    assert.deepEqual(r.s.prefs.map(p => p.body.voice_mode), [true, false]);
  }],
  ['denied audio focus aborts voice mode without retrying', async () => {
    const r = rig({ focusDenied: true });
    await r.voiceMode.start();
    await flush();
    assert.deepEqual(r.s.bridges, [], 'no capture without audio focus');
    assert.deepEqual(r.s.timers, [], 'focus denial schedules no retry');
    assert.equal(r.s.active, false);
    assert.deepEqual(r.s.appended.map(m => m.text), ['Voice mode failed: Audio focus denied']);
    assert(r.s.native.includes('exitRoute'), 'route is released');
  }],
  ['a transient start failure retries with backoff after native cleanup', async () => {
    const r = rig({ startFailures: ['mic busy'], recover: true });
    await r.voiceMode.start();
    await flush();
    assert.equal(r.s.active, false);
    assert.deepEqual(r.s.appended, [], 'a retried failure is not shown');
    assert.deepEqual(r.s.timers.map(t => t.ms), [400]);
    assert.equal(r.runTimers(), 1);
    await flush();
    assert.equal(r.s.bridges.length, 2, 'retry starts a fresh bridge');
    assert.equal(r.s.active, true, 'retry restores voice mode without a second tap');
    assert(r.s.native.indexOf('recover') > r.s.native.indexOf('bridgeStart'), 'retry clears leftover native capture first');
  }],
  ['an explicit stop cancels a pending start retry', async () => {
    const r = rig({ startFailures: ['mic busy'] });
    await r.voiceMode.start();
    await flush();
    assert.equal(r.s.timers.length, 1);
    r.voiceMode.stop();
    r.runTimers();
    await flush();
    assert.equal(r.s.bridges.length, 1, 'retry after stop must not start capture');
    assert.equal(r.s.active, false);
  }],
  ['turning the preference off cancels a pending start retry', async () => {
    const r = rig({ startFailures: ['mic busy'] });
    await r.voiceMode.start();
    await flush();
    r.s.appData.voiceMode = false;
    r.runTimers();
    await flush();
    assert.equal(r.s.bridges.length, 1, 'retry must not restore voice mode the user turned off');
  }],
  ['speakerphone route and screen wake lock are held for the session; barge-in keeps both', async () => {
    const r = await startedRig();
    assert.deepEqual(r.s.wakeLocks.map(l => l.type), ['screen']);
    r.lifecycle.beginNativePlayback({}, () => {});
    r.voiceMode.handleBargeIn();
    assert.deepEqual(r.s.stopAlls, [], 'barge-in does not stop TTS');
    assert.equal(r.lifecycle.isPausedForBargeIn(), true, 'barge-in pauses TTS');
    assert.equal(r.lifecycle.isTtsActive(), true);
    assert(!r.s.native.includes('exitRoute'), 'barge-in keeps the speakerphone route');
    assert.equal(r.s.wakeLocks[0].released, false, 'barge-in keeps the screen awake');
    assert.equal(r.s.active, true);
    assert.equal(r.s.bridges[0].stops, 0, 'barge-in keeps capture running');
  }],
  ['stop releases route, wake lock, capture, STT upload and TTS', async () => {
    const r = await startedRig();
    const stt = r.s.sttAbort;
    r.lifecycle.beginNativePlayback({}, () => {});
    r.voiceMode.stop();
    await flush();
    assert.equal(r.s.active, false);
    assert(r.s.native.includes('exitRoute'));
    assert.equal(r.s.wakeLocks[0].released, true);
    assert.equal(r.s.bridges[0].stops, 1);
    assert.equal(stt.signal.aborted, true, 'in-flight STT is aborted');
    assert.deepEqual(r.s.stopAlls, [null], 'stop halts TTS with the shared full stop');
    assert.equal(r.lifecycle.isTtsActive(), false);
    assert.deepEqual(r.s.ui, [true, false]);
    assert.equal(r.s.appData.voiceMode, false);
    assert.deepEqual(r.s.prefs.map(p => p.body.voice_mode), [true, false]);
  }],
  ['lock-screen stop applies once per transition and invalidates a waiting start', async () => {
    const r = await startedRig();
    r.voiceMode.stop(7);
    r.voiceMode.stop(7);
    assert.equal(r.s.reports.filter(m => m === 'VOICE:voice session stopped').length, 1, 'duplicate delivery applies once');

    const waiting = rig({ wanted: true });
    const nativeStart = waiting.voiceMode.start();
    waiting.voiceMode.stop(1);
    await nativeStart;
    await flush();
    assert.equal(waiting.s.active, false, 'a start waiting on permission never activates after stop');
    assert(waiting.s.bridges.every(b => b.stops === 1 && !b.registry.isCurrent(b)),
      'a superseded start releases its capture');
    assert(!waiting.s.ui.includes(true), 'voice mode never shows active');
  }],
  ['wake lock waits for a visible page and is reacquired on return', async () => {
    const r = rig({ hidden: true });
    await r.voiceMode.start();
    await flush();
    assert.equal(r.s.wakeLocks.length, 0, 'hidden page requests no wake lock');
    r.s.hidden = false;
    r.voiceMode.onVisibilityChange(false);
    await flush();
    assert.equal(r.s.wakeLocks.length, 1, 'visible page reacquires the screen lock');
  }],
  ['voice mode resumes after a reload when the account wants it, after native cleanup', async () => {
    const r = rig({ wanted: true, recover: true });
    r.voiceMode.recoverAndMaybeResume();
    await flush();
    assert.deepEqual(r.s.native, ['recover', 'permission', 'enterRoute', 'bridgeStart']);
    assert.equal(r.s.active, true);

    const off = rig({ wanted: false, recover: true });
    off.voiceMode.recoverAndMaybeResume();
    await flush();
    assert.deepEqual(off.s.native, ['recover'], 'no resume when the account turned voice mode off');
  }],
  ['page replacement releases native capture, route and playback', async () => {
    const calls = [];
    const mic = {
      stop: async () => { calls.push('micStop'); },
      exitVoiceRoute: async () => { calls.push('exitRoute'); throw new Error('already released'); },
    };
    const tts = { stop: async () => { calls.push('ttsStop'); } };
    await VoiceMode.releaseNativeVoice(mic, tts);
    assert.deepEqual(calls.sort(), ['exitRoute', 'micStop', 'ttsStop']);
  }],
  ['a phone call pauses capture and TTS without turning voice mode off; the call end resumes', async () => {
    const r = await startedRig({ recover: true });
    const stt = r.s.sttAbort;
    r.voiceMode.pauseForPhoneCall(5);
    r.voiceMode.pauseForPhoneCall(5);
    assert.equal(r.s.bridges[0].stops, 1, 'pause stops capture once');
    assert.deepEqual(r.s.stopAlls, [null], 'pause halts TTS once');
    assert.equal(stt.signal.aborted, true);
    assert.equal(r.s.appData.voiceMode, true, 'pause keeps voice mode wanted');
    assert.deepEqual(r.s.prefs.map(p => p.body.voice_mode), [true], 'pause does not persist off');
    r.voiceMode.resumeAfterPhoneCall(6);
    await flush();
    assert.equal(r.s.bridges.length, 2, 'call end restarts capture');
    assert.equal(r.s.bridges[1].started, true);
    assert.equal(r.s.active, true);
    r.voiceMode.pauseForPhoneCall(5);
    assert.equal(r.s.bridges[1].stops, 0, 'a reordered stale pause never stops the resumed session');
  }],
  ['push-to-talk permission helper fails closed on deny', async () => {
    await VoiceMode.ensureNativeMicPermission({ requestPermission: async () => ({ granted: true }) });
    await assert.rejects(VoiceMode.ensureNativeMicPermission({ requestPermission: async () => ({ granted: false }) }),
      /Microphone permission denied/);
    await VoiceMode.ensureNativeMicPermission(null);
  }],
];

async function speak(r, text, opts) {
  opts = opts || {};
  const bridge = r.s.bridges[r.s.bridges.length - 1];
  bridge.capture = true;
  const pending = r.voiceMode.handleSpeechEnd(undefined, opts.binding || binding);
  await flush();
  const call = r.s.sttCalls[r.s.sttCalls.length - 1];
  return { pending, call, respond: async (body) => {
    call.resolve(Object.assign({ status: 200, responseText: JSON.stringify({ text }) }, body || {}));
    await pending;
    await flush();
  } };
}

// A reply is generating and speaking natively when the barge-in gate fires;
// `offset` is how long after the previous utterance ended this one started.
async function bargedRig(offset, opts) {
  const r = await startedRig(opts);
  const first = await speak(r, '');
  await first.respond();
  r.chatRequests.begin();
  r.lifecycle.beginNativePlayback({ id: 'reply' }, () => {});
  r.lifecycle.notePlaybackStarted();
  r.voiceMode.noteUtteranceStartedAt(r.s.clock + offset);
  r.voiceMode.handleBargeIn();
  await flush();
  return r;
}

function speechStream() {
  const stream = deferred();
  stream.aborted = false;
  stream.finish = () => stream.promise;
  stream.abort = () => { stream.aborted = true; stream.reject(new Error('aborted')); };
  stream.promise.catch(() => {});
  return stream;
}

const turnsCases = [
  ['a streamed utterance is sent without an upload, and uploaded when the stream fails', async () => {
    const r = await startedRig();
    const bridge = r.s.bridges[0];
    bridge.capture = true;
    bridge.stream = speechStream();
    bridge.stream.resolve(' spoken text ');
    await r.voiceMode.handleSpeechEnd(undefined, binding);
    assert.equal(r.s.sttCalls.length, 0);
    assert.deepEqual(r.s.inputs, ['spoken text']);

    const desktop = await startedRig({ native: false });
    const failed = speechStream();
    failed.reject(new Error('connection closed'));
    const pending = desktop.voiceMode.handleSpeechEnd(new Float32Array(8000), binding, failed);
    await flush();
    desktop.s.sttCalls[0].resolve({ status: 200, responseText: JSON.stringify({ text: 'uploaded' }) });
    await pending;
    assert.deepEqual(desktop.s.inputs, ['uploaded']);
    assert.deepEqual(desktop.s.appended, [], 'the user sees no error');
  }],
  ['stopping while a stream finishes ends it without an upload or an error', async () => {
    const r = await startedRig();
    const stream = speechStream();
    r.s.bridges[0].capture = true;
    r.s.bridges[0].stream = stream;
    const pending = r.voiceMode.handleSpeechEnd(undefined, binding);
    await flush();
    r.voiceMode.stop(1);
    await pending;
    assert.equal(stream.aborted, true);
    assert.equal(r.s.streamAborts, 1, 'an utterance still being spoken is dropped too');
    assert.equal(r.s.sttCalls.length, 0);
    assert.deepEqual([r.s.inputs, r.s.appended], [[], []]);
  }],
  ['STT uploads the captured utterance with the conversation and logs the measured uplink', async () => {
    const r = await startedRig();
    const turn = await speak(r, 'hello there');
    assert.equal(turn.call.url, '/stt');
    assert.deepEqual(turn.call.options.body.fields.map(f => f[0]), ['set_id', 'audio']);
    assert.equal(turn.call.options.body.fields[0][1], 'set-A');
    assert.equal(turn.call.options.signal.aborted, false, 'upload starts live');
    r.s.sttAbort.abort();
    assert.equal(turn.call.options.signal.aborted, true, 'the live session controller still aborts the upload');
    await turn.respond({ net: { bytes: 4000, upMs: 100 } });
    assert(r.s.reports.includes('VOICE:STT net: bytes=4000 upMs=100 upKbps=320.0'), r.s.reports.join('\n'));
    assert.deepEqual(r.s.inputs, ['hello there']);
    assert.equal(r.s.sent.length, 1);
  }],
  ['an upload after a reply cleared the session controller is still aborted by stop or a phone call', async () => {
    for (const end of ['stop', 'call']) {
      const r = await startedRig();
      // Each TTS start aborts and clears the shared STT controller (chat's
      // abortStt hook).
      r.s.sttAbort.abort();
      r.s.sttAbort = null;
      const turn = await speak(r, 'hello');
      // A later TTS start runs the hook again; it must not reach this upload.
      if (r.s.sttAbort) r.s.sttAbort.abort();
      r.s.sttAbort = null;
      assert.equal(turn.call.options.signal.aborted, false, end + ': a TTS start never drops the follow-up upload');
      const signal = turn.call.options.signal;
      assert(signal, end + ': the upload carries a signal');
      assert.equal(signal.aborted, false, end + ': the upload starts live');
      if (end === 'stop') r.voiceMode.stop();
      else r.voiceMode.pauseForPhoneCall(1);
      assert.equal(signal.aborted, true, end + ': the in-flight upload is aborted');
    }
  }],
  ['stop and a phone-call pause cancel a pending amend and the barge-in resume check', async () => {
    for (const end of ['stop', 'call']) {
      const r = await startedRig();
      r.chatRequests.begin();
      r.voiceMode.submitUtterance('and blue', { lastSpeechEndedAt: 10000, utteranceStartedAt: 11999 }, binding);
      if (end === 'stop') r.voiceMode.stop();
      else r.voiceMode.pauseForPhoneCall(1);
      r.runTimers();
      assert.deepEqual(r.s.amends, [], end + ': no amend after the session ended');
      assert.deepEqual(r.s.regenerations, [], end + ': no regeneration after the session ended');
      assert.deepEqual(r.s.sent, [], end + ': nothing is sent after the session ended');

      const barged = await bargedRig(2001);
      if (end === 'stop') barged.voiceMode.stop();
      else barged.voiceMode.pauseForPhoneCall(1);
      assert.equal(barged.s.timers.filter(t => t.ms === VoiceMode.VOICE_BARGE_IN_RESUME_MS && !t.cancelled).length, 0,
        end + ': the barge-in resume check is cancelled');
    }
  }],
  ['an STT upload failure is shown in the chat', async () => {
    const r = await startedRig();
    const turn = await speak(r, '');
    turn.call.reject(new Error('request failed (502)'));
    await turn.pending;
    assert.deepEqual(r.s.appended, [{ text: 'Voice input failed (request failed (502)). Try again.', cls: 'error-message' }]);
  }],
  ['a user stop during the upload stays silent and drops the response', async () => {
    const r = await startedRig();
    const aborted = await speak(r, '');
    r.voiceMode.stop();
    const abortError = new Error('aborted');
    abortError.name = 'AbortError';
    aborted.call.reject(abortError);
    await aborted.pending;
    assert.deepEqual(r.s.appended, [], 'user stop is not a failure');

    const late = await startedRig();
    const turn = await speak(late, 'too late');
    late.voiceMode.stop();
    await turn.respond();
    assert.deepEqual(late.s.sent, [], 'a response after stop must not send');
    assert(late.s.reports.includes('VOICE:STT response discarded: session ended mid-upload'));
  }],
  ['a turn after the amend window interrupts the reply and sends a new message', async () => {
    const r = await startedRig();
    r.chatRequests.begin();
    r.voiceMode.submitUtterance('new topic', { lastSpeechEndedAt: 10000, utteranceStartedAt: 12001 }, binding);
    assert.equal(r.s.finalized, 1, 'the interrupted reply is finalized');
    assert.equal(r.chatRequests.isGenerating(), false, 'the in-flight /chat is aborted');
    assert.deepEqual(r.s.stopAlls, [null], 'the reply TTS is stopped');
    assert.deepEqual(r.s.inputs, ['new topic']);
    assert.deepEqual(r.s.order.slice(-2), ['send', 'scroll'], 'the new turn is pinned into view after send');
  }],
  ['a quick follow-up within the window amends the live turn and regenerates its pair', async () => {
    const r = await startedRig();
    r.chatRequests.begin();
    r.voiceMode.submitUtterance('and blue', { lastSpeechEndedAt: 10000, utteranceStartedAt: 11999 }, binding);
    assert.deepEqual(r.s.sent, [], 'a follow-up does not open a new /chat');
    assert.equal(r.s.finalized, 0);
    assert.equal(r.s.quietAborts, 1, 'the replaced /chat is aborted quietly');
    assert.deepEqual(r.s.stopAlls, [{ preserveListen: true }]);
    assert.deepEqual(r.s.timers.filter(t => !t.cancelled).map(t => t.ms), [350]);
    r.runTimers();
    assert.deepEqual(r.s.amends, ['and blue']);
    assert.deepEqual(r.s.order.slice(-2), ['amend', 'scroll'], 'the amended text is pinned into view');
    assert.deepEqual(r.s.regenerations, [{ ai: { id: 'ai-1' }, text: 'first part and blue', pairIndex: 3 }]);
    assert.deepEqual(r.s.sent, [], 'the live pair regenerates instead of sending');
  }],
  ['a turn with no reply in flight sends without interrupting anything', async () => {
    const r = await startedRig();
    r.voiceMode.submitUtterance('hi', { lastSpeechEndedAt: 10000, utteranceStartedAt: 10500 }, binding);
    assert.equal(r.s.finalized, 0);
    assert.deepEqual(r.s.stopAlls, []);
    assert.deepEqual(r.s.inputs, ['hi']);
    assert.equal(r.s.sent.length, 1);
  }],
  ['barge-in pauses TTS and keeps the reply; speech after the window then stops TTS and interrupts', async () => {
    const late = await bargedRig(2001);
    assert.equal(late.s.finalized, 0, 'the reply is not cancelled on the gate alone');
    assert.equal(late.s.activityStops, 0, 'the generation keeps running');
    assert.equal(late.chatRequests.isGenerating(), true);
    assert.deepEqual(late.s.stopAlls, [], 'TTS is paused, not stopped');
    assert.equal(late.lifecycle.isPausedForBargeIn(), true);
    assert(late.s.native.includes('ttsPause'), 'the native player is paused');
    const turn = await speak(late, 'new topic');
    await turn.respond();
    assert.equal(late.s.activityStops, 1, 'confirmed speech stops the generation');
    assert.equal(late.s.finalized, 1, 'confirmed speech after the window ends the reply');
    assert.equal(late.chatRequests.isGenerating(), false);
    assert.deepEqual(late.s.stopAlls, [{ preserveListen: true }], 'one full stop, listening kept open');
    assert.equal(late.lifecycle.isPausedForBargeIn(), false);
    assert.equal(late.lifecycle.isTtsActive(), false, 'the paused session is ended, not left paused');
    assert(late.s.native.indexOf('ttsStop') > late.s.native.indexOf('ttsPause'), 'the native player is stopped');
    assert(!late.s.native.includes('ttsResume'));
    assert.deepEqual(late.s.inputs, ['new topic']);
    assert.equal(late.s.sent.length, 1);
    assert.equal(late.runTimers(t => t.ms === VoiceMode.VOICE_BARGE_IN_RESUME_MS), 0, 'the resume check is cancelled');
  }],
  ['barge-in inside the amend window pauses; the confirmed add-on amends the live turn', async () => {
    const quick = await bargedRig(1999);
    assert.equal(quick.s.finalized, 0);
    assert.equal(quick.s.activityStops, 0);
    assert.deepEqual(quick.s.stopAlls, []);
    const turn = await speak(quick, 'and blue');
    await turn.respond();
    assert.equal(quick.s.activityStops, 1);
    assert.equal(quick.s.finalized, 0, 'a quick add-on keeps the reply for amending');
    assert.equal(quick.s.quietAborts, 1, 'the replaced /chat is aborted quietly');
    assert.deepEqual(quick.s.stopAlls[0], { preserveListen: true });
    assert.equal(quick.lifecycle.isTtsActive(), false);
    quick.runTimers(t => t.ms === 350);
    assert.deepEqual(quick.s.amends, ['and blue']);
    assert.deepEqual(quick.s.sent, [], 'the live pair regenerates instead of sending');
  }],
  ['no utterance shortly after the gate resumes TTS', async () => {
    const r = await bargedRig(2001);
    const wait = VoiceMode.VOICE_BARGE_IN_RESUME_MS;
    assert(wait >= 120 && wait <= 1000, 'the wait covers the 120 ms start gate and stays short: ' + wait);
    assert.equal(r.runTimers(t => t.ms === wait), 1);
    await flush();
    assert.equal(r.lifecycle.isPausedForBargeIn(), false);
    assert(r.s.native.includes('ttsResume'), 'the native player resumes');
    assert(!r.s.native.includes('ttsStop'));
    assert.equal(r.lifecycle.isTtsActive(), true, 'the reply keeps playing');
    assert.equal(r.s.finalized, 0);
    assert.equal(r.chatRequests.isGenerating(), true);
    assert(r.s.reports.includes('VOICE:barge-in: native resume resumed=true'), r.s.reports.join('\n'));

    const talking = await bargedRig(2001);
    talking.s.bridges[0].inSpeech = true;
    talking.runTimers(t => t.ms === wait);
    talking.voiceMode.noteUtteranceRejected();
    await flush();
    assert.equal(talking.lifecycle.isPausedForBargeIn(), true, 'an utterance in progress holds the pause');
    assert.equal(talking.s.reports.filter(m => m === 'VOICE:barge-in: resume deferred (utterance)').length, 1,
      'the deferral is reported once per pause: ' + talking.s.reports.join('\n'));
  }],
  ['an utterance rejected as too short resumes TTS', async () => {
    const r = await bargedRig(2001);
    const bridge = r.s.bridges[0];
    bridge.inSpeech = true;
    r.runTimers(t => t.ms === VoiceMode.VOICE_BARGE_IN_RESUME_MS);
    bridge.inSpeech = false;
    r.voiceMode.noteUtteranceRejected();
    await flush();
    assert.equal(r.lifecycle.isPausedForBargeIn(), false);
    assert(r.s.native.includes('ttsResume'));
    assert.equal(r.s.finalized, 0);
  }],
  ['STT skipped as too short resumes TTS', async () => {
    const r = await bargedRig(2001);
    r.s.bridges[0].pcmLength = 100;
    r.s.bridges[0].capture = true;
    await r.voiceMode.handleSpeechEnd(undefined, binding);
    await flush();
    assert.equal(r.s.sttCalls.length, 1, 'only the earlier turn reached STT');
    assert.equal(r.lifecycle.isPausedForBargeIn(), false);
    assert(r.s.native.includes('ttsResume'));
  }],
  ['empty STT text resumes TTS', async () => {
    const r = await bargedRig(2001);
    const turn = await speak(r, '');
    assert.equal(r.lifecycle.isPausedForBargeIn(), true, 'held while STT is in flight');
    r.runTimers(t => t.ms === VoiceMode.VOICE_BARGE_IN_RESUME_MS);
    assert.equal(r.lifecycle.isPausedForBargeIn(), true, 'the timer does not resume over STT in flight');
    assert(r.s.reports.includes('VOICE:barge-in: resume deferred (stt)'), r.s.reports.join('\n'));
    await turn.respond();
    assert.equal(r.lifecycle.isPausedForBargeIn(), false);
    assert(r.s.native.includes('ttsResume'));
    assert.deepEqual(r.s.stopAlls, []);
    assert.equal(r.s.finalized, 0);
  }],
  ['failed or discarded STT resumes TTS', async () => {
    const failed = await bargedRig(2001);
    const turn = await speak(failed, '');
    turn.call.reject(new Error('request failed (502)'));
    await turn.pending;
    await flush();
    assert.equal(failed.lifecycle.isPausedForBargeIn(), false);
    assert(failed.s.native.includes('ttsResume'));

    const discarded = await bargedRig(2001);
    const moved = { setId: 'set-A' };
    const late = await speak(discarded, 'too late', { binding: moved });
    moved.live = false;
    await late.respond();
    assert.deepEqual(discarded.s.sent, []);
    assert.equal(discarded.lifecycle.isPausedForBargeIn(), false);
    assert(discarded.s.native.includes('ttsResume'));
  }],
  ['a second utterance holds the pause past an empty first result', async () => {
    const r = await bargedRig(2001);
    const bridge = r.s.bridges[0];
    const turn = await speak(r, '');
    bridge.inSpeech = true;
    await turn.respond();
    assert.equal(r.lifecycle.isPausedForBargeIn(), true, 'speech still in progress decides');
    bridge.inSpeech = false;
    bridge.capture = true;
    bridge.completed = true;
    r.voiceMode.noteUtteranceRejected();
    assert.equal(r.lifecycle.isPausedForBargeIn(), true, 'a completed utterance waiting for STT decides');

    const queued = await bargedRig(2001);
    const qb = queued.s.bridges[0];
    const first = await speak(queued, '');
    qb.capture = true;
    qb.completed = true;
    qb.completedBinding = binding;
    await first.respond();
    assert.equal(queued.lifecycle.isPausedForBargeIn(), true, 'queued follow-up utterance holds the pause');
    qb.completed = false;
    queued.runTimers(t => t.ms === 0);
    await flush();
    const followUp = queued.s.sttCalls[queued.s.sttCalls.length - 1];
    assert.notEqual(followUp, first.call, 'the follow-up reached STT');
    followUp.resolve({ status: 200, responseText: JSON.stringify({ text: 'stop please' }) });
    await flush();
    assert.equal(queued.lifecycle.isTtsActive(), false, 'the follow-up speech stops TTS');
    assert.deepEqual(queued.s.inputs, ['stop please']);
  }],
  ['desktop: an open utterance holds the pause until its outcome', async () => {
    const r = await startedRig({ native: false });
    r.lifecycle.beginDesktopPlayback({ id: 'reply' });
    r.voiceMode.noteUtteranceStartedAt(r.s.clock);
    r.voiceMode.handleBargeIn();
    assert.equal(r.lifecycle.isPausedForBargeIn(), true, 'desktop TTS pauses');
    r.runTimers(t => t.ms === VoiceMode.VOICE_BARGE_IN_RESUME_MS);
    assert.equal(r.lifecycle.isPausedForBargeIn(), true, 'the open utterance decides');
    const pending = r.voiceMode.handleSpeechEnd(new Float32Array(8000), binding);
    await flush();
    r.s.sttCalls[0].resolve({ status: 200, responseText: JSON.stringify({ text: '' }) });
    await pending;
    assert.equal(r.lifecycle.isPausedForBargeIn(), false, 'empty STT resumes desktop TTS');
    assert.equal(r.lifecycle.isTtsActive(), true);

    const rejected = await startedRig({ native: false });
    rejected.lifecycle.beginDesktopPlayback({ id: 'reply' });
    rejected.voiceMode.noteUtteranceStartedAt(rejected.s.clock);
    rejected.voiceMode.handleBargeIn();
    rejected.voiceMode.noteUtteranceRejected();
    assert.equal(rejected.lifecycle.isPausedForBargeIn(), false, 'a rejected desktop utterance resumes');
  }],
  ['an old APK without native pause stops TTS on the gate as before', async () => {
    const old = await bargedRig(2001, { nativePause: null });
    assert.deepEqual(old.s.stopAlls, [{ preserveListen: true }]);
    assert.equal(old.s.activityStops, 1);
    assert.equal(old.s.finalized, 1, 'outside the window the reply ends at once');
    assert.equal(old.lifecycle.isPausedForBargeIn(), false);
    assert(old.s.reports.includes('VOICE:barge-in: nothing to pause, stopping'), old.s.reports.join('\n'));

    const refused = await bargedRig(2001, { nativePause: () => Promise.reject(new Error('not implemented')) });
    await flush();
    assert.deepEqual(refused.s.stopAlls, [{ preserveListen: true }], 'a rejected pause falls back to the stop');
    assert.equal(refused.s.finalized, 1);
    assert.equal(refused.lifecycle.isTtsActive(), false);
    assert(refused.s.reports.includes('VOICE-ERROR:barge-in: native pause failed, stopping'), refused.s.reports.join('\n'));

    const idle = await bargedRig(1999, { nativePause: () => Promise.resolve({ paused: false }) });
    await flush();
    assert.deepEqual(idle.s.stopAlls, [{ preserveListen: true }], 'nothing paused falls back to the stop');
    assert.equal(idle.s.finalized, 0, 'inside the window the reply is kept for amending');
    assert(idle.s.reports.includes('VOICE-ERROR:barge-in: native pause failed, stopping'), idle.s.reports.join('\n'));
  }],
  ['stop while paused ends TTS and never resumes it', async () => {
    const r = await bargedRig(2001);
    r.voiceMode.stop();
    assert.equal(r.lifecycle.isPausedForBargeIn(), false);
    assert.equal(r.lifecycle.isTtsActive(), false);
    assert(r.s.native.includes('ttsStop'));
    r.runTimers();
    await flush();
    assert(!r.s.native.includes('ttsResume'), 'no resume after voice mode stopped');

    const button = await bargedRig(2001);
    button.lifecycle.stopAllPlayback();
    assert.equal(button.lifecycle.isTtsActive(), false, 'the Stop button ends the paused reply');
    assert.equal(button.lifecycle.isInCooldown(), true, 'manual stop arms the listen cooldown as before');
    button.runTimers(t => t.ms === VoiceMode.VOICE_BARGE_IN_RESUME_MS);
    await flush();
    assert(!button.s.native.includes('ttsResume'), 'the resume check finds nothing to resume');
  }],
  ['an utterance completed during STT is uploaded next; an unfinished one is not', async () => {
    const r = await startedRig();
    const turn = await speak(r, 'first');
    const bridge = r.s.bridges[0];
    bridge.capture = true;
    await r.voiceMode.handleSpeechEnd(undefined, binding);
    assert.equal(r.s.sttCalls.length, 1, 'no overlapping upload');
    bridge.completed = true;
    bridge.completedBinding = binding;
    await turn.respond();
    assert.equal(r.runTimers(t => t.ms === 0), 1, 'the completed follow-up is scheduled');
    await flush();
    assert.equal(r.s.sttCalls.length, 2, 'the follow-up utterance reaches STT');

    const unfinished = await startedRig();
    const t2 = await speak(unfinished, 'first');
    unfinished.s.bridges[0].capture = true;
    unfinished.s.bridges[0].completed = false;
    await t2.respond();
    assert.equal(unfinished.runTimers(t => t.ms === 0), 0, 'speech still in progress is not uploaded');
  }],
];

let current = 'setup';
process.on('exit', () => {
  if (current !== null) {
    console.error('never settled: ' + current);
    process.exitCode = 1;
  }
});

(async () => {
  const cases = group === 'session' ? sessionCases : turnsCases;
  const failures = [];
  for (const [name, fn] of cases) {
    current = name;
    try {
      await fn();
    } catch (error) {
      failures.push(name + ': ' + (error && error.stack ? error.stack : String(error)));
    }
  }
  current = null;
  if (failures.length) {
    console.error('voice mode ' + group + ' FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
    return;
  }
  console.error('voice mode ' + group + ': ' + cases.length + ' cases passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
