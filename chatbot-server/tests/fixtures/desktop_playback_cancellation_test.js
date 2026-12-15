'use strict';
const done = require('./lib/settle_guard.js')('desktop_playback_cancellation_test');
// Desktop playback cancellation through the REAL desktop playback controller
// (static/tts-playback.js), REAL voice lifecycle, voice-text splitter,
// conversation tracker and per-message source, over fake audio/fetch/timers.
//
// Stopping a session (controller stop/stopAll, or a direct lifecycle stop)
// settles the active clip and disposes queue subscriptions, observers and
// timers, with no completion, error UI, telemetry or later playback. A
// replacement play keeps its own order while the stopped session stays silent.
const assert = require('node:assert/strict');

const [ttsPlaybackPath, voiceTextPath, conversationStatePath, voiceLifecyclePath, playbackSourcePath, scenario] = process.argv.slice(2);
assert(
  ttsPlaybackPath && voiceTextPath && conversationStatePath && voiceLifecyclePath && playbackSourcePath && scenario,
  'usage: node desktop_playback_cancellation_test.js <tts-playback> <voice-text> <conversation-state> <voice-lifecycle> <playback-source> <scenario>'
);
const ttsPlayback = require(ttsPlaybackPath);
const voiceText = require(voiceTextPath);
const conversationState = require(conversationStatePath);
const voiceLifecycleMod = require(voiceLifecyclePath);
const playbackSource = require(playbackSourcePath);

async function flush() {
  for (let i = 0; i < 160; i++) await Promise.resolve();
}

function makeTimerRig() {
  let nextId = 1;
  const pending = new Map();
  return {
    pendingCount() { return pending.size; },
    setTimeout(fn, ms) { const id = nextId++; pending.set(id, { fn, ms }); return id; },
    clearTimeout(id) { pending.delete(id); },
    runAll() {
      const due = Array.from(pending.values());
      pending.clear();
      due.forEach((entry) => entry.fn());
    },
  };
}

function makeFakeAudio(playBehavior) {
  return {
    onended: null,
    onerror: null,
    onloadeddata: null,
    error: null,
    srcLog: [],
    _src: '',
    get src() { return this._src; },
    set src(v) { this._src = v; if (v) this.srcLog.push(String(v)); },
    currentSrc: '',
    paused: true,
    playCalls: 0,
    play() {
      this.playCalls += 1;
      this.paused = false;
      if (playBehavior === 'resolve') return Promise.resolve();
      if (playBehavior === 'reject') return Promise.reject(new Error('decode failed'));
      return new Promise(() => {});
    },
    pause() { this.paused = true; },
    removeAttribute() {},
    fireEnded() { if (typeof this.onended === 'function') this.onended(); },
    fireError() { if (typeof this.onerror === 'function') this.onerror(); },
  };
}

// Wired the way chat wires createDesktopPlaybackController: the lifecycle owns
// liveness/session, the controller owns the clip pipeline and active queue.
function setupDesktop(opts) {
  opts = opts || {};
  const fakeAudio = makeFakeAudio(opts.playBehavior);
  const timers = makeTimerRig();
  const lifecycle = voiceLifecycleMod.createVoiceLifecycle({
    now: () => Date.now(),
    createAudio: () => fakeAudio,
    createAbortController: () => new AbortController(),
    revokeUrl: () => {},
    resetPlayButton: () => {},
    clearMessageUi: () => {},
    syncSendButton: () => {},
    isVoiceModeActive: () => false,
    stopNativePlayback: () => { rig.nativeStops += 1; },
  });
  const rig = {
    fakeAudio, timers, lifecycle,
    completed: 0, reports: [], chatErrors: [], notifyEnded: 0, nativeStops: 0,
    admissions: [], fetchUrls: [], admissionKeys: [],
  };
  const realComplete = lifecycle.completeDesktopPlayback;
  lifecycle.completeDesktopPlayback = (button) => { rig.completed += 1; return realComplete(button); };
  const tokenTexts = {};
  let tokenSeq = 0;
  let streamAttempts = 0;
  const fetchStub = (url, init) => {
    rig.fetchUrls.push(String(url));
    if (String(url) === '/tts') {
      const text = JSON.parse(init.body).text;
      rig.admissions.push(text);
      rig.admissionKeys.push(init.headers['Idempotency-Key']);
      if (opts.fetchMode === 'no-token') return Promise.resolve({ json: async () => ({}) });
      if (opts.fetchMode === 'expired-token') {
        return Promise.resolve({ json: async () => ({ token: rig.admissions.length === 1 ? 'expired' : 'fresh' }) });
      }
      const token = 'tok' + (++tokenSeq);
      tokenTexts[token] = text;
      return Promise.resolve({ json: async () => ({ token }) });
    }
    if (opts.fetchMode === 'expired-token' && streamAttempts++ === 0) {
      const error = new Error('expired');
      error.status = 404;
      return Promise.reject(error);
    }
    const token = String(url).split('/').pop();
    return Promise.resolve({ blob: async () => ({ text: tokenTexts[token] || '' }) });
  };
  rig.controller = ttsPlayback.createDesktopPlaybackController({
    voiceLifecycle: lifecycle,
    setTimeout: (fn, ms) => timers.setTimeout(fn, ms),
    clearTimeout: (id) => timers.clearTimeout(id),
    clip: {
      isLive: (id) => lifecycle.isLiveDesktop(id),
      sanitize: voiceText.sanitizeForTTS,
      hasPreload: (k) => lifecycle.hasPreload(k),
      getPreload: (k) => lifecycle.getPreload(k),
      setPreload: (k, p) => lifecycle.setPreload(k, p),
      deletePreload: (k) => lifecycle.deletePreload(k),
      getAbortSignal: () => lifecycle.getDesktopAbortSignal(),
      fetchVoiceRetry: fetchStub,
      withCsrf: (h) => h,
      getAudio: () => lifecycle.getDesktopAudio(),
      createObjectUrl: (blob) => 'blob:' + blob.text,
      revokeObjectUrl: () => {},
      adoptBlobUrl: (u) => lifecycle.adoptBlobUrl(u),
      releaseBlobUrl: (u) => lifecycle.releaseBlobUrlIfCurrent(u),
      isVoiceModeActive: () => false,
      noteClipStarted: () => lifecycle.noteDesktopClipStarted(),
      noteClipFinished: () => lifecycle.noteDesktopClipFinished(),
      notifyStarted: () => {},
      notifyEnded: () => { rig.notifyEnded += 1; },
      logError: () => {},
    },
  });
  return rig;
}

function makeSource(text, generating) {
  const chatRequests = conversationState.createChatRequestTracker();
  const seq = chatRequests.begin();
  const source = playbackSource.createMessageSource({
    sanitize: voiceText.sanitizeForTTS,
    isTrackerGenerating: () => chatRequests.isGenerating(),
    isTrackerLive: (s) => chatRequests.isLive(s),
    boundSeq: seq,
  });
  source.publish({ original: text, fallbackVisible: '' });
  if (!generating) {
    source.finish();
    chatRequests.finish(seq);
  }
  return source;
}

function queueState() {
  return { observer: null, observerDisconnects: 0, sourceDisconnects: 0, clipCalls: [], clipSettled: [] };
}

function queueDeps(rig, state) {
  return {
    isLive: (id) => rig.lifecycle.isLiveDesktop(id),
    preload: (sid, t) => rig.controller.clip.preloadSentence(sid, t),
    playOne: (sid, t) => {
      state.clipCalls.push(String(t));
      const p = rig.controller.clip.playOne(sid, t);
      p.then((r) => { state.clipSettled.push(r); });
      return p;
    },
    reportVoice: (k, m) => { rig.reports.push(k + ':' + m); },
    appendMessage: (t) => { rig.chatErrors.push(String(t)); },
    logError: () => {},
    isVoiceModeActive: () => false,
  };
}

// Mirrors chat's play button: stop whatever plays, begin a session, start the
// message-body queue through the controller.
function playMessage(rig, text, opts) {
  opts = opts || {};
  const state = queueState();
  const source = makeSource(text, !!opts.generating);
  const subscribe = source.subscribe.bind(source);
  source.subscribe = (cb) => {
    const disconnect = subscribe(cb);
    return () => { state.sourceDisconnects += 1; disconnect(); };
  };
  rig.controller.stop();
  const sessionId = rig.lifecycle.beginDesktopPlayback({});
  const deps = queueDeps(rig, state);
  deps.source = source;
  deps.split = voiceText.splitSentences;
  deps.terminator = voiceText.sentenceEndsWithTerminator;
  deps.observeChanges = (cb) => {
    state.observer = cb;
    return () => { state.observer = null; state.observerDisconnects += 1; };
  };
  rig.controller.playMessageBodyTts(deps, sessionId, {});
  return { state, source, sessionId };
}

function assertSilentAfterStop(rig) {
  assert.equal(rig.completed, 0, 'a stopped queue must not complete');
  assert.equal(rig.timers.pendingCount(), 0, 'stop must clear every queue/clip timer');
  assert.deepEqual(rig.reports, [], 'stop must not report voice errors');
  assert.deepEqual(rig.chatErrors, [], 'stop must not append chat errors');
  assert.equal(rig.notifyEnded, 0, 'a cancelled clip must not notify ended');
}

async function assertNoLaterWork(rig, played) {
  const playCalls = rig.fakeAudio.playCalls;
  const fetches = rig.fetchUrls.length;
  rig.timers.runAll();
  await flush();
  rig.fakeAudio.fireEnded();
  rig.fakeAudio.fireError();
  played.source.publish({ original: 'Late text arrives here. Another late one.' });
  if (played.state.observer) played.state.observer();
  await flush();
  rig.timers.runAll();
  await flush();
  assert.equal(rig.fakeAudio.playCalls, playCalls, 'no audio play after stop');
  assert.equal(rig.fetchUrls.length, fetches, 'no clip fetch after stop');
  assert.equal(rig.completed, 0, 'no late completion after stop');
  assert.deepEqual(rig.reports, [], 'no late voice errors after stop');
}

async function stopMidclip(stop, playBehavior) {
  const rig = setupDesktop({ playBehavior });
  const played = playMessage(rig, 'First sentence here. Second sentence here.');
  await flush();
  assert(rig.fakeAudio.playCalls >= 1, 'precondition: audio started');
  assert.equal(typeof rig.fakeAudio.onended, 'function', 'precondition: clip handlers installed');
  assert.deepEqual(played.state.clipSettled, [], 'precondition: active clip pending');
  stop(rig);
  await flush();
  assert.deepEqual(played.state.clipSettled, [false], 'stop settles the active clip as not played');
  assert.equal(played.state.observer, null, 'stop disconnects the observer backstop');
  assert.equal(played.state.sourceDisconnects, 1, 'stop disposes the source subscription');
  assertSilentAfterStop(rig);
  await assertNoLaterWork(rig, played);
}

const scenarios = {
  async 'controller-stop-midclip'() {
    await stopMidclip((rig) => {
      rig.controller.stop();
      assert.equal(rig.nativeStops, 0, 'desktop stop leaves native playback alone');
      assert.equal(rig.lifecycle.isInCooldown(), false, 'desktop stop arms no listen cooldown');
    }, 'pending');
  },

  async 'controller-stop-all-midclip'() {
    await stopMidclip((rig) => {
      rig.controller.stopAll();
      assert.equal(rig.nativeStops, 1, 'stop-all also stops native playback');
      assert.equal(rig.lifecycle.isInCooldown(), true, 'stop-all arms the listen cooldown');
    }, 'resolve');
  },

  async 'lifecycle-stop-midclip'() {
    await stopMidclip((rig) => rig.lifecycle.stopDesktopPlayback(), 'pending');
  },

  async 'clip-retry'() {
    const rig = setupDesktop({ playBehavior: 'reject' });
    const played = playMessage(rig, 'Retry sentence here. Second here.');
    await flush();
    assert(rig.fakeAudio.playCalls >= 1, 'precondition: first clip attempt played');
    assert.deepEqual(played.state.clipSettled, [], 'precondition: clip retries before settling');
    assert(rig.timers.pendingCount() >= 1, 'precondition: clip retry backoff pending');
    rig.controller.stop();
    await flush();
    assert.deepEqual(played.state.clipSettled, [false], 'stop settles the retrying clip');
    assertSilentAfterStop(rig);
    await assertNoLaterWork(rig, played);
  },

  async 'sentence-retry'() {
    const rig = setupDesktop({ fetchMode: 'no-token' });
    const played = playMessage(rig, 'Alpha one here. Beta two here.');
    await flush();
    assert.deepEqual(played.state.clipCalls, ['Alpha one here.'], 'precondition: first sentence attempted');
    assert(rig.timers.pendingCount() >= 1, 'precondition: sentence retry backoff pending');
    rig.controller.stop();
    await flush();
    assert.equal(played.state.observer, null, 'stop disconnects the observer backstop');
    assert.equal(played.state.sourceDisconnects, 1, 'stop disposes the source subscription');
    assertSilentAfterStop(rig);
    await assertNoLaterWork(rig, played);
    assert.deepEqual(played.state.clipCalls, ['Alpha one here.'], 'no later sentence attempt');
  },

  async 'lifecycle-stop-sentence-retry'() {
    const rig = setupDesktop({ fetchMode: 'no-token' });
    const played = playMessage(rig, 'Alpha one here. Beta two here.');
    await flush();
    assert(rig.timers.pendingCount() >= 1, 'precondition: sentence retry backoff pending');
    rig.lifecycle.stopDesktopPlayback();
    assert.equal(rig.timers.pendingCount(), 0, 'a direct lifecycle stop clears queue timers synchronously');
    assert.equal(played.state.observer, null, 'a direct lifecycle stop disconnects the observer synchronously');
    await flush();
    assertSilentAfterStop(rig);
    await assertNoLaterWork(rig, played);
  },

  async 'lifecycle-stop-idle-poll'() {
    const rig = setupDesktop({});
    const played = playMessage(rig, 'Partial without end', { generating: true });
    await flush();
    assert.deepEqual(played.state.clipCalls, [], 'precondition: unterminated fragment held');
    assert.equal(rig.timers.pendingCount(), 1, 'precondition: idle poll pending while generating');
    rig.lifecycle.stopDesktopPlayback();
    assert.equal(rig.timers.pendingCount(), 0, 'a direct lifecycle stop clears the idle poll synchronously');
    assert.equal(played.state.sourceDisconnects, 1, 'a direct lifecycle stop disposes the source subscription');
    await flush();
    assertSilentAfterStop(rig);
    await assertNoLaterWork(rig, played);
  },

  async 'fixed-list-retry'() {
    const rig = setupDesktop({ fetchMode: 'no-token' });
    const state = queueState();
    rig.controller.stop();
    const sessionId = rig.lifecycle.beginDesktopPlayback({});
    rig.controller.playFixedSentenceList(queueDeps(rig, state), sessionId, {}, ['Alpha one here.', 'Beta two here.']);
    await flush();
    assert.deepEqual(state.clipCalls, ['Alpha one here.'], 'precondition: first sentence attempted');
    assert(rig.timers.pendingCount() >= 1, 'precondition: fixed-list retry backoff pending');
    rig.controller.stop();
    await flush();
    assertSilentAfterStop(rig);
    const fetches = rig.fetchUrls.length;
    rig.timers.runAll();
    await flush();
    assert.equal(rig.fetchUrls.length, fetches, 'no later fixed-list attempt after stop');
    assert.deepEqual(state.clipCalls, ['Alpha one here.'], 'no later fixed-list sentence');
  },

  async 'replacement'() {
    const rig = setupDesktop({});
    const first = playMessage(rig, 'Alpha one here. Beta two here.');
    await flush();
    assert.equal(typeof rig.fakeAudio.onended, 'function', 'precondition: first clip playing');
    const second = playMessage(rig, 'Gamma three here. Done now.');
    await flush();
    assert.deepEqual(first.state.clipSettled, [false], 'replacement settles the first clip');
    assert.equal(first.state.observer, null, 'replacement disposes the first observer');
    assert.deepEqual(second.state.clipCalls, ['Gamma three here.'], 'replacement starts with its own first sentence');
    first.source.publish({ original: 'Alpha one here. Beta two here. Late stale text here.' });
    await flush();
    rig.fakeAudio.fireEnded();
    await flush();
    rig.fakeAudio.fireEnded();
    await flush();
    assert.deepEqual(second.state.clipCalls, ['Gamma three here.', 'Done now.'], 'replacement keeps order');
    assert.deepEqual(first.state.clipCalls, ['Alpha one here.'], 'the stopped session never advances');
    assert.equal(rig.completed, 1, 'only the replacement completes');
    assert.deepEqual(rig.reports, [], 'replacement reports no errors');
  },

  async 'immediate-replacement'() {
    const rig = setupDesktop({});
    const first = playMessage(rig, 'Alpha one here. Beta two here.');
    const second = playMessage(rig, 'Gamma three here. Done now.');
    await flush();
    rig.fakeAudio.fireEnded();
    await flush();
    rig.fakeAudio.fireEnded();
    await flush();
    assert.deepEqual(rig.fakeAudio.srcLog, ['blob:Gamma three here.', 'blob:Done now.'],
      'only the replacement reaches audio, in order');
    assert.deepEqual(first.state.clipSettled.filter((r) => r === true), [], 'the stopped session plays nothing');
    assert.deepEqual(second.state.clipSettled, [true, true], 'replacement clips play');
    assert.equal(rig.completed, 1, 'replacement completes exactly once');
  },

  async 'expired-token-readmission'() {
    const rig = setupDesktop({ fetchMode: 'expired-token' });
    rig.controller.stop();
    const sessionId = rig.lifecycle.beginDesktopPlayback({});
    const clip = await rig.controller.clip.fetchClip(sessionId, 'One sentence.');
    assert(clip && clip.blob, 'the re-admitted token downloads the clip');
    assert.deepEqual(rig.fetchUrls, ['/tts', '/tts_stream/expired', '/tts', '/tts_stream/fresh']);
    assert.equal(rig.admissionKeys[0], rig.admissionKeys[1], 'expired token re-admission keeps the sentence identity');
  },
};

const run = scenarios[scenario];
assert(run, 'unknown scenario: ' + scenario);
run().then(
  () => { console.log('desktop playback cancellation: ' + scenario + ' ok'); done(); },
  (error) => { console.error(error); process.exitCode = 1; }
);
