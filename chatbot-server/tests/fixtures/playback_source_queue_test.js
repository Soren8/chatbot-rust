'use strict';
const done = require('./lib/settle_guard.js')('playback_source_queue_test');
// What the desktop and native TTS queues (static/tts-playback.js) speak from
// the per-message playback source, on the REAL voice-text splitter/normalizer,
// conversation tracker and voice-lifecycle owner. Leaf I/O (clip fetch, token
// POST, bridge) is stubbed.
const assert = require('node:assert/strict');

const ttsPlaybackPath = process.argv[2];
const voiceTextPath = process.argv[3];
const conversationStatePath = process.argv[4];
const voiceLifecyclePath = process.argv[5];
const playbackSourcePath = process.argv[6];
const scenario = process.argv[7];
assert(
  ttsPlaybackPath && voiceTextPath && conversationStatePath && voiceLifecyclePath && playbackSourcePath && scenario,
  'usage: node playback_source_queue_test.js <tts-playback> <voice-text> <conversation-state> <voice-lifecycle> <playback-source> <scenario>'
);
const ttsPlayback = require(ttsPlaybackPath);
const voiceText = require(voiceTextPath);
const conversationState = require(conversationStatePath);
const voiceLifecycleMod = require(voiceLifecyclePath);
const playbackSource = require(playbackSourcePath);

async function flush() {
  for (let i = 0; i < 80; i++) await Promise.resolve();
}

function makeOwner() {
  return voiceLifecycleMod.createVoiceLifecycle({
    now: () => Date.now(),
    createAudio: () => null,
    createAbortController: () => new AbortController(),
    revokeUrl: () => {},
    resetPlayButton: () => {},
    clearMessageUi: () => {},
    syncSendButton: () => {},
    isVoiceModeActive: () => false,
    stopNativePlayback: () => {},
  });
}

// Explicit per-step text/progress driver for the desktop streaming queue.
// Text/progress travel through the REAL shared per-message source, fed the
// way chat feeds it: bind at message creation, publish at text updates,
// finish when the generation settles. The queue reads only the source and
// wakes on its subscribe plus the observer backstop.
function desktopDrive(steps, opts) {
  opts = opts || {};
  const settled = !!opts.settled;
  const state = {
    raw: opts.initialRaw || '', generating: true, played: [], preloaded: [],
    completed: 0, timers: [], delays: [], observer: null, live: true,
  };
  const chatRequests = conversationState.createChatRequestTracker();
  let liveSeq = chatRequests.begin();
  const source = playbackSource.createMessageSource({
    sanitize: opts.sanitize || voiceText.sanitizeForTTS,
    isTrackerGenerating: () => chatRequests.isGenerating(),
    isTrackerLive: (s) => chatRequests.isLive(s),
    boundSeq: liveSeq,
  });
  if (opts.onGetText) {
    const getText = source.getText;
    source.getText = () => { opts.onGetText(); return getText(); };
  }
  if (opts.noSubscribe) source.subscribe = null;
  function publish() {
    source.publish({ original: state.raw, fallbackVisible: state.visible || '' });
  }
  const lifecycle = makeOwner();
  lifecycle.stopDesktopPlayback();
  lifecycle.beginDesktopPlayback({});
  const deps = {
    isLive: (id) => state.live && lifecycle.isLiveDesktop(id),
    onComplete: (button) => {
      lifecycle.completeDesktopPlayback(button);
      state.completed++; state.live = false;
    },
    source: source,
    split: opts.split || voiceText.splitSentences,
    terminator: voiceText.sentenceEndsWithTerminator,
    preload: (sessionId, text) => { state.preloaded.push(String(text)); },
    playOne: (sessionId, text) => { state.played.push(String(text)); return Promise.resolve(true); },
    reportVoice: () => {},
    appendMessage: () => {},
    logError: () => {},
    setTimeout: (fn, ms) => { state.timers.push(fn); state.delays.push(ms); return state.timers.length; },
    clearTimeout: () => {},
    isVoiceModeActive: () => false,
    observeChanges: (cb) => { state.observer = cb; return () => { state.observer = null; }; },
  };
  if (settled) {
    // Settled history seed: text known up front, generation already done.
    publish();
    source.finish();
    if (chatRequests.isGenerating()) chatRequests.finish(liveSeq);
  } else {
    publish();
  }
  ttsPlayback.playMessageBodyTts(deps, 1, {});
  return {
    state,
    async run() {
      await flush();
      for (const step of steps) {
        state.raw = step.text;
        state.visible = step.visible || '';
        if (step.generating) {
          if (!chatRequests.isGenerating()) liveSeq = chatRequests.begin();
        } else if (chatRequests.isGenerating()) {
          chatRequests.finish(liveSeq);
        }
        publish();
        if (!step.generating) source.finish();
        // A pre-seeded finished message may already have completed during
        // the initial flush; further steps are then no-ops.
        if (state.observer) state.observer();
        await flush();
      }
      // Drain the queue: run pending poll/retry timers until completion.
      for (let i = 0; i < 12 && state.live; i++) {
        const timers = state.timers.splice(0);
        timers.forEach((fn) => fn());
        await flush();
      }
      await flush();
    },
  };
}

function nativeDrive(steps, opts) {
  opts = opts || {};
  const settled = !!opts.settled;
  const posts = [];
  const enqueued = [];
  const state = {
    raw: opts.initialRaw || '', ended: 0, finished: 0,
    observer: null, listener: null, delays: [], generation: 1,
  };
  const chatRequests = conversationState.createChatRequestTracker();
  let liveSeq = chatRequests.begin();
  const source = playbackSource.createMessageSource({
    sanitize: opts.sanitize || voiceText.sanitizeForTTS,
    isTrackerGenerating: () => chatRequests.isGenerating(),
    isTrackerLive: (s) => chatRequests.isLive(s),
    boundSeq: liveSeq,
  });
  if (opts.onGetText) {
    const getText = source.getText;
    source.getText = () => { opts.onGetText(); return getText(); };
  }
  if (opts.noSubscribe) source.subscribe = null;
  function publish() {
    source.publish({ original: state.raw, fallbackVisible: state.visible || '' });
  }
  const lifecycle = makeOwner();
  let sessionPromise = null;
  let sessionListener = null;
  const bridge = {
    stop: async () => {},
    beginSession: async () => ({ generation: 1, maxQueuedClips: 4 }),
    addListener: async (name, listener) => { state.listener = listener; return { remove() {} }; },
    enqueue: async (url) => { enqueued.push(url.split('/').pop()); },
    markEndOfQueue: async () => { state.ended++; },
  };
  const deps = {
    voiceLifecycle: lifecycle,
    split: opts.split || voiceText.splitSentences,
    terminator: voiceText.sentenceEndsWithTerminator,
    sanitize: voiceText.sanitizeForTTS,
    source: source,
    observeChanges: (cb) => { state.observer = cb; return () => { state.observer = null; }; },
    fetchVoiceRetry: (url, options) => new Promise((resolve) => {
      const text = JSON.parse(options.body).text;
      const entry = { text, done: false, resolve(token) { this.done = true; resolve({ headers: { get: () => token }, json: async () => ({ token }) }); } };
      posts.push(entry);
    }),
    withCsrf: (headers) => headers,
    sleepMs: () => Promise.resolve(),
    isRetryableVoiceStatus: (status) => status === 429 || status >= 500,
    getNativeBridge: () => bridge,
    streamUrl: (token) => 'https://chat/tts_stream/' + token,
    cancelToken: () => {},
    stopDesktop: () => { lifecycle.stopDesktopPlayback(); },
    stopAll: (opts) => { lifecycle.stopAllPlayback(opts); },
    abortStt: () => {},
    vadReset: () => {},
    resetPlayButton: () => {},
    clearMessageUi: () => {},
    syncSendButton: () => {},
    setButtonPlaying: () => {},
    notifyStarted: () => {},
    notifyEnded: () => {},
    reportVoice: () => {},
    appendMessage: () => {},
    logError: () => {},
    setTimeout: (fn, ms) => { state.delays.push(ms); return 1; },
    clearTimeout: () => {},
    isVoiceModeActive: () => false,
    getSessionPromise: () => sessionPromise,
    setSessionPromise: (p) => { sessionPromise = p; },
    setSessionListener: (l) => { sessionListener = l; },
    nativeStop: () => bridge.stop().catch(() => {}),
    invalidateNative: () => { lifecycle.invalidateNativeSession(); sessionPromise = null; sessionListener = null; },
    finishNative: (generation, button) => { if (lifecycle.finishNativePlayback(generation, button)) state.finished++; },
    fallbackPlay: () => {},
    createAbortController: () => new AbortController(),
  };
  if (settled) {
    publish();
    source.finish();
    if (chatRequests.isGenerating()) chatRequests.finish(liveSeq);
  } else {
    publish();
  }
  ttsPlayback.playNativeVoiceModeTts(deps, {}, {});
  return {
    posts, enqueued, state,
    async run() {
      await flush();
      for (const step of steps) {
        state.raw = step.text;
        state.visible = step.visible || '';
        if (step.generating) {
          if (!chatRequests.isGenerating()) liveSeq = chatRequests.begin();
        } else if (chatRequests.isGenerating()) {
          chatRequests.finish(liveSeq);
        }
        publish();
        if (!step.generating) source.finish();
        // A pre-seeded finished message may already have ended during the
        // initial flush; further steps are then no-ops.
        if (state.observer) state.observer();
        await flush();
      }
      let consumed = 0;
      for (let pass = 0; pass < steps.length * 4 + 50 && state.ended === 0; pass++) {
        for (let i = 0; i < 12; i++) await flush();
        posts.forEach((p, i) => { if (!p.done) p.resolve('tok' + i); });
        for (let i = 0; i < 12; i++) await flush();
        while (consumed < enqueued.length) {
          const token = enqueued[consumed++];
          state.listener({
            type: 'clipConsumed', generation: state.generation,
            url: 'https://chat/tts_stream/' + token, outcome: 'played'
          });
          for (let i = 0; i < 12; i++) await flush();
        }
      }
      assert.equal(state.ended, 1, 'native drive must play every enqueued clip before ending');
    },
  };
}

const FINAL = 'Hello world. How are you today. Thanks for asking.';

async function checkParity() {
  // Streaming increments vs one historical seed speak the same answer text
  // on both queues (non-streaming and streaming text are the same).
  const streaming = [
    { text: 'Hello world.', generating: true },
    { text: 'Hello world. How are you today.', generating: true },
    { text: FINAL, generating: false },
  ];
  const historical = [{ text: FINAL, generating: false }];
  // Batch boundaries depend on timing; the joined text does not.
  const dStream = desktopDrive(streaming);
  await dStream.run();
  assert.equal(dStream.state.played[0], 'Hello world.', 'desktop streaming requests the first sentence alone');
  assert.equal(dStream.state.played.join(' '), FINAL, 'desktop streaming speaks once in order: ' + JSON.stringify(dStream.state.played));

  const dHist = desktopDrive(historical, { settled: true, initialRaw: FINAL });
  await dHist.run();
  assert.equal(dHist.state.played.join(' '), FINAL, 'desktop historical speaks the same text: ' + JSON.stringify(dHist.state.played));

  const nStream = nativeDrive(streaming);
  await nStream.run();
  const nStreamTexts = nStream.posts.map((p) => p.text);
  assert.equal(nStreamTexts[0], 'Hello world.', 'native streaming requests the first sentence alone');
  assert.equal(nStreamTexts.join(' '), FINAL, 'native streaming requests once in order: ' + JSON.stringify(nStreamTexts));

  const nHist = nativeDrive(historical, { settled: true, initialRaw: FINAL });
  await nHist.run();
  const nHistTexts = nHist.posts.map((p) => p.text);
  assert.equal(nHistTexts.join(' '), FINAL, 'native historical requests the same text: ' + JSON.stringify(nHistTexts));
}

async function checkThinking() {
  // Reasoning inside <think> is never spoken; the Thinking... placeholder and
  // error bubbles stay silent but still complete.
  const steps = [
    { text: '', visible: 'Thinking...', generating: true },
    { text: '<think>reasoning here', visible: 'Thinking...', generating: true },
    { text: 'Visible answer here.<think>reasoning here</think>', generating: false },
  ];
  const d = desktopDrive(steps);
  await d.run();
  assert.deepEqual(d.state.played, ['Visible answer here.'], 'desktop speaks the answer only: ' + JSON.stringify(d.state.played));

  const n = nativeDrive(steps);
  await n.run();
  assert.deepEqual(n.posts.map((p) => p.text), ['Visible answer here.'], 'native requests the answer only');

  for (const errorText of ['[Error] upstream failed.', 'Error: upstream failed.']) {
    const dErr = desktopDrive([{ text: errorText, generating: false }]);
    await dErr.run();
    assert.deepEqual(dErr.state.played, [], errorText + ' must stay silent');
    assert.equal(dErr.state.completed, 1, 'a silent message must still complete');
  }
}

async function checkHold() {
  // Extendable trailing fragment waits while generating, speaks when done.
  const d = desktopDrive([
    { text: 'Version 4.', generating: true },
    { text: 'Version 4.6 is out.', generating: false },
  ]);
  await d.run();
  assert.deepEqual(d.state.played, ['Version 4.6 is out.'], 'desktop must hold the digit-period fragment: ' + JSON.stringify(d.state.played));

  const n = nativeDrive([
    { text: 'Version 4.', generating: true },
    { text: 'Version 4.6 is out.', generating: false },
  ]);
  await n.run();
  assert.deepEqual(n.posts.map((p) => p.text), ['Version 4.6 is out.'], 'native must hold the digit-period fragment');
}

async function checkFixed() {
  // Sentence-click path: the fixed list speaks exact strings in order.
  const played = [];
  const lifecycle = makeOwner();
  lifecycle.stopDesktopPlayback();
  lifecycle.beginDesktopPlayback({});
  let live = true;
  const deps = {
    isLive: (id) => live && lifecycle.isLiveDesktop(id),
    onComplete: (button) => { lifecycle.completeDesktopPlayback(button); live = false; },
    preload: () => {},
    playOne: (sessionId, text) => { played.push(String(text)); return Promise.resolve(true); },
    reportVoice: () => {},
    appendMessage: () => {},
    logError: () => {},
    setTimeout: (fn) => { fn(); return 1; },
    isVoiceModeActive: () => false,
  };
  ttsPlayback.playFixedSentenceList(deps, 1, {}, ['Say "hi.', 'Bye.']);
  await flush();
  await flush();
  assert.deepEqual(played, ['Say "hi.', 'Bye.'], 'fixed list must speak exact click strings: ' + JSON.stringify(played));
}

async function checkHistorical() {
  // A settled message completes while the tracker generates elsewhere:
  // progress is per-message sequence state, not global.
  const tracker = conversationState.createChatRequestTracker();
  tracker.begin(); // another message streaming elsewhere
  assert.equal(tracker.isGenerating(), true, 'precondition: tracker generating elsewhere');
  const d = desktopDrive(
    [{ text: 'Older answer here. Done.', generating: false }],
    { settled: true, initialRaw: 'Older answer here. Done.' }
  );
  await d.run();
  assert.deepEqual(d.state.played, ['Older answer here.', 'Done.'], 'historical must not stall on global generation');
  assert.equal(d.state.completed, 1, 'historical must complete');
  tracker.finish(tracker.seq());
}

async function checkStop() {
  // A user stop appends [Stopped] to the rendered bubble; the published
  // original never carries it, so it is never spoken.
  const d = desktopDrive([{ text: 'Answer here.', visible: 'Answer here. [Stopped]', generating: false }]);
  await d.run();
  assert.deepEqual(d.state.played, ['Answer here.'], 'stop suffix must not be spoken: ' + JSON.stringify(d.state.played));
}

async function checkPollFallback() {
  // A source without subscribe falls back to fast polling: 60 ms desktop,
  // 80 ms native. A subscribed source keeps only a 1 s backstop.
  const partial = 'Only sentence. Partial';
  const desktop = desktopDrive([], { initialRaw: partial, noSubscribe: true });
  await flush();
  for (let i = 0; i < 3; i++) {
    desktop.state.timers.splice(0).forEach((fn) => fn());
    await flush();
  }
  assert.deepEqual(desktop.state.played, ['Only sentence.'], 'desktop speaks the finished sentence');
  assert(desktop.state.delays.length > 0, 'desktop polls while generating');
  assert(desktop.state.delays.every((ms) => ms === 60), 'desktop polls at 60 ms: ' + JSON.stringify(desktop.state.delays));

  const native = nativeDrive([], { initialRaw: partial, noSubscribe: true });
  for (let i = 0; i < 3; i++) await flush();
  assert(native.state.delays.length > 0, 'native polls while generating');
  assert(native.state.delays.every((ms) => ms === 80), 'native polls at 80 ms: ' + JSON.stringify(native.state.delays));

  const subscribed = desktopDrive([], { initialRaw: partial });
  await flush();
  subscribed.state.timers.splice(0).forEach((fn) => fn());
  await flush();
  assert(subscribed.state.delays.length > 0 && subscribed.state.delays.every((ms) => ms === 1000),
    'a subscribed desktop queue keeps a 1 s backstop: ' + JSON.stringify(subscribed.state.delays));
}

async function checkNativeEarlyExit() {
  // No native bridge: hand off to the desktop path without touching the
  // message. Same button while playing: stop, without starting a new session.
  for (const mode of ['no-bridge', 'toggle']) {
    const lifecycle = makeOwner();
    const button = {};
    const calls = [];
    if (mode === 'toggle') lifecycle.beginNativePlayback(button, () => { calls.push('native-stop'); });
    const generation = lifecycle.currentNativeGeneration();
    ttsPlayback.playNativeVoiceModeTts({
      voiceLifecycle: lifecycle,
      getNativeBridge: () => (mode === 'no-bridge' ? null : {}),
      fallbackPlay: (b, options) => { calls.push(['fallback', b === button, options.sentences]); },
      stopAll: () => { calls.push('stopAll'); lifecycle.stopAllPlayback(); },
      initMessageContext: () => { calls.push('context'); },
      nativeStop: () => { calls.push('nativeStop'); return Promise.resolve(); },
      stopDesktop: () => { calls.push('stopDesktop'); },
    }, button, { sentences: ['One.'] });
    await flush();
    if (mode === 'no-bridge') {
      assert.deepEqual(calls, [['fallback', true, ['One.']]], 'missing bridge falls back with the same request only');
    } else {
      assert.deepEqual(calls, ['stopAll', 'native-stop'], 'toggle stops the current playback only');
      assert.equal(lifecycle.isCurrentButton(button), false, 'toggle leaves nothing playing');
    }
    assert.equal(lifecycle.currentNativeGeneration(), generation, mode + ' starts no native session');
  }
}

async function checkIncremental() {
  // Sentence discovery scans only unconsumed text: a long streamed reply
  // costs split work linear in its length, and still speaks every sentence
  // once in order on both queues.
  const sentences = Array.from({ length: 200 }, (_, i) => 'Sentence number ' + i + ' is here.');
  const steps = sentences.map((_, i) => ({ text: sentences.slice(0, i + 1).join(' '), generating: i < sentences.length - 1 }));
  const finalLength = steps[steps.length - 1].text.length;
  // Speakable projection (think-strip plus sanitizer) runs once per
  // published text, however many times the queue, its pump, and the
  // observer backstop read it.
  const publishedChars = steps.reduce((n, step) => n + step.text.length, 0);
  for (const [name, drive] of [['desktop', desktopDrive], ['native', nativeDrive]]) {
    let scanned = 0;
    let sanitizedChars = 0;
    let sanitizeCalls = 0;
    let getTextCalls = 0;
    const split = (text) => { scanned += text.length; return voiceText.splitSentences(text); };
    const sanitize = (text) => { sanitizeCalls++; sanitizedChars += String(text).length; return voiceText.sanitizeForTTS(text); };
    const d = drive(steps, { split, sanitize, onGetText: () => { getTextCalls++; } });
    await d.run();
    const spoken = name === 'desktop' ? d.state.played : d.posts.map((p) => p.text);
    assert(spoken.length > 0, name + ' speaks');
    const spokenText = spoken.join(' ');
    const spokenCount = spokenText.split('. ').length;
    assert.equal(spokenText, sentences.slice(0, spokenCount).join(' '), name + ' speaks each sentence once in order');
    if (name === 'desktop') assert.equal(spokenCount, sentences.length, 'desktop speaks the whole reply');
    assert(scanned <= 20 * finalLength, name + ' split scanned ' + scanned + ' chars for a ' + finalLength + '-char reply');
    assert(getTextCalls > steps.length, name + ' reads text more often than it is published (' + getTextCalls + ' reads)');
    assert(
      sanitizeCalls <= steps.length + 1 && sanitizedChars <= publishedChars,
      name + ' projected ' + sanitizeCalls + ' times / ' + sanitizedChars + ' chars for ' + steps.length
        + ' publishes / ' + publishedChars + ' chars (' + getTextCalls + ' reads)'
    );
  }

  // While generating with nothing new to speak, the idle desktop queue
  // relies on source notifications; its timer is only a slow backstop.
  const idle = desktopDrive([{ text: 'Only sentence.', generating: true }]);
  await flush();
  idle.state.raw = 'Only sentence.';
  await flush();
  for (let i = 0; i < 3; i++) {
    idle.state.timers.splice(0).forEach((fn) => fn());
    await flush();
  }
  assert(idle.state.delays.length > 0, 'idle generating queue keeps a backstop timer');
  assert(idle.state.delays.every((ms) => ms >= 1000), 'idle backstop polls at most once a second: ' + JSON.stringify(idle.state.delays));

  const native = nativeDrive([{ text: 'Only sentence.', generating: true }]);
  for (let i = 0; i < 3; i++) await flush();
  assert(native.state.delays.length > 0, 'generating native queue keeps a backstop timer');
  assert(native.state.delays.every((ms) => ms >= 1000), 'native backstop polls at most once a second: ' + JSON.stringify(native.state.delays));
}

const checks = {
  parity: checkParity,
  thinking: checkThinking,
  hold: checkHold,
  fixed: checkFixed,
  historical: checkHistorical,
  stop: checkStop,
  incremental: checkIncremental,
  'poll-fallback': checkPollFallback,
  'native-early-exit': checkNativeEarlyExit,
};
const check = checks[scenario];
assert(check, 'unknown scenario: ' + scenario);
check().then(
  () => { console.log('playback source queue: ' + scenario + ' ok'); done(); },
  (error) => { console.error(error); process.exitCode = 1; }
);
