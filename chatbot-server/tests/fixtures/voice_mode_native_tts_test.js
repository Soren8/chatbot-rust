'use strict';
// Android native voice TTS on the REAL owned queue (static/tts-playback.js)
// with the real voice lifecycle and per-message playback source. Token
// transport, the NativeVoiceTts bridge and sleeps are leaf fakes.
// usage: node voice_mode_native_tts_test.js <static dir>
const assert = require('node:assert/strict');
const path = require('node:path');

const dir = path.resolve(process.argv[2] || '');
const ttsPlayback = require(path.join(dir, 'tts-playback.js'));
const lifecycleMod = require(path.join(dir, 'voice-lifecycle.js'));
const playbackSource = require(path.join(dir, 'playback-source.js'));
const sessionClient = require(path.join(dir, 'session-client.js')).createSessionClient({
  getLoggedIn: () => true, getCsrfToken: () => 't', setCsrfToken() {}, redirectHome() {},
});
assert.equal(typeof ttsPlayback.playNativeVoiceModeTts, 'function', 'tts-playback.js must export playNativeVoiceModeTts');

async function flush() {
  for (let i = 0; i < 6; i++) await new Promise(resolve => setImmediate(resolve));
}

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

function tokenResponse(state, token, viaHeader) {
  return {
    headers: { get: name => (viaHeader && name === 'X-TTS-Token' ? token : null) },
    body: { cancel: async () => { state.bodyCancels++; } },
    json: async () => { state.jsonReads++; return { token }; },
  };
}

function play(opts) {
  opts = opts || {};
  const button = { id: 'play' };
  const state = {
    posts: [], enqueued: [], cancelled: [], beginSessions: 0, listener: null, finished: 0,
    resets: [], clears: 0, sleeps: [], messages: [], nativeStops: 0, jsonReads: 0, bodyCancels: 0,
    endMarkers: 0, pauses: 0, resumes: 0, nativePaused: false, reports: [],
  };
  let bridge = null;
  const lifecycle = lifecycleMod.createVoiceLifecycle({
    now: () => Date.now(), createAudio: () => null, isVoiceModeActive: () => !!opts.voiceMode,
    stopNativePlayback: () => { bridge.stop(); },
    pauseNativePlayback: () => (typeof bridge.pause === 'function' ? bridge.pause() : null),
    resumeNativePlayback: () => bridge.resume(),
  });
  const source = playbackSource.createMessageSource({
    sanitize: text => text, isTrackerGenerating: () => false, isTrackerLive: () => true, boundSeq: null,
  });
  source.publish({ original: (opts.sentences || ['One.']).join(' '), fallbackVisible: '' });
  source.finish();
  // Fake follows the plugin contract: pause/resume report whether they acted,
  // stop and a new session clear the pause.
  bridge = {
    beginSession: async () => {
      state.beginSessions++;
      state.nativePaused = false;
      return { generation: state.beginSessions, maxQueuedClips: 4 };
    },
    addListener: async (name, listener) => { state.listener = listener; return { remove() {} }; },
    enqueue: async url => { state.enqueued.push(url.split('/').pop()); },
    markEndOfQueue: async () => { state.endMarkers++; },
    stop: async () => { state.nativeStops++; state.nativePaused = false; },
  };
  if (!opts.oldApk) {
    bridge.pause = async () => {
      state.pauses++;
      const paused = state.beginSessions > 0 && state.enqueued.length > 0;
      if (paused) state.nativePaused = true;
      return { paused };
    };
    bridge.resume = async () => {
      state.resumes++;
      const resumed = state.nativePaused;
      state.nativePaused = false;
      return { resumed };
    };
  }
  let sessionPromise = null;
  const deps = {
    voiceLifecycle: lifecycle,
    split: text => [{ text }],
    terminator: () => true,
    sanitize: text => text,
    source,
    observeChanges: () => null,
    fetchVoiceRetry(url, options) {
      const post = deferred();
      post.options = options;
      post.text = JSON.parse(options.body).text;
      state.posts.push(post);
      if (opts.respond) opts.respond(post, state.posts.length - 1, state);
      return post.promise;
    },
    withCsrf: headers => headers,
    sleepMs: ms => { state.sleeps.push(ms); return Promise.resolve(); },
    isRetryableVoiceStatus: status => sessionClient.isRetryableVoiceStatus(status),
    getNativeBridge: () => bridge,
    streamUrl: token => 'https://chat/tts_stream/' + token,
    cancelToken: token => { state.cancelled.push(token); },
    stopDesktop: () => lifecycle.stopDesktopPlayback(),
    stopAll: stopOpts => lifecycle.stopAllPlayback(stopOpts),
    abortStt() {},
    vadReset() {},
    resetPlayButton: btn => { state.resets.push(btn); },
    clearMessageUi: () => { state.clears++; },
    syncSendButton() {},
    setButtonPlaying() {},
    notifyStarted: () => lifecycle.notePlaybackStarted(),
    notifyEnded: () => lifecycle.notePlaybackEnded(),
    reportVoice(kind, msg) { state.reports.push(kind + ':' + msg); },
    appendMessage: text => { state.messages.push(text); },
    logError() {},
    setTimeout: () => 0,
    clearTimeout() {},
    isVoiceModeActive: () => !!opts.voiceMode,
    getSessionPromise: () => sessionPromise,
    setSessionPromise: promise => { sessionPromise = promise; },
    setSessionListener() {},
    nativeStop: opts.nativeStop || (() => bridge.stop()),
    invalidateNative() { lifecycle.invalidateNativeSession(); sessionPromise = null; },
    finishNative(generation, btn) { if (lifecycle.finishNativePlayback(generation, btn)) state.finished++; },
    fallbackPlay() { throw new Error('native bridge present: no fallback'); },
    createAbortController: () => new AbortController(),
  };
  ttsPlayback.playNativeVoiceModeTts(deps, button, { sentences: opts.sentences || ['One.'] });
  return { state, lifecycle, button,
    emit(event) { state.listener(Object.assign({ generation: 1 }, event)); } };
}

const sessionExpired = () => new Error('Session expired');
// The shipped voice HTTP layer (activity-sync createVoiceHttp) throws the
// response body as the message with the numeric status on `status`.
const httpError = status => Object.assign(new Error('{"error":"tts failed"}'), { status });

const cases = [
  ['a play stopped while the previous native worker stops never opens a session', async () => {
    const previousStop = deferred();
    const p = play({ nativeStop: () => previousStop.promise });
    await flush();
    p.lifecycle.stopAllPlayback();
    previousStop.resolve();
    await flush();
    assert.equal(p.state.beginSessions, 0, 'a stale startup must not begin a native session');
    assert.deepEqual(p.state.enqueued, []);
  }],
  ['stop aborts the in-flight token request', async () => {
    const p = play();
    await flush();
    assert.equal(p.state.posts.length, 1);
    const signal = p.state.posts[0].options.signal;
    assert.equal(signal.aborted, false);
    p.lifecycle.stopAllPlayback();
    assert.equal(signal.aborted, true, 'the token request is cancelled, not leaked');
  }],
  ['a header token arriving after stop is released without reading the body', async () => {
    const p = play();
    await flush();
    p.lifecycle.stopAllPlayback();
    p.state.posts[0].resolve(tokenResponse(p.state, 'late-token', true));
    await flush();
    assert.deepEqual(p.state.cancelled, ['late-token']);
    assert.equal(p.state.jsonReads, 0, 'release must not depend on parsing an aborted body');
    assert.deepEqual(p.state.enqueued, []);
  }],
  ['token requests back off and retry network errors and 5xx', async () => {
    const p = play({ respond(post, n, state) {
      if (n === 0) post.reject(new Error('network down'));
      else if (n === 1) post.reject(httpError(503));
      else post.resolve(tokenResponse(state, 'tok', false));
    } });
    await flush();
    assert.equal(p.state.posts.length, 3);
    assert.deepEqual(p.state.sleeps, [400, 800], 'each retry waits out a growing backoff');
    assert.deepEqual(p.state.enqueued, ['tok'], 'the retried sentence plays instead of being skipped');
    assert.deepEqual(p.state.messages, []);
  }],
  ['token retries stop at the bound and on 401 or a client error', async () => {
    const dead = play({ respond(post) { post.reject(new Error('network down')); } });
    await flush();
    assert.equal(dead.state.posts.length, 1 + ttsPlayback.MAX_TTS_SENTENCE_RETRIES, 'retries are bounded');
    assert.deepEqual(dead.state.messages, ['Voice output failed. Try again.']);

    const expired = play({ respond(post) { post.reject(sessionExpired()); } });
    await flush();
    assert.equal(expired.state.posts.length, 1, 'a 401 redirect is not retried');
    assert.deepEqual(expired.state.sleeps, []);

    for (const status of [400, 401, 403, 404]) {
      const rejected = play({ respond(post) { post.reject(httpError(status)); } });
      await flush();
      assert.equal(rejected.state.posts.length, 1, status + ' is not retried');
      assert.deepEqual(rejected.state.sleeps, [], status + ' waits out no backoff');
      assert.deepEqual(rejected.state.messages, ['Voice output failed. Try again.']);
      assert(rejected.state.reports.some(r => r.startsWith('VOICE-ERROR:TTS sentence failed (native): request status=' + status + ' ')),
        'the failure report names the HTTP status: ' + JSON.stringify(rejected.state.reports));
    }
  }],
  ['an expired token renews once; a second expiry fails visibly', async () => {
    const p = play({ respond(post, n, state) { post.resolve(tokenResponse(state, 'tok' + n, false)); } });
    await flush();
    assert.deepEqual(p.state.enqueued, ['tok0']);
    p.emit({ type: 'clipConsumed', url: 'https://chat/tts_stream/tok0', outcome: 'expired' });
    await flush();
    assert.equal(p.state.posts.length, 2, 'one renewal request');
    assert.equal(p.state.posts[1].options.headers['Idempotency-Key'], p.state.posts[0].options.headers['Idempotency-Key'],
      'renewal reuses the sentence operation ID');
    assert.deepEqual(p.state.enqueued, ['tok0', 'tok1']);
    p.emit({ type: 'clipConsumed', generation: 2, url: 'https://chat/tts_stream/tok1', outcome: 'expired' });
    await flush();
    assert.equal(p.state.posts.length, 2, 'no second renewal');
    assert.deepEqual(p.state.messages, ['Voice output failed. Try again.']);
  }],
  ['an ended event before playback starts is ignored', async () => {
    const p = play({ respond(post, n, state) { post.resolve(tokenResponse(state, 'tok', false)); } });
    await flush();
    p.emit({ type: 'ended' });
    assert.equal(p.state.finished, 0, 'a stale ended event must not finish the new playback');
    assert.equal(p.lifecycle.isCurrentButton(p.button), true);
    p.emit({ type: 'started' });
    p.emit({ type: 'ended' });
    assert.equal(p.state.finished, 1);
  }],
  ['a manual stop resets the play button and stops the native player', async () => {
    const p = play({ respond(post, n, state) { post.resolve(tokenResponse(state, 'tok', false)); } });
    await flush();
    const stopsBefore = p.state.nativeStops;
    p.lifecycle.stopAllPlayback();
    await flush();
    assert(p.state.resets.includes(p.button), 'the stopped button must not stay in the playing state');
    assert(p.state.clears >= 1);
    assert(p.state.nativeStops > stopsBefore);
    assert.equal(p.lifecycle.isTtsActive(), false);
  }],
  ['the shared GUI stop halts both the native player and desktop audio', async () => {
    let nativeStops = 0;
    const lifecycle = lifecycleMod.createVoiceLifecycle({
      now: () => Date.now(), createAudio: () => null, isVoiceModeActive: () => true,
      stopNativePlayback: () => { nativeStops++; },
    });
    const desktopSession = lifecycle.beginDesktopPlayback({ id: 'desktop' });
    assert.equal(lifecycle.isLiveDesktop(desktopSession), true);
    lifecycle.stopAllPlayback();
    assert.equal(nativeStops, 1, 'the native AudioTrack is stopped');
    assert.equal(lifecycle.isLiveDesktop(desktopSession), false, 'desktop playback is stopped');
    assert.equal(lifecycle.isTtsActive(), false);
  }],
  ['barge-in pauses the native session; later sentences still queue; resume plays on', async () => {
    const p = play({ voiceMode: true, sentences: ['One.', 'Two.', 'Three.'],
      respond(post, n, state) { if (n === 0) post.resolve(tokenResponse(state, 'tok' + n, false)); } });
    await flush();
    p.emit({ type: 'started' });
    const stopsBefore = p.state.nativeStops;
    assert.equal(p.lifecycle.pauseForBargeIn(), true);
    await flush();
    assert.equal(p.state.pauses, 1);
    assert.equal(p.state.nativePaused, true, 'the native player is paused, not stopped');
    assert.equal(p.state.nativeStops, stopsBefore);
    assert.deepEqual(p.state.posts.map(post => post.text), ['One.', 'Two. Three.']);
    p.state.posts[1].resolve(tokenResponse(p.state, 'tok1', false));
    await flush();
    assert.deepEqual(p.state.enqueued, ['tok0', 'tok1'], 'clips keep queueing during the pause');
    assert.equal(p.lifecycle.isCurrentButton(p.button), true, 'the play button stays live');
    assert(!p.state.resets.includes(p.button));
    p.lifecycle.resumeAfterBargeIn();
    await flush();
    assert.equal(p.state.resumes, 1);
    assert.equal(p.state.nativePaused, false);
    p.emit({ type: 'ended' });
    assert.equal(p.state.finished, 1, 'the resumed reply ends normally');
    assert.equal(p.lifecycle.isTtsActive(), false);
  }],
  ['a stop while paused stops the native player and resets the button', async () => {
    const p = play({ voiceMode: true, respond(post, n, state) { post.resolve(tokenResponse(state, 'tok', false)); } });
    await flush();
    p.lifecycle.pauseForBargeIn();
    await flush();
    p.lifecycle.stopAllPlayback({ preserveListen: true });
    await flush();
    assert(p.state.nativeStops >= 1);
    assert.equal(p.state.nativePaused, false, 'no paused session is left behind');
    assert(p.state.resets.includes(p.button));
    assert.equal(p.lifecycle.isTtsActive(), false);
    p.lifecycle.resumeAfterBargeIn();
    await flush();
    assert.equal(p.state.resumes, 0);
  }],
  ['an old APK without pause keeps the full stop', async () => {
    const p = play({ voiceMode: true, oldApk: true,
      respond(post, n, state) { post.resolve(tokenResponse(state, 'tok', false)); } });
    await flush();
    assert.equal(p.lifecycle.pauseForBargeIn(), false, 'the caller falls back to the stop');
    assert.equal(p.lifecycle.isPausedForBargeIn(), false);
  }],
  ['a token renewal during the pause keeps the replacement session paused', async () => {
    const p = play({ voiceMode: true, respond(post, n, state) { post.resolve(tokenResponse(state, 'tok' + n, false)); } });
    await flush();
    p.lifecycle.pauseForBargeIn();
    await flush();
    assert.equal(p.state.nativePaused, true);
    p.emit({ type: 'clipConsumed', url: 'https://chat/tts_stream/tok0', outcome: 'expired' });
    await flush();
    assert.equal(p.state.beginSessions, 2, 'the renewal opens a new native session');
    assert.deepEqual(p.state.enqueued, ['tok0', 'tok1']);
    assert.equal(p.state.nativePaused, true, 'the replayed clip waits for resume');
    p.lifecycle.resumeAfterBargeIn();
    await flush();
    assert.equal(p.state.nativePaused, false);
  }],
  ['native playback works outside voice mode', async () => {
    const p = play({ voiceMode: false, sentences: ['One.', 'Two.'],
      respond(post, n, state) { post.resolve(tokenResponse(state, 'tok' + n, false)); } });
    await flush();
    assert.deepEqual(p.state.enqueued, ['tok0', 'tok1']);
    p.emit({ type: 'clipConsumed', url: 'https://chat/tts_stream/tok0', outcome: 'played' });
    p.emit({ type: 'clipConsumed', url: 'https://chat/tts_stream/tok1', outcome: 'played' });
    await flush();
    assert.equal(p.state.endMarkers, 1, 'the queue completes without voice mode');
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
    console.error('voice mode native TTS FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
    return;
  }
  console.error('voice mode native TTS: ' + cases.length + ' cases passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
