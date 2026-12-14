'use strict';
// Desktop voice TTS on the REAL owned clip pipeline and sentence queue
// (static/tts-playback.js) with the real voice lifecycle, voice-text and
// per-message playback source. The audio element, fetch, object URLs and
// timers are leaf fakes.
// usage: node voice_mode_desktop_tts_test.js <static dir>
const assert = require('node:assert/strict');
const path = require('node:path');

const dir = path.resolve(process.argv[2] || '');
const ttsPlayback = require(path.join(dir, 'tts-playback.js'));
const lifecycleMod = require(path.join(dir, 'voice-lifecycle.js'));
const playbackSource = require(path.join(dir, 'playback-source.js'));
const voiceText = require(path.join(dir, 'voice-text.js'));
assert.equal(typeof ttsPlayback.createDesktopClipPipeline, 'function', 'tts-playback.js must export createDesktopClipPipeline');
assert.equal(typeof ttsPlayback.playMessageBodyTts, 'function', 'tts-playback.js must export playMessageBodyTts');

async function flush() {
  for (let i = 0; i < 6; i++) await new Promise(resolve => setImmediate(resolve));
}

function clipRig(opts) {
  opts = opts || {};
  const s = { fetches: [], urls: [], revoked: [], logs: [], timers: [], plays: 0 };
  const audio = {
    src: '', onended: null, onerror: null, error: null, paused: true,
    play() { s.plays++; audio.paused = false; return opts.play ? opts.play(s.plays) : Promise.resolve(); },
    pause() { audio.paused = true; }, removeAttribute() {},
  };
  const lifecycle = lifecycleMod.createVoiceLifecycle({
    now: () => Date.now(), createAudio: () => audio, isVoiceModeActive: () => !!opts.voiceMode,
    revokeUrl: url => { s.revoked.push(url); },
  });
  const pipeline = ttsPlayback.createDesktopClipPipeline({
    isLive: id => lifecycle.isLiveDesktop(id),
    sanitize: text => voiceText.sanitizeForTTS(text),
    hasPreload: key => lifecycle.hasPreload(key),
    getPreload: key => lifecycle.getPreload(key),
    setPreload: (key, promise) => lifecycle.setPreload(key, promise),
    deletePreload: key => lifecycle.deletePreload(key),
    getAbortSignal: () => lifecycle.getDesktopAbortSignal(),
    fetchVoiceRetry(url, options, attempts) {
      s.fetches.push({ url, attempts, text: options.body ? JSON.parse(options.body).text : null });
      if (opts.fetch) return opts.fetch(url);
      if (url === '/tts') {
        const text = JSON.parse(options.body).text;
        return Promise.resolve({ json: async () => ({ token: 'tok-' + text }) });
      }
      return Promise.resolve({ blob: async () => ({ clipOf: url }) });
    },
    withCsrf: headers => headers,
    getAudio: () => lifecycle.getDesktopAudio(),
    createObjectUrl(blob) {
      const url = 'blob:' + (s.urls.length + 1);
      s.urls.push({ url, blob });
      return url;
    },
    revokeObjectUrl: url => { s.revoked.push(url); },
    adoptBlobUrl: url => lifecycle.adoptBlobUrl(url),
    releaseBlobUrl: url => lifecycle.releaseBlobUrlIfCurrent(url),
    isVoiceModeActive: () => !!opts.voiceMode,
    noteClipStarted() {}, noteClipFinished() {}, notifyStarted() {}, notifyEnded() {},
    logError: (...args) => { s.logs.push(args); },
    setTimeout(fn, ms) { s.timers.push({ fn, ms }); return s.timers.length; },
    clearTimeout() {},
    registerClipCanceller: entry => lifecycle.registerDesktopClipCanceller(entry),
    unregisterClipCanceller: entry => lifecycle.unregisterDesktopClipCanceller(entry),
    deferWhilePaused: start => lifecycle.deferWhilePaused(start),
  });
  const sessionId = lifecycle.beginDesktopPlayback({ id: 'play' });
  return { s, audio, lifecycle, pipeline, sessionId,
    runTimers() { const pending = s.timers.splice(0); pending.forEach(t => t.fn()); return pending; } };
}

function mediaError(audio, code) {
  audio.error = { code, message: 'MEDIA_ERR ' + code };
  audio.onerror();
}

function queueRig(opts) {
  opts = opts || {};
  const s = { played: [], timers: [], messages: [], completed: 0, outcomes: (opts.outcomes || []).slice() };
  let generating = !!opts.generating;
  const lifecycle = lifecycleMod.createVoiceLifecycle({
    now: () => Date.now(), createAudio: () => null, isVoiceModeActive: () => !!opts.voiceMode,
  });
  const source = opts.source || playbackSource.createMessageSource({
    sanitize: text => voiceText.sanitizeForTTS(text),
    isTrackerGenerating: () => generating, isTrackerLive: () => true, boundSeq: 1,
  });
  if (!opts.source) {
    source.publish({ original: opts.text || '', fallbackVisible: '' });
    if (!generating) source.finish();
  }
  const sessionId = lifecycle.beginDesktopPlayback({ id: 'play' });
  const deps = {
    isLive: id => lifecycle.isLiveDesktop(id),
    onComplete: button => { s.completed++; lifecycle.completeDesktopPlayback(button); },
    source,
    split: text => voiceText.splitSentences(text),
    terminator: text => voiceText.sentenceEndsWithTerminator(text),
    preload: opts.preload || (() => {}),
    playOne(id, text) {
      s.played.push(text);
      if (opts.playOne) return opts.playOne(id, text);
      const outcome = s.outcomes.length ? s.outcomes.shift() : true;
      return Promise.resolve(outcome);
    },
    reportVoice() {},
    appendMessage: text => { s.messages.push(text); },
    logError() {},
    setTimeout(fn, ms) { s.timers.push({ fn, ms }); return s.timers.length; },
    clearTimeout() {},
    isVoiceModeActive: () => !!opts.voiceMode,
    observeChanges: () => null,
  };
  ttsPlayback.playMessageBodyTts(deps, sessionId, { id: 'play' });
  return { s, lifecycle, source,
    publish(text) { source.publish({ original: text, fallbackVisible: '' }); },
    finish() { generating = false; source.finish(); },
    runTimers(filter) {
      const pending = s.timers.filter(t => !filter || filter(t));
      s.timers = s.timers.filter(t => !pending.includes(t));
      pending.forEach(t => t.fn());
      return pending;
    } };
}

const cases = [
  ['barge-in pause silences the clip and holds the next one until resume', async () => {
    const r = clipRig({ voiceMode: true });
    const first = r.pipeline.playOne(r.sessionId, 'Hello there.');
    await flush();
    assert.equal(r.s.plays, 1);
    assert.equal(r.lifecycle.pauseForBargeIn(), true);
    assert.equal(r.audio.paused, true, 'the playing clip is silenced');
    r.lifecycle.resumeAfterBargeIn();
    assert.equal(r.s.plays, 2, 'resume plays the same clip on');
    assert.equal(r.s.urls.length, 1, 'no refetch or new URL for the paused clip');
    r.audio.paused = true;
    r.audio.onended();
    assert.equal(await first, true);
    r.lifecycle.pauseForBargeIn();
    const second = r.pipeline.playOne(r.sessionId, 'Second one.');
    await flush();
    assert.deepEqual(r.s.fetches.map(f => f.url).slice(-2), ['/tts', '/tts_stream/tok-Second%20one.'],
      'the next clip is still fetched during the pause');
    assert.equal(r.s.plays, 2, 'a fetched clip does not start while paused');
    assert.equal(r.s.urls.length, 1);
    r.lifecycle.resumeAfterBargeIn();
    assert.equal(r.s.plays, 3, 'the held clip starts on resume, once');
    assert.equal(r.audio.src, r.s.urls[1].url);
    r.audio.onended();
    assert.equal(await second, true);

    const stopped = clipRig({ voiceMode: true });
    stopped.lifecycle.pauseForBargeIn();
    const held = stopped.pipeline.playOne(stopped.sessionId, 'Never heard.');
    await flush();
    stopped.lifecycle.stopAllPlayback();
    assert.equal(await held, false, 'a stop settles the held clip');
    stopped.lifecycle.resumeAfterBargeIn();
    assert.equal(stopped.s.plays, 0, 'the held clip never plays');
  }],
  ['a dropped clip retries the same token after a backoff with a fresh object URL', async () => {
    const r = clipRig();
    const done = r.pipeline.playOne(r.sessionId, 'Hello there.');
    await flush();
    assert.equal(r.s.urls.length, 1);
    const firstUrl = r.s.urls[0].url;
    mediaError(r.audio, 2);
    assert(r.s.logs.some(args => args[0] === 'TTS clip media error:' && args[1] === 2),
      'the MediaError code is logged: ' + JSON.stringify(r.s.logs));
    assert.deepEqual(r.s.timers.map(t => t.ms), [ttsPlayback.TTS_CLIP_RETRY_BACKOFF_MS]);
    r.runTimers();
    assert.equal(r.s.urls.length, 2);
    assert.notEqual(r.s.urls[1].url, firstUrl, 'a retry never replays a possibly revoked URL');
    assert.equal(r.s.urls[1].blob, r.s.urls[0].blob, 'the retry mints its URL from the retained blob');
    assert(r.s.revoked.includes(firstUrl));
    assert.equal(r.audio.src, r.s.urls[1].url);
    r.audio.onended();
    assert.equal(await done, true);
    assert.deepEqual(r.s.fetches.map(f => f.url), ['/tts', '/tts_stream/tok-Hello%20there.'],
      'the retry replays the downloaded clip without a new token');
  }],
  ['clip attempts are bounded', async () => {
    const r = clipRig();
    const done = r.pipeline.playOne(r.sessionId, 'Hello there.');
    await flush();
    mediaError(r.audio, 2);
    r.runTimers();
    mediaError(r.audio, 2);
    assert.equal(await done, false);
    assert.equal(r.s.urls.length, ttsPlayback.MAX_TTS_CLIP_ATTEMPTS);
    assert.deepEqual(r.s.timers, []);
  }],
  ['an autoplay-blocked play() fails the clip without retrying', async () => {
    const blocked = new Error('blocked');
    blocked.name = 'NotAllowedError';
    const r = clipRig({ play: () => Promise.reject(blocked) });
    const done = r.pipeline.playOne(r.sessionId, 'Hello there.');
    assert.equal(await done, ttsPlayback.TTS_PLAY_PERMANENT_FAILURE, 'an autoplay block is a permanent failure');
    assert.equal(r.s.urls.length, 1);
    assert.deepEqual(r.s.timers, []);
  }],
  ['permanent clip failures end voice-mode playback at once; transient ones keep retrying', async () => {
    const httpError = status => Object.assign(new Error('{"error":"tts"}'), { status });
    const blocked = new Error('blocked');
    blocked.name = 'NotAllowedError';
    const kinds = {
      'HTTP 403': { fetch: () => Promise.reject(httpError(403)) },
      'HTTP 400': { fetch: () => Promise.reject(httpError(400)) },
      'autoplay block': { play: () => Promise.reject(blocked) },
      'undecodable clip': { decodeError: true },
    };
    for (const [kind, clipOpts] of Object.entries(kinds)) {
      const clip = clipRig(Object.assign({ voiceMode: true }, clipOpts));
      const q = queueRig({ voiceMode: true, text: 'One here now.',
        playOne: (id, text) => clip.pipeline.playOne(clip.sessionId, text) });
      await flush();
      if (clipOpts.decodeError) {
        for (let n = 0; n < ttsPlayback.MAX_TTS_CLIP_ATTEMPTS; n++) {
          mediaError(clip.audio, 3);
          clip.runTimers();
          await flush();
        }
      }
      assert.deepEqual(q.s.timers, [], kind + ': no sentence retry is scheduled');
      assert.deepEqual(q.s.played, ['One here now.'], kind + ': the sentence is not requested again');
      assert.deepEqual(q.s.messages, ['Voice output failed. Try again.'], kind + ': the failure is shown');
      assert.equal(q.s.completed, 1, kind + ': playback ends');
    }

    for (const transient of [httpError(503), new TypeError('Failed to fetch')]) {
      const clip = clipRig({ voiceMode: true, fetch: () => Promise.reject(transient) });
      const q = queueRig({ voiceMode: true, text: 'One here now.',
        playOne: (id, text) => clip.pipeline.playOne(clip.sessionId, text) });
      await flush();
      for (let n = 0; n < ttsPlayback.MAX_TTS_SENTENCE_RETRIES + 2; n++) {
        assert.equal(q.s.timers.length, 1, transient.message + ': voice mode keeps retrying a transient failure');
        q.runTimers();
        await flush();
      }
      assert.deepEqual(q.s.messages, [], transient.message + ': nothing is shown while retrying');
      assert.equal(q.s.completed, 0);
    }
  }],
  ['other play() rejections are logged with their reason and retried', async () => {
    const unplayable = new Error('no supported source');
    unplayable.name = 'NotSupportedError';
    const r = clipRig({ play: n => (n === 1 ? Promise.reject(unplayable) : Promise.resolve()) });
    const done = r.pipeline.playOne(r.sessionId, 'Hello there.');
    await flush();
    assert(r.s.logs.some(args => args[0] === 'TTS audio.play() rejected:'
      && args[1] === 'NotSupportedError' && args[2] === 'no supported source'), JSON.stringify(r.s.logs));
    assert.equal(r.s.timers.length, 1);
    r.runTimers();
    await flush();
    r.audio.onended();
    assert.equal(await done, true);
  }],
  ['the playing clip is owned by the clip, not left in the preload cache', async () => {
    const r = clipRig();
    const done = r.pipeline.playOne(r.sessionId, 'Hello there.');
    await flush();
    assert.equal(r.lifecycle.snapshot().preloadSize, 0, 'a cache-miss fetch must not stay cached while playing');
    r.lifecycle.clearPreloads();
    mediaError(r.audio, 2);
    r.runTimers();
    assert.equal(r.s.urls.length, 2);
    assert(!r.s.revoked.includes(r.s.urls[1].url), 'the retry plays a live URL after preloads were cleared');
    assert.equal(r.audio.src, r.s.urls[1].url);
    r.audio.onended();
    assert.equal(await done, true);
  }],
  ['the next sentence downloads while the current one plays', async () => {
    const clip = clipRig();
    const q = queueRig({
      text: 'First one here. Second one here.',
      preload: (id, text) => clip.pipeline.preloadSentence(clip.sessionId, text),
      playOne: (id, text) => clip.pipeline.playOne(clip.sessionId, text),
    });
    await flush();
    assert.deepEqual(q.s.played, ['First one here.']);
    assert.deepEqual(clip.s.fetches.filter(f => f.url === '/tts').map(f => f.text),
      ['First one here.', 'Second one here.'], 'the second sentence is fetched before the first ends');
    clip.audio.onended();
    await flush();
    assert.deepEqual(q.s.played, ['First one here.', 'Second one here.']);
    assert.equal(clip.s.fetches.filter(f => f.url === '/tts').length, 2, 'the prefetched clip is used, not refetched');
  }],
  ['streamed sentences batch behind the playing clip, one fetch per batch', async () => {
    const clip = clipRig();
    const q = queueRig({
      text: 'One here. ', generating: true,
      preload: (id, text) => clip.pipeline.preloadSentence(clip.sessionId, text),
      playOne: (id, text) => clip.pipeline.playOne(clip.sessionId, text),
    });
    const ttsTexts = () => clip.s.fetches.filter(f => f.url === '/tts').map(f => f.text);
    await flush();
    assert.deepEqual(q.s.played, ['One here.'], 'the first sentence goes out alone at once');
    q.publish('One here. Two here. ');
    await flush();
    assert.deepEqual(ttsTexts(), ['One here.', 'Two here.'], 'the second request goes out as soon as it has text');
    q.publish('One here. Two here. Three here. Four here. Five here. ');
    await flush();
    assert.equal(ttsTexts().length, 2, 'nothing more is requested while one batch waits ahead of playback');
    clip.audio.onended();
    await flush();
    assert.deepEqual(q.s.played, ['One here.', 'Two here.']);
    assert.deepEqual(ttsTexts(), ['One here.', 'Two here.', 'Three here. Four here. Five here.'],
      'the next request takes every queued sentence');
    q.finish();
    clip.audio.onended();
    await flush();
    clip.audio.onended();
    await flush();
    assert.deepEqual(q.s.played, ttsTexts(), 'each batch is fetched once and played with the same text');
    assert.equal(q.s.completed, 1);
  }],
  ['a whole-message replay plays the recorded batches; a mismatch falls back', async () => {
    const full = 'A1 here. B2 here. C3 here. D4 here. E5 here. F6 here.';
    const ends = [];
    const first = queueRig({ text: 'A1 here. ', generating: true,
      playOne: () => new Promise(resolve => ends.push(resolve)) });
    await flush();
    first.publish('A1 here. B2 here. ');
    await flush();
    first.publish(full);
    first.finish();
    await flush();
    while (ends.length) { ends.shift()(true); await flush(); }
    assert.deepEqual(first.s.played, ['A1 here.', 'B2 here.', 'C3 here. D4 here. E5 here. F6 here.']);
    assert.equal(first.s.completed, 1);

    const replay = queueRig({ source: first.source });
    await flush();
    assert.deepEqual(replay.s.played, first.s.played, 'the replay requests the same texts as the streamed play');

    const fresh = queueRig({ text: full });
    await flush();
    assert.deepEqual(fresh.s.played, ['A1 here.', 'B2 here. C3 here. D4 here. E5 here. F6 here.'],
      'without a plan the second batch takes every queued sentence');

    first.source.publish({ original: 'A1 here. Changed text. C3 here.', fallbackVisible: '' });
    const changed = queueRig({ source: first.source });
    await flush();
    assert.deepEqual(changed.s.played, ['A1 here.', 'Changed text. C3 here.'], 'a stale plan falls back to normal batching');
  }],
  ['a failed sentence is requeued after its backoff, not re-posted on new text', async () => {
    const q = queueRig({ text: 'One here now. ', generating: true, outcomes: [false, true, true] });
    await flush();
    assert.deepEqual(q.s.played, ['One here now.']);
    assert.deepEqual(q.s.timers.map(t => t.ms), [400]);
    q.publish('One here now. Two here now.');
    await flush();
    assert.deepEqual(q.s.played, ['One here now.'], 'stream callbacks wait out the backoff');
    q.runTimers(t => t.ms === 400);
    await flush();
    assert.deepEqual(q.s.played, ['One here now.', 'One here now.', 'Two here now.']);
    assert.deepEqual(q.s.messages, []);
  }],
  ['voice mode keeps retrying a sentence while the session is live', async () => {
    const q = queueRig({ text: 'One here now. Two here now.', voiceMode: true,
      outcomes: [false, false, false, false, false, true, true] });
    for (let i = 0; i < 6; i++) {
      await flush();
      q.runTimers();
    }
    await flush();
    assert.deepEqual(q.s.played.slice(-2), ['One here now.', 'Two here now.']);
    assert.equal(q.s.played.length, 7);
    assert.deepEqual(q.s.messages, [], 'a network drop in voice mode never skips or fails the reply');
    assert.equal(q.s.completed, 1);

    const plain = queueRig({ text: 'One here now. Two here now.', outcomes: [false, false, false, false, true] });
    for (let i = 0; i < 6; i++) {
      await flush();
      plain.runTimers();
    }
    assert.deepEqual(plain.s.messages, ['Voice output failed. Try again.'], 'outside voice mode retries are bounded');
    assert(!plain.s.played.includes('Two here now.'));
  }],
  ['a markdown pair closing after its sentence was queued does not drop later sentences', async () => {
    const q = queueRig({ text: '**Key point. More detail.', generating: true });
    await flush();
    assert.deepEqual(q.s.played, ['**Key point.', 'More detail.']);
    q.publish('**Key point. More detail.** Last one.');
    q.finish();
    await flush();
    q.runTimers();
    await flush();
    assert.deepEqual(q.s.played, ['**Key point.', 'More detail.', 'Last one.']);
    assert.equal(q.s.completed, 1);
  }],
  ['streaming starts on the first finished sentence, including one ending a line', async () => {
    const q = queueRig({ text: 'First line done.\n\nSecond is still', generating: true });
    await flush();
    assert.deepEqual(q.s.played, ['First line done.'], 'the first sentence plays while generation continues');
    assert.equal(voiceText.sentenceEndsWithTerminator('Done here. \n'), true, 'trailing whitespace still ends a sentence');
    assert.deepEqual(voiceText.splitSentences(voiceText.sanitizeForTTS('Para one\n\nPara two')).map(x => x.text),
      ['Para one', 'Para two'], 'sanitizing keeps paragraph breaks as sentence boundaries');
    q.publish('First line done.\n\nSecond is still going.');
    q.finish();
    await flush();
    assert.deepEqual(q.s.played, ['First line done.', 'Second is still going.']);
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
    console.error('voice mode desktop TTS FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
    return;
  }
  console.error('voice mode desktop TTS: ' + cases.length + ' cases passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
