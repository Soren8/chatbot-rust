'use strict';
const done = require('./lib/settle_guard.js')('voice_lifecycle_test');
// Behavior contract for static/voice-lifecycle.js: SINGLE owned voice
// lifecycle for desktop + native TTS (currentAudio/Button, desktop session,
// sessionActive/playing, bargeFrames, cooldown, native-generation stale
// guards). Completion/stopping go through the owner; chat.js keeps only thin
// adapters. No queue algorithm here.
const assert = require('node:assert/strict');

const modPath = process.argv[2];
assert(modPath, 'usage: node voice_lifecycle_test.js <static/voice-lifecycle.js>');
const L = require(modPath);

assert.equal(L.TTS_LISTEN_COOLDOWN_MS, 400, 'cooldown stays 400 ms');

function harness(opts) {
  opts = opts || {};
  let now = opts.now != null ? opts.now : 10000;
  let voiceMode = !!opts.voiceMode;
  const calls = { resetButtons: [], clears: 0, syncs: 0, nativeStops: 0, revoked: [],
    nativePauses: 0, nativeResumes: 0, plays: 0 };
  const audio = {
    paused: false,
    src: '',
    dataset: {},
    onended: 'x', onerror: 'x', onloadeddata: 'x',
    pause() { this.paused = true; },
    play() { this.paused = false; calls.plays++; return Promise.resolve(); },
    removeAttribute() {},
  };
  const owner = L.createVoiceLifecycle({
    now: () => now,
    createAudio: () => audio,
    createAbortController: () => new AbortController(),
    revokeUrl: (url) => { calls.revoked.push(url); },
    resetPlayButton: (btn) => { calls.resetButtons.push(btn || null); },
    clearMessageUi: () => { calls.clears++; },
    syncSendButton: () => { calls.syncs++; },
    isVoiceModeActive: () => voiceMode,
    stopNativePlayback: () => { calls.nativeStops++; },
    pauseNativePlayback: opts.nativePause === undefined
      ? () => { calls.nativePauses++; return Promise.resolve({ paused: true }); }
      : (opts.nativePause && (() => { calls.nativePauses++; return opts.nativePause(); })),
    resumeNativePlayback: () => {
      calls.nativeResumes++;
      return opts.nativeResume ? opts.nativeResume() : Promise.resolve({ resumed: true });
    },
  });
  return {
    owner, calls, audio,
    setNow(v) { now = v; },
    setVoiceMode(v) { voiceMode = !!v; },
  };
}

// Stale desktop completion never touches the replacement playback.
{
  const h = harness({ voiceMode: true });
  const btnA = { id: 'A' };
  h.owner.stopDesktopPlayback();
  const sessA = h.owner.beginDesktopPlayback(btnA);
  assert.equal(h.owner.isLiveDesktop(sessA), true, 'new desktop play is live');
  assert.equal(h.owner.isTtsActive(), true, 'desktop session marks TTS active in voice mode');
  // Replacement play after a stop bumps the session.
  h.owner.stopDesktopPlayback();
  const btnB = { id: 'B' };
  const sessB = h.owner.beginDesktopPlayback(btnB);
  assert.notEqual(sessA, sessB, 'stop bumps the desktop session');
  assert.equal(h.owner.isLiveDesktop(sessA), false, 'stale session never validates');
  assert.equal(h.owner.isLiveDesktop(sessB), true, 'replacement stays live');
  assert.equal(h.owner.isCurrentButton(btnA), false, 'stale button is not current');
  assert.equal(h.owner.isCurrentButton(btnB), true, 'replacement button is current');
}

// Manual desktop stop ends the session and bumps so in-flight work goes stale.
{
  const h = harness({ voiceMode: true });
  const btn = { id: 'btn' };
  h.owner.stopDesktopPlayback();
  const sess = h.owner.beginDesktopPlayback(btn);
  assert.equal(h.owner.isTtsActive(), true);
  h.owner.stopDesktopPlayback();
  assert.equal(h.owner.isLiveDesktop(sess), false, 'stopped session is stale');
  assert.equal(h.owner.isTtsActive(), false, 'stop clears TTS active');
  assert.equal(h.owner.hasCurrentAudio(), false);
  assert.equal(h.calls.syncs >= 1, true, 'stop syncs the send button');
}

// Desktop complete arms the AEC cooldown only in voice mode.
{
  const voice = harness({ voiceMode: true, now: 5000 });
  voice.owner.stopDesktopPlayback();
  const sess = voice.owner.beginDesktopPlayback({ id: 'v' });
  assert.equal(voice.owner.isLiveDesktop(sess), true);
  voice.owner.completeDesktopPlayback(voice.owner.getCurrentButton());
  assert.equal(voice.owner.isTtsActive(), false, 'complete ends the session');
  assert.equal(voice.owner.isInCooldown(), true, 'voice-mode complete arms the listen cooldown');
  voice.setNow(5000 + 400 + 1);
  assert.equal(voice.owner.isInCooldown(), false, 'cooldown expires after 400 ms');

  const plain = harness({ voiceMode: false, now: 8000 });
  plain.owner.stopDesktopPlayback();
  plain.owner.beginDesktopPlayback({ id: 'p' });
  plain.owner.completeDesktopPlayback(plain.owner.getCurrentButton());
  assert.equal(plain.owner.isInCooldown(), false, 'plain click-to-play never arms the cooldown');
}

// stop-all without preserve arms; preserveListen clears for immediate barge-in.
{
  const h = harness({ voiceMode: true, now: 20000 });
  h.owner.stopDesktopPlayback();
  h.owner.beginDesktopPlayback({ id: 's' });
  h.owner.stopAllPlayback();
  assert.equal(h.owner.isTtsActive(), false);
  assert.equal(h.owner.isInCooldown(), true, 'manual stop arms the cooldown');

  h.setNow(21000);
  h.owner.stopDesktopPlayback();
  h.owner.beginDesktopPlayback({ id: 's2' });
  h.owner.stopAllPlayback({ preserveListen: true });
  assert.equal(h.owner.isInCooldown(), false, 'barge-in preserveListen clears the cooldown');
}

// Stale native finish stays silent; live finish ends and arms in voice mode.
{
  const h = harness({ voiceMode: true, now: 30000 });
  h.setVoiceMode(true);
  const btnA = { id: 'nA' };
  h.owner.invalidateNativeSession();
  const genA = h.owner.beginNativePlayback(btnA, () => {});
  assert.equal(h.owner.isLiveNativeGeneration(genA), true);
  assert.equal(h.owner.isTtsActive(), true, 'native begin marks TTS active');
  // Replacement invalidates the old generation.
  h.owner.invalidateNativeSession();
  const btnB = { id: 'nB' };
  const genB = h.owner.beginNativePlayback(btnB, () => {});
  assert.equal(h.owner.isLiveNativeGeneration(genA), false, 'old native generation is stale');
  const syncsBefore = h.calls.syncs;
  assert.equal(h.owner.finishNativePlayback(genA, btnA), false, 'stale finish reports not-live');
  assert.equal(h.owner.isLiveNativeGeneration(genB), true, 'stale finish never touches the replacement');
  assert.equal(h.owner.isCurrentButton(btnB), true);
  assert.equal(h.calls.syncs, syncsBefore, 'stale finish stays silent');
  assert.equal(h.owner.finishNativePlayback(genB, btnB), true, 'live finish reports live');
  assert.equal(h.owner.isTtsActive(), false, 'live finish ends the session');
  assert.equal(h.owner.isInCooldown(), true, 'voice-mode native finish arms the cooldown');
}

// Barge gate: about 100 ms of likely speech interrupts, once.
{
  const h = harness({ voiceMode: true });
  h.owner.stopDesktopPlayback();
  h.owner.beginDesktopPlayback({ id: 'b' });
  assert.equal(h.owner.noteFrameProcessed(0.6), false);
  assert.equal(h.owner.noteFrameProcessed(0.6), false, 'two frames must not barge in');
  assert.equal(h.owner.noteFrameProcessed(0.6), true, 'third likely-speech frame barges in');
  assert.equal(h.owner.noteFrameProcessed(0.6), false, 'counter resets after firing');
}

// Speech over TTS scores unevenly: a dip costs one frame, not the whole count.
{
  const h = harness({ voiceMode: true });
  h.owner.stopDesktopPlayback();
  h.owner.beginDesktopPlayback({ id: 'dip' });
  assert.equal(h.owner.noteFrameProcessed(0.7), false);
  assert.equal(h.owner.noteFrameProcessed(0.7), false);
  assert.equal(h.owner.noteFrameProcessed(0.3), false, 'a dip does not fire');
  assert.equal(h.owner.noteFrameProcessed(0.7), false);
  assert.equal(h.owner.noteFrameProcessed(0.7), true, 'speech resumes counting after a one-frame dip');
}

// Isolated blips separated by silence never add up.
{
  const h = harness({ voiceMode: true });
  h.owner.stopDesktopPlayback();
  h.owner.beginDesktopPlayback({ id: 'blip' });
  for (let i = 0; i < 20; i++) {
    assert.equal(h.owner.noteFrameProcessed(0.9), false, 'a lone frame must not barge in');
    assert.equal(h.owner.noteFrameProcessed(0.1), false);
    assert.equal(h.owner.noteFrameProcessed(0.1), false);
  }
  assert.equal(h.owner.noteFrameProcessed(0.5), false, 'the threshold itself is not speech');
}

// Idle frames never barge; silence drains the counter.
{
  const h = harness({ voiceMode: false });
  assert.equal(h.owner.noteFrameProcessed(0.99), false, 'idle TTS must not barge in');
  assert.deepEqual(h.owner.snapshot().bargeFrames, 0);
  h.setVoiceMode(true);
  h.owner.stopDesktopPlayback();
  h.owner.beginDesktopPlayback({ id: 'i' });
  h.owner.noteFrameProcessed(0.9);
  h.owner.noteFrameProcessed(0.9);
  h.owner.noteFrameProcessed(0.1);
  h.owner.noteFrameProcessed(0.1);
  assert.deepEqual(h.owner.snapshot().bargeFrames, 0, 'silence drains the gate');
}

// Desktop and native share one owner; independent owners share nothing.
{
  const h = harness({ voiceMode: true });
  h.owner.stopDesktopPlayback();
  const dsess = h.owner.beginDesktopPlayback({ id: 'd' });
  assert.equal(h.owner.isLiveDesktop(dsess), true);
  h.owner.invalidateNativeSession();
  const ngen = h.owner.beginNativePlayback({ id: 'n' }, () => {});
  assert.equal(h.owner.isLiveNativeGeneration(ngen), true, 'one owner drives both paths');
  assert.equal(h.owner.isTtsActive(), true);

  const a = harness({ voiceMode: true });
  const b = harness({ voiceMode: true });
  a.owner.stopDesktopPlayback();
  a.owner.beginDesktopPlayback({ id: 'only-a' });
  assert.equal(b.owner.isTtsActive(), false, 'owners are independent');
  assert.notDeepEqual(a.owner.snapshot().desktopSession, b.owner.snapshot().desktopSession);
}

// Preload/blob bookkeeping stays in the owner (no chat globals).
{
  const h = harness({});
  const p = Promise.resolve({ blobUrl: null, blob: {}, cleanUp() {} });
  h.owner.setPreload('1:hi', p);
  assert.equal(h.owner.hasPreload('1:hi'), true);
  assert.equal(h.owner.getPreload('1:hi'), p);
  h.owner.deletePreload('1:hi');
  assert.equal(h.owner.hasPreload('1:hi'), false);
  h.owner.adoptBlobUrl('blob:1');
  h.owner.adoptBlobUrl('blob:2');
  assert.deepEqual(h.calls.revoked, ['blob:1'], 'replacing the clip revokes the previous URL');
  h.owner.releaseBlobUrlIfCurrent('blob:2');
  assert.equal(h.owner.snapshot().currentBlobUrl, null);
}

// Flags-only session: plain click-to-play holds currentAudio but is not a
// voice session, so barge-in/utterance routing must stay off.
{
  const h = harness({ voiceMode: false });
  h.owner.stopDesktopPlayback();
  h.owner.beginDesktopPlayback({ id: 'plain' });
  assert.equal(h.owner.isTtsActive(), true, 'plain play holds current audio');
  assert.equal(h.owner.hasActiveVoiceSession(), false, 'plain play is not a voice session');
  h.owner.notePlaybackStarted();
  assert.equal(h.owner.hasActiveVoiceSession(), true, 'playback start marks the voice session');
  h.owner.notePlaybackEnded();
  assert.equal(h.owner.hasActiveVoiceSession(), false, 'playback end clears the voice session');
}

// Desktop begin runs STT abort between the barge-frame reset and sessionActive.
{
  const h = harness({ voiceMode: true });
  h.owner.stopDesktopPlayback();
  h.owner.beginDesktopPlayback({ id: 'first' });
  h.owner.noteFrameProcessed(0.9);
  assert.equal(h.owner.snapshot().bargeFrames, 1);
  h.owner.stopDesktopPlayback();
  let atAbort = null;
  h.owner.beginDesktopPlayback({ id: 'second' }, function abortStt() {
    atAbort = h.owner.snapshot();
  });
  assert.deepEqual(atAbort && atAbort.bargeFrames, 0, 'barge frames reset before STT abort');
  assert.equal(atAbort && atAbort.sessionActive, false, 'STT abort runs before sessionActive');
  assert.equal(h.owner.snapshot().sessionActive, true, 'sessionActive set after STT abort');
}

// Native finish order: guard, onEnded, clear flags/UI, cleanup, cooldown, sync.
{
  const h = harness({ voiceMode: true, now: 40000 });
  h.owner.invalidateNativeSession();
  const gen = h.owner.beginNativePlayback({ id: 'n' }, () => {});
  const order = [];
  const live = h.owner.finishNativePlayback(gen, { id: 'n' }, {
    onEnded() { order.push('ended'); },
    cleanup() { order.push('cleanup'); },
  });
  assert.equal(live, true);
  assert.deepEqual(order, ['ended', 'cleanup'], 'onEnded runs before cleanup');
  assert.equal(h.calls.syncs >= 1, true, 'finish syncs');
  assert.equal(h.owner.isInCooldown(), true, 'voice-mode finish arms the cooldown');
  h.owner.invalidateNativeSession();
  assert.equal(h.owner.finishNativePlayback(gen, { id: 'n' }, {
    onEnded() { order.push('stale-ended'); },
    cleanup() { order.push('stale-cleanup'); },
  }), false, 'stale finish stays silent');
  assert.deepEqual(order, ['ended', 'cleanup'], 'stale finish runs no callbacks');
}

// Lifecycle errors propagate; the owner never swallows them.
{
  const throwing = L.createVoiceLifecycle({
    now: () => { throw new Error('clock gone'); },
    createAudio: () => { throw new Error('no audio'); },
    createAbortController: () => { throw new Error('no abort'); },
    revokeUrl: () => {},
    resetPlayButton: () => { throw new Error('reset gone'); },
    clearMessageUi: () => { throw new Error('clear gone'); },
    syncSendButton: () => { throw new Error('sync gone'); },
    isVoiceModeActive: () => { throw new Error('mode gone'); },
    stopNativePlayback: () => { throw new Error('native gone'); },
  });
  assert.throws(() => throwing.getDesktopAudio(), /no audio/);
  assert.throws(() => throwing.beginDesktopPlayback({}), /no abort/);
  assert.throws(() => throwing.isInCooldown(), /clock gone/);
  assert.throws(() => throwing.armListenCooldown(), /clock gone/);
  assert.throws(() => throwing.stopAllPlayback(), /clock gone/);
  const badNative = L.createVoiceLifecycle({
    now: () => 1000,
    createAudio: () => null,
    createAbortController: () => new AbortController(),
    revokeUrl: () => {},
    resetPlayButton: () => {},
    clearMessageUi: () => {},
    syncSendButton: () => {},
    isVoiceModeActive: () => false,
    stopNativePlayback: () => { throw new Error('native gone'); },
  });
  assert.throws(() => badNative.stopAllPlayback(), /native gone/);

  function ownerWith(overrides) {
    return L.createVoiceLifecycle(Object.assign({
      now: () => 1000,
      createAudio: () => null,
      createAbortController: () => new AbortController(),
      revokeUrl: () => {},
      resetPlayButton: () => {},
      clearMessageUi: () => {},
      syncSendButton: () => {},
      isVoiceModeActive: () => false,
      stopNativePlayback: () => {},
    }, overrides));
  }
  assert.throws(() => ownerWith({ syncSendButton: () => { throw new Error('sync gone'); } }).stopDesktopPlayback(), /sync gone/);
  assert.throws(() => ownerWith({ resetPlayButton: () => { throw new Error('reset gone'); } }).completeDesktopPlayback({}), /reset gone/);
  assert.throws(() => ownerWith({ clearMessageUi: () => { throw new Error('clear gone'); } }).stopDesktopPlayback(), /clear gone/);
  assert.throws(() => ownerWith({ isVoiceModeActive: () => { throw new Error('mode gone'); } }).beginDesktopPlayback({}), /mode gone/);
}

// Completion ends liveness for the session even though the id is unchanged.
{
  const h = harness({ voiceMode: false });
  h.owner.stopDesktopPlayback();
  const sess = h.owner.beginDesktopPlayback({ id: 'c' });
  h.owner.completeDesktopPlayback({ id: 'c' });
  assert.equal(h.owner.currentDesktopSession(), sess, 'completion does not bump the session');
  assert.equal(h.owner.isLiveDesktop(sess), false, 'a completed session is no longer live');
}

// Registered desktop clip/queue disposers run on every desktop stop path;
// session-scoped cancellation only reaches that session's entries.
{
  const h = harness({ voiceMode: true });
  const cancelled = [];
  const entry = (name, sessionId) => ({ sessionId, cancel() { cancelled.push(name); } });
  h.owner.stopDesktopPlayback();
  const sess = h.owner.beginDesktopPlayback({ id: 'a' });
  const mine = entry('mine', sess);
  const other = entry('other', sess + 100);
  const gone = entry('gone', sess);
  h.owner.registerDesktopClipCanceller(mine);
  h.owner.registerDesktopClipCanceller(other);
  h.owner.registerDesktopClipCanceller(gone);
  h.owner.unregisterDesktopClipCanceller(gone);
  h.owner.cancelDesktopClips(sess);
  assert.deepEqual(cancelled, ['mine'], 'session-scoped cancel reaches only that session');
  cancelled.length = 0;
  h.owner.stopDesktopPlayback();
  assert.deepEqual(cancelled.sort(), ['mine', 'other'], 'desktop stop cancels every registered entry');

  const all = harness({ voiceMode: true });
  const allCancelled = [];
  all.owner.stopDesktopPlayback();
  const allSess = all.owner.beginDesktopPlayback({ id: 'b' });
  const clip = { sessionId: allSess, cancel() { allCancelled.push('clip'); all.owner.unregisterDesktopClipCanceller(clip); } };
  all.owner.registerDesktopClipCanceller(clip);
  all.owner.stopAllPlayback();
  assert.deepEqual(allCancelled, ['clip'], 'stop-all cancels registered desktop clips');
  assert.equal(all.owner.isLiveDesktop(allSess), false, 'stop-all ends the desktop session');
}

// Barge-in pause: desktop silences the element and holds new clips while the
// session, button and voice-session flags stay as they are.
{
  const h = harness({ voiceMode: true });
  h.owner.stopDesktopPlayback();
  const btn = { id: 'paused' };
  const sess = h.owner.beginDesktopPlayback(btn);
  h.owner.notePlaybackStarted();
  h.owner.getDesktopAudio();
  h.audio.src = 'blob:clip';
  h.audio.paused = false;
  const syncs = h.calls.syncs;
  const resets = h.calls.resetButtons.length;
  assert.equal(h.owner.pauseForBargeIn(), true, 'a live desktop session pauses');
  assert.equal(h.audio.paused, true, 'the element is silenced at once');
  assert.equal(h.owner.isPausedForBargeIn(), true);
  assert.equal(h.owner.isLiveDesktop(sess), true, 'pause keeps the session');
  assert.equal(h.owner.isCurrentButton(btn), true, 'pause keeps the play button');
  assert.equal(h.owner.hasActiveVoiceSession(), true, 'routing still sees the reply being spoken');
  assert.equal(h.owner.isTtsActive(), true);
  assert.equal(h.calls.resetButtons.length, resets, 'no button reset on pause');
  assert.equal(h.calls.syncs, syncs, 'pause does not flip the send button');
  for (let i = 0; i < 6; i++) {
    assert.equal(h.owner.noteFrameProcessed(0.95), false, 'the gate never re-fires while paused');
  }
  assert.equal(h.owner.snapshot().bargeFrames, 0, 'paused frames are not counted');
  const started = [];
  assert.equal(h.owner.deferWhilePaused(() => started.push('next')), true, 'a new clip waits for resume');
  assert.deepEqual(started, []);
  assert.equal(h.owner.resumeAfterBargeIn(), true);
  assert.equal(h.audio.paused, false, 'resume plays the paused clip on');
  assert.equal(h.calls.plays, 1);
  assert.deepEqual(started, ['next'], 'held clip starts on resume');
  assert.equal(h.owner.isPausedForBargeIn(), false);
  assert.equal(h.owner.deferWhilePaused(() => started.push('late')), false, 'no hold once resumed');
  assert.equal(h.owner.resumeAfterBargeIn(), false, 'resume is idempotent');
  h.owner.noteFrameProcessed(0.9);
  h.owner.noteFrameProcessed(0.9);
  assert.equal(h.owner.noteFrameProcessed(0.9), true, 'the gate works again after resume');
}

// Pause between clips does not replay the finished element on resume.
{
  const h = harness({ voiceMode: true });
  h.owner.stopDesktopPlayback();
  h.owner.beginDesktopPlayback({ id: 'gap' });
  h.owner.getDesktopAudio();
  h.audio.src = '';
  h.audio.paused = true;
  assert.equal(h.owner.pauseForBargeIn(), true);
  h.owner.resumeAfterBargeIn();
  assert.equal(h.calls.plays, 0, 'nothing was playing, nothing is replayed');
}

// Every full stop ends a paused session as today and drops held clips.
{
  for (const [label, stop] of [
    ['stop-all', (o) => o.stopAllPlayback()],
    ['barge stop-all', (o) => o.stopAllPlayback({ preserveListen: true })],
    ['desktop stop', (o) => o.stopDesktopPlayback()],
    ['new desktop play', (o) => { o.stopDesktopPlayback(); o.beginDesktopPlayback({ id: 'next' }); }],
    ['queue completion', (o) => o.completeDesktopPlayback(o.getCurrentButton())],
  ]) {
    const h = harness({ voiceMode: true });
    h.owner.stopDesktopPlayback();
    const sess = h.owner.beginDesktopPlayback({ id: 'x' });
    h.owner.getDesktopAudio();
    h.audio.src = 'blob:x';
    h.audio.paused = false;
    h.owner.pauseForBargeIn();
    const held = [];
    h.owner.deferWhilePaused(() => held.push(1));
    stop(h.owner);
    assert.equal(h.owner.isPausedForBargeIn(), false, label + ' clears the pause');
    assert.equal(h.owner.isLiveDesktop(sess), false, label + ' ends the paused session');
    assert.equal(h.owner.resumeAfterBargeIn(), false, label + ': a late resume is a no-op');
    assert.deepEqual(held, [], label + ': held clip never starts');
    assert.equal(h.calls.plays, 0, label + ': nothing is replayed');
  }
}

// No live session to pause: the caller falls back to the full stop.
{
  const h = harness({ voiceMode: true });
  assert.equal(h.owner.pauseForBargeIn(), false);
  assert.equal(h.owner.isPausedForBargeIn(), false);
}

(async () => {
  const settle = async () => { for (let i = 0; i < 5; i++) await new Promise(r => setImmediate(r)); };

  // Native pause: the plugin pauses, resume continues the same session.
  {
    const h = harness({ voiceMode: true });
    h.owner.invalidateNativeSession();
    const btn = { id: 'native' };
    const gen = h.owner.beginNativePlayback(btn, () => {});
    h.owner.notePlaybackStarted();
    let fallbacks = 0;
    assert.equal(h.owner.pauseForBargeIn(() => { fallbacks++; }), true);
    assert.equal(h.calls.nativePauses, 1, 'the native player is paused');
    assert.equal(h.owner.isPausedForBargeIn(), true, 'paused from the moment the gate fires');
    await settle();
    assert.equal(fallbacks, 0);
    assert.equal(h.owner.isLiveNativeGeneration(gen), true, 'the native session is kept');
    assert.equal(h.owner.hasActiveVoiceSession(), true);
    assert.equal(h.owner.noteFrameProcessed(0.9) || h.owner.noteFrameProcessed(0.9)
      || h.owner.noteFrameProcessed(0.9), false, 'no re-fire while natively paused');
    const outcomes = [];
    assert.equal(h.owner.resumeAfterBargeIn(resumed => outcomes.push(resumed)), true);
    await settle();
    assert.equal(h.calls.nativeResumes, 1, 'the native player resumes');
    assert.deepEqual(outcomes, [true], 'the plugin resume answer reaches the caller');
    assert.equal(h.calls.nativeStops, 0, 'resume never stops');
    assert.equal(h.owner.isCurrentButton(btn), true);
  }

  // Resume requested before the native pause settled waits for it.
  {
    let release;
    const h = harness({ voiceMode: true,
      nativePause: () => new Promise(r => { release = () => r({ paused: true }); }) });
    h.owner.invalidateNativeSession();
    h.owner.beginNativePlayback({ id: 'n' }, () => {});
    h.owner.pauseForBargeIn();
    h.owner.resumeAfterBargeIn();
    await settle();
    assert.equal(h.calls.nativeResumes, 0, 'resume is not sent ahead of the pending pause');
    release();
    await settle();
    assert.equal(h.calls.nativeResumes, 1, 'resume follows the settled pause');
  }

  // Old APK and refused pauses fall back to the full stop.
  {
    const old = harness({ voiceMode: true, nativePause: null });
    old.owner.invalidateNativeSession();
    old.owner.beginNativePlayback({ id: 'old' }, () => {});
    assert.equal(old.owner.pauseForBargeIn(), false, 'no pause method: caller stops as before');
    assert.equal(old.owner.isPausedForBargeIn(), false);

    for (const [label, nativePause] of [
      ['rejected', () => Promise.reject(new Error('not implemented'))],
      ['nothing paused', () => Promise.resolve({ paused: false })],
    ]) {
      const h = harness({ voiceMode: true, nativePause });
      h.owner.invalidateNativeSession();
      h.owner.beginNativePlayback({ id: label }, () => {});
      let fallbacks = 0;
      assert.equal(h.owner.pauseForBargeIn(() => { fallbacks++; }), true, label + ': pause is attempted');
      await settle();
      assert.equal(fallbacks, 1, label + ': the full-stop fallback runs');
      assert.equal(h.owner.isPausedForBargeIn(), false, label + ': not left paused');
    }

    const stopped = harness({ voiceMode: true, nativePause: () => Promise.reject(new Error('late')) });
    stopped.owner.invalidateNativeSession();
    stopped.owner.beginNativePlayback({ id: 's' }, () => {});
    let fallbacks = 0;
    stopped.owner.pauseForBargeIn(() => { fallbacks++; });
    stopped.owner.stopAllPlayback();
    await settle();
    assert.equal(fallbacks, 0, 'a pause failing after a stop does not run the fallback');
  }

  // Native session gone on resume: stop instead of leaving a silent session.
  {
    const h = harness({ voiceMode: true, nativeResume: () => Promise.resolve({ resumed: false }) });
    h.owner.invalidateNativeSession();
    h.owner.beginNativePlayback({ id: 'gone' }, () => {});
    h.owner.pauseForBargeIn();
    await settle();
    h.owner.resumeAfterBargeIn();
    await settle();
    assert.equal(h.owner.isTtsActive(), false, 'a session native could not resume is ended');
    assert(h.calls.nativeStops >= 1, 'the native player is stopped');
  }

  // Native full stops while paused end the session and clear the pause.
  {
    for (const [label, stop] of [
      ['stop-all', (o) => o.stopAllPlayback()],
      ['manual native stop', (o) => { o.invalidateNativeSession(); o.noteNativeManualStop(); }],
      ['new native play', (o) => { o.invalidateNativeSession(); o.beginNativePlayback({ id: 'next' }, () => {}); }],
      ['native finish', (o, gen) => o.finishNativePlayback(gen, { id: 'x' })],
    ]) {
      const h = harness({ voiceMode: true });
      h.owner.invalidateNativeSession();
      const gen = h.owner.beginNativePlayback({ id: 'x' }, () => {});
      h.owner.pauseForBargeIn();
      await settle();
      stop(h.owner, gen);
      assert.equal(h.owner.isPausedForBargeIn(), false, label + ' clears the pause');
      assert.equal(h.owner.resumeAfterBargeIn(), false, label + ': late resume is a no-op');
      await settle();
      assert.equal(h.calls.nativeResumes, 0, label + ': nothing is resumed');
    }
  }

  console.error('voice-lifecycle: stale guards, cooldown, barge gates, barge pause and owner isolation hold');
})().then(done).catch((e) => { console.error(e); process.exitCode = 1; });
