'use strict';
const done = require('./lib/settle_guard.js')('voice_capture_test');
// static/voice-capture.js on the real native-audio and voice-lifecycle units.
// Native capture is driven with the 20 ms PCM events and sparse 32 ms Silero
// metadata NativeMic emits; desktop capture runs the real vad-web
// FrameProcessor behind a fake MicVAD. Only fresh Silero scores advance the
// start, end-silence and barge-in gates.
//
// Groups: native-gate (utterance and barge-in gates), native-session
// (recorder start/stop, permission, fail-closed, stale bridges), desktop.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const [capturePath, nativeAudioPath, lifecyclePath, group] = process.argv.slice(2);
assert(capturePath && nativeAudioPath && lifecyclePath && group,
  'usage: node voice_capture_test.js <voice-capture.js> <native-audio.js> <voice-lifecycle.js> <native-gate|native-session|desktop>');
const capture = require(capturePath);
require(nativeAudioPath);
const NativeAudio = globalThis.NativeAudio;
assert(NativeAudio, 'native-audio.js must expose NativeAudio');
const lifecycleMod = require(lifecyclePath);
const vadGlobal = { ort: {}, console };
vadGlobal.self = vadGlobal;
vm.runInNewContext(fs.readFileSync(path.join(path.dirname(capturePath), 'deps/vad/bundle.min.js'), 'utf8'), vadGlobal);
const vadBundle = vadGlobal.vad;

const FRAME_SAMPLES = 320;
const scoreCadence = [0, 32, 0, 32, 32];
let scoreCadenceIndex = 0;

function makeLifecycle(ttsActive, now) {
  const lifecycle = lifecycleMod.createVoiceLifecycle({
    now: now || (() => Date.now()), createAudio: () => null,
    createAbortController: () => new AbortController(), revokeUrl: () => {},
    resetPlayButton: () => {}, clearMessageUi: () => {}, syncSendButton: () => {},
    isVoiceModeActive: () => true, stopNativePlayback: () => {},
  });
  lifecycle.stopDesktopPlayback();
  if (ttsActive) lifecycle.beginDesktopPlayback({});
  return lifecycle;
}

function makeHost(lifecycle, hooks) {
  hooks = hooks || {};
  return {
    nativeAudio: hooks.nativeAudio || NativeAudio, voiceLifecycle: lifecycle,
    now: () => Date.now(), log: () => {}, report: () => {}, reportThrottled: () => {},
    isVoiceModeActive: () => true,
    // handleBargeIn pauses TTS; the session the gate checks stays open.
    onBargeIn: () => { lifecycle.pauseForBargeIn(); if (hooks.onBargeIn) hooks.onBargeIn(); },
    openSpeechStream: hooks.openSpeechStream,
    onUtteranceEnd: hooks.onUtteranceEnd || (() => {}),
    onUtteranceRejected: hooks.onUtteranceRejected || (() => {}),
    onUtteranceStartedAt: hooks.onUtteranceStartedAt || (() => {}),
    recorder: {
      ensurePermission: async () => {},
      start: async (options) => { hooks.startOptions = options; return { vadEnabled: true }; },
      stop: async () => { hooks.stops = (hooks.stops || 0) + 1; },
      addListener: (name, callback) => {
        hooks.listeners = hooks.listeners || {};
        hooks.listeners[name] = callback;
        return { remove() { delete hooks.listeners[name]; } };
      },
    },
    registry: {
      isCurrent: (inst) => hooks.current === inst,
      getStopPromise: () => hooks.stopPromise || null,
      setStopPromise: (promise) => { hooks.stopPromise = promise; },
    },
  };
}

function sendPacket(vad, durationMs, probability, amplitude) {
  vad._onNativePcm(new Int16Array(FRAME_SAMPLES).fill(amplitude || 0),
    durationMs ? probability : null, durationMs);
}

function feedFresh(vad, probability, count, amplitude) {
  for (let n = 0; n < count; n++) {
    let duration;
    do {
      duration = scoreCadence[scoreCadenceIndex++ % scoreCadence.length];
      sendPacket(vad, duration, probability, amplitude);
    } while (duration === 0);
  }
}

// Records what a live recognition stream receives.
function fakeStreams() {
  const streams = [];
  return { streams, open() {
    const stream = { samples: 0, aborted: false,
      push(chunk) { stream.samples += chunk.length; }, abort() { stream.aborted = true; } };
    streams.push(stream);
    return stream;
  } };
}

function readyVad(tts, hooks) {
  hooks = hooks || {};
  const host = makeHost(makeLifecycle(tts, hooks.now), hooks);
  const vad = new capture.NativeMicUtteranceVAD(host, hooks.onError);
  hooks.current = vad;
  vad.isRecording = true;
  return { vad, host };
}

// Real vad-web FrameProcessor behind a fake MicVAD. Only FrameProcessed is
// delivered unless `vadWebEvents` is set, in which case vad-web's own
// segmenter events are dispatched too, as MicVAD.handleFrameProcessorEvent does.
async function desktopVad(tts, hooks) {
  hooks = hooks || {};
  const lifecycle = makeLifecycle(tts, hooks.now);
  const host = makeHost(lifecycle, hooks);
  let probability = 0;
  let options;
  let processor;
  host.vadLib = { MicVAD: { new: async (provided) => {
    options = Object.assign({}, vadBundle.getDefaultRealTimeVADOptions('v5'), provided);
    processor = new vadBundle.FrameProcessor(async () => ({ isSpeech: probability }), () => {}, options, 32);
    processor.resume();
    return processor;
  } } };
  host.onSpeechEnd = hooks.onSpeechEnd || (() => {});
  await capture.createVAD(host, { id: 'desktop-test' });
  const M = vadBundle.Message;
  const dispatch = (e) => {
    if (e.msg === M.FrameProcessed) options.onFrameProcessed(e.probs, e.frame);
    else if (!hooks.vadWebEvents) return;
    else if (e.msg === M.SpeechStart) options.onSpeechStart();
    else if (e.msg === M.SpeechRealStart) options.onSpeechRealStart();
    else if (e.msg === M.VADMisfire) options.onVADMisfire();
    else if (e.msg === M.SpeechEnd) options.onSpeechEnd(e.audio);
  };
  return {
    lifecycle,
    async feed(p, count) {
      probability = p;
      for (let i = 0; i < count; i++) await processor.process(new Float32Array(512).fill(0.01), dispatch);
    },
  };
}

const groups = {
  'native-gate': [
    ['a live stream hears exactly the captured utterance and is dropped with it', async () => {
      const live = fakeStreams();
      let ended = 0;
      const { vad } = readyVad(false, { openSpeechStream: live.open, onUtteranceEnd: () => { ended++; } });
      feedFresh(vad, 0.1, 20, 100);
      assert.equal(live.streams.length, 0, 'silence is never streamed');
      feedFresh(vad, 0.8, 40, 1000);
      feedFresh(vad, 0, 60, 0);
      assert.equal(ended, 1);
      const stream = vad.takeSpeechStream();
      assert.equal(stream, live.streams[0]);
      assert.equal(stream.samples, vad.takeSpeechPcm16().length);
      assert.equal(stream.aborted, false);
      assert.equal(vad.takeSpeechStream(), null);

      feedFresh(vad, 0.8, 4, 1000);
      feedFresh(vad, 0, 60, 0);
      assert.equal(ended, 1, 'too short');
      assert.equal(live.streams[1].aborted, true, 'a rejected sound');
      feedFresh(vad, 0.8, 10, 1000);
      vad.onTtsPlaybackStarted();
      assert.equal(live.streams[2].aborted, true, 'an utterance discarded by playback');
      feedFresh(vad, 0.8, 10, 1000);
      await vad.stop();
      assert.equal(live.streams[3].aborted, true, 'a stopped recorder');
    }],

    ['loud confidence-negative coughs and background noise never start capture', () => {
      const { vad } = readyVad(false);
      feedFresh(vad, 0.05, 100, 24000);
      assert.equal(vad.inSpeech, false);
      assert.equal(vad.hasSpeechCapture(), false);
    }],

    ['positive neural speech starts capture after 120 ms evidence', () => {
      const { vad } = readyVad(false);
      feedFresh(vad, 0.5, 3, 1000);
      assert.equal(vad.inSpeech, false, '96 ms must not pass the start gate');
      feedFresh(vad, 0.5, 1, 1000);
      assert.equal(vad.inSpeech, true, '128 ms fresh neural evidence starts capture');
      assert(vad.hasSpeechCapture(), 'pre-roll PCM is retained');
    }],

    ['PCM packets without a fresh score never advance the start gate', () => {
      const { vad } = readyVad(false);
      for (let i = 0; i < 200; i++) sendPacket(vad, 0, null, 20000);
      assert.equal(vad.inSpeech, false, 'unscored PCM is audio only');
      feedFresh(vad, 0.5, 3, 1000);
      assert.equal(vad.inSpeech, false, 'unscored packets added no speech evidence');
    }],

    ['timing thresholds come from native-audio', () => {
      const fast = Object.assign({}, NativeAudio, { SPEECH_START_MS: 64 });
      const { vad } = readyVad(false, { nativeAudio: fast });
      feedFresh(vad, 0.5, 2, 1000);
      assert.equal(vad.inSpeech, true, 'a 64 ms native-audio start threshold starts after two scores');
    }],

    ['speech shorter than 400 ms is rejected at end of utterance and the host is told', () => {
      let ended = 0;
      const rejected = [];
      const { vad } = readyVad(false, {
        onUtteranceEnd: () => { ended++; },
        onUtteranceRejected: () => { rejected.push(vad.inSpeech); },
      });
      feedFresh(vad, 0.8, 8, 900);
      assert.equal(vad.inSpeech, true, 'precondition: 256 ms speech started capture');
      assert.deepEqual(rejected, []);
      feedFresh(vad, 0.05, 48, 0);
      assert.equal(vad.inSpeech, false, 'silence ends the utterance');
      assert.equal(ended, 0, 'too-short speech is not submitted');
      assert.equal(vad.hasSpeechCapture(), false, 'rejected speech is discarded');
      assert.deepEqual(rejected, [false], 'rejection is reported once, after the utterance closed');
    }],

    ['negative confidence ends a valid sentence after 1.5 seconds', () => {
      let ended = 0;
      const { vad } = readyVad(false, { onUtteranceEnd: () => { ended++; } });
      feedFresh(vad, 0.8, 16, 900);
      assert.equal(vad.inSpeech, true);
      feedFresh(vad, 0.05, 46, 18000);
      assert.equal(vad.inSpeech, true, '1.47 s of silence keeps the utterance open');
      feedFresh(vad, 0.05, 2, 18000);
      assert.equal(vad.inSpeech, false);
      assert.equal(ended, 1);
    }],

    ['the post-playback cooldown ignores speech while no TTS session is active', () => {
      let now = 50000;
      const { vad, host } = readyVad(false, { now: () => now });
      host.voiceLifecycle.armListenCooldown();
      feedFresh(vad, 0.9, 10, 1500);
      assert.equal(vad.inSpeech, false, 'echo tail during cooldown never starts capture');
      now += 1000;
      feedFresh(vad, 0.9, 4, 1500);
      assert.equal(vad.inSpeech, true, 'speech after the cooldown starts capture');
    }],

    ['a short hey interrupts TTS', () => {
      let barges = 0;
      const { vad } = readyVad(true, { onBargeIn: () => { barges++; } });
      feedFresh(vad, 0.8, 6, 1800);
      assert.equal(vad.inSpeech, true);
      assert.equal(barges, 1);
    }],

    ['likely speech stops TTS on the third frame above 0.5, before silence', () => {
      let barges = 0;
      const { vad } = readyVad(true, { onBargeIn: () => { barges++; } });
      feedFresh(vad, 0.6, 2, 1300);
      assert.equal(barges, 0, 'two frames do not interrupt');
      feedFresh(vad, 0.6, 1, 1300);
      assert.equal(barges, 1, 'third likely-speech frame interrupts');
    }],

    ['uneven speech over TTS still interrupts within a few frames', () => {
      let barges = 0;
      const { vad } = readyVad(true, { onBargeIn: () => { barges++; } });
      for (const p of [0.7, 0.4, 0.9, 0.6, 0.35, 0.8, 0.7]) feedFresh(vad, p, 1, 1300);
      assert.equal(barges, 1);
    }],

    ['sound the model scores below 0.5 never stops TTS', () => {
      let barges = 0;
      const { vad } = readyVad(true, { onBargeIn: () => { barges++; } });
      feedFresh(vad, 0.45, 62, 20000);
      assert.equal(barges, 0, 'loudness and duration alone must not interrupt');
    }],

    ['idle listen records without barging in', () => {
      let barges = 0;
      const { vad } = readyVad(false, { onBargeIn: () => { barges++; } });
      feedFresh(vad, 0.7, 100, 1200);
      assert(vad.inSpeech, 'idle listen records speech');
      assert.equal(barges, 0, 'idle listen never interrupts');
    }],

    ['sustained speech interrupts exactly once', () => {
      let barges = 0;
      const { vad } = readyVad(true, { onBargeIn: () => { barges++; } });
      feedFresh(vad, 0.9, 19, 1300);
      assert.equal(barges, 1);
      assert(vad.inSpeech, 'barge-in occurs before silence/end-of-utterance');
    }],

    ['barge-in pauses TTS: capture keeps the session, the gate rests until resume', () => {
      let barges = 0;
      const { vad, host } = readyVad(true, { onBargeIn: () => { barges++; } });
      feedFresh(vad, 0.9, 3, 1300);
      assert.equal(barges, 1);
      assert.equal(host.voiceLifecycle.isPausedForBargeIn(), true);
      assert.equal(host.voiceLifecycle.hasActiveVoiceSession(), true, 'paused TTS is still the reply session');
      feedFresh(vad, 0.05, 48, 0);
      assert.equal(vad.inSpeech, false, 'the cough ends as a rejected utterance');
      feedFresh(vad, 0.9, 10, 1300);
      assert.equal(barges, 1, 'no second barge-in while paused');
      feedFresh(vad, 0.05, 48, 0);
      host.voiceLifecycle.resumeAfterBargeIn();
      feedFresh(vad, 0.9, 3, 1300);
      assert.equal(barges, 2, 'after resume the gate fires again');
    }],

    ['a barge-in handler error propagates to the PCM caller', () => {
      const { vad } = readyVad(true, { onBargeIn: () => { throw new Error('barge handler failed'); } });
      feedFresh(vad, 0.9, 2, 1300);
      assert.throws(() => feedFresh(vad, 0.9, 1, 1300), /barge handler failed/);
    }],
  ],

  'native-session': [
    ['voice-mode opts into native Silero and rejects an old APK response', async () => {
      const calls = [];
      const hooks = { current: null };
      const host = makeHost(makeLifecycle(false), hooks);
      host.recorder.start = async (options) => { calls.push(options); return { vadEnabled: true }; };
      const vad = new capture.NativeMicUtteranceVAD(host, () => {});
      hooks.current = vad;
      await vad.start();
      assert.deepEqual(calls, [{ vad: true }]);
      await vad.stop();

      const oldHooks = { current: null };
      const oldHost = makeHost(makeLifecycle(false), oldHooks);
      oldHost.recorder.start = async () => ({ started: true });
      const oldVad = new capture.NativeMicUtteranceVAD(oldHost, () => {});
      oldHooks.current = oldVad;
      await assert.rejects(() => oldVad.start(), /Native Silero VAD unavailable/);
      assert.equal(oldHooks.stops, 1, 'old plugin that started recording must be stopped');
    }],

    ['permission resolves before native Silero capture starts', async () => {
      const calls = [];
      const hooks = { current: null };
      const host = makeHost(makeLifecycle(false), hooks);
      host.recorder.ensurePermission = async () => { calls.push('permission'); };
      host.recorder.start = async (options) => { calls.push('start'); assert.deepEqual(options, { vad: true }); return { vadEnabled: true }; };
      const vad = new capture.NativeMicUtteranceVAD(host, () => {});
      hooks.current = vad;
      await vad.start();
      assert.deepEqual(calls, ['permission', 'start']);
      await vad.stop();
    }],

    ['permission denial never starts native capture', async () => {
      const calls = [];
      const hooks = { current: null };
      const host = makeHost(makeLifecycle(false), hooks);
      host.recorder.ensurePermission = async () => { calls.push('permission'); throw new Error('Microphone permission denied'); };
      host.recorder.start = async () => { calls.push('start'); return { vadEnabled: true }; };
      const vad = new capture.NativeMicUtteranceVAD(host, () => {});
      hooks.current = vad;
      await assert.rejects(() => vad.start(), /permission/i);
      assert.deepEqual(calls, ['permission']);
    }],

    ['a replacement start waits for the in-flight native stop', async () => {
      const calls = [];
      const hooks = { current: null };
      const host = makeHost(makeLifecycle(false), hooks);
      let releaseStop;
      host.recorder.stop = () => { calls.push('stop'); return new Promise((resolve) => { releaseStop = () => { calls.push('stopped'); resolve(); }; }); };
      host.recorder.start = async () => { calls.push('start'); return { vadEnabled: true }; };
      const oldVad = new capture.NativeMicUtteranceVAD(host, () => {});
      hooks.current = oldVad;
      const stopping = oldVad.stop();
      await Promise.resolve();
      const newVad = new capture.NativeMicUtteranceVAD(host, () => {});
      hooks.current = newVad;
      const starting = newVad.start();
      for (let i = 0; i < 10; i++) await Promise.resolve();
      assert.deepEqual(calls, ['stop'], 'the replacement must not start while the old stop is pending');
      releaseStop();
      await stopping;
      await starting;
      assert.deepEqual(calls, ['stop', 'stopped', 'start']);
    }],

    ['invalid Silero metadata fails closed and stops capture despite an error callback', async () => {
      for (const [label, send] of [
        ['missing metadata', (vad) => sendPacket(vad, undefined, undefined, 0)],
        ['unexpected frame duration', (vad) => vad._onNativePcm(new Int16Array(FRAME_SAMPLES), 0.5, 20)],
        ['score on an unscored packet', (vad) => vad._onNativePcm(new Int16Array(FRAME_SAMPLES), 0.5, 0)],
      ]) {
        let errors = 0;
        const hooks = { onError: () => { errors++; } };
        const { vad } = readyVad(false, hooks);
        send(vad);
        assert.equal(vad.isRecording, false, label + ' stops recording');
        assert.equal(errors, 1, label + ' reports once');
        await hooks.stopPromise;
        assert.equal(hooks.stops, 1, label + ' stops the native recorder');
      }
    }],

    ['stale bridge stop never stops the replacement recorder', async () => {
      const hooks = { stops: 0, current: null };
      const host = makeHost(makeLifecycle(true), hooks);
      const oldVad = new capture.NativeMicUtteranceVAD(host, () => {});
      const newVad = new capture.NativeMicUtteranceVAD(host, () => {});
      oldVad.isRecording = true;
      newVad.isRecording = true;
      hooks.current = newVad;
      await oldVad.stop();
      assert.equal(hooks.stops, 0);
      await newVad.stop();
      assert.equal(hooks.stops, 1);
    }],
  ],

  desktop: [
    ['desktop hands the live stream over with the same audio', async () => {
      const live = fakeStreams();
      const ended = [];
      const d = await desktopVad(false, { openSpeechStream: live.open,
        onSpeechEnd: (audio, binding, stream) => ended.push([audio, stream]) });
      await d.feed(0.1, 16);
      await d.feed(0.8, 40);
      await d.feed(0, 50);
      assert.equal(ended.length, 1);
      assert.equal(ended[0][1], live.streams[0]);
      assert.equal(live.streams[0].samples, ended[0][0].length);
      assert.equal(live.streams[0].aborted, false);
    }],

    ['desktop ordinary speech is captured with onset padding', async () => {
      const ended = [];
      const d = await desktopVad(false, { onSpeechEnd: (audio) => ended.push(audio) });
      await d.feed(0.1, 16);
      await d.feed(0.5, 100);
      await d.feed(0.8, 7);
      await d.feed(0, 50);
      assert.equal(ended.length, 1, 'sentence ends normally');
      assert(ended[0].length >= (11 + 107) * 512, 'onset padding and sentence audio are retained');
    }],

    ["desktop segmentation ignores vad-web's own speech events", async () => {
      const ended = [];
      const d = await desktopVad(false, { vadWebEvents: true, onSpeechEnd: (audio) => ended.push(audio) });
      await d.feed(0.1, 16);
      await d.feed(0.5, 100);
      await d.feed(0, 50);
      assert.equal(ended.length, 1, 'one utterance from the shared gate, none from vad-web');
    }],

    ['desktop speech scoring between 0.25 and 0.3 is captured, not misfired', async () => {
      const ended = [];
      const d = await desktopVad(false, { onSpeechEnd: (audio) => ended.push(audio) });
      await d.feed(0.1, 16);
      for (let i = 0; i < 10; i++) {
        await d.feed(0.35, 1);
        await d.feed(0.28, 2);
      }
      await d.feed(0, 50);
      assert.equal(ended.length, 1, 'hysteresis keeps 960 ms of speech that only sometimes reaches 0.3');
      assert(ended[0].length >= 30 * 512);
    }],

    ['desktop short sound is rejected and the host is told', async () => {
      const ended = [];
      let rejected = 0;
      const d = await desktopVad(false, {
        onSpeechEnd: (audio) => ended.push(audio),
        onUtteranceRejected: () => { rejected++; },
      });
      await d.feed(0.1, 16);
      await d.feed(0.5, 7);
      await d.feed(0, 50);
      assert.equal(ended.length, 0, '224 ms sound is not submitted as speech');
      assert.equal(rejected, 1, 'the rejection reaches the host');
    }],

    ['desktop barge-in uses the same confidence gate as native', async () => {
      let barges = 0;
      const noise = await desktopVad(true, { onBargeIn: () => { barges++; } });
      await noise.feed(0.45, 62);
      assert.equal(barges, 0, 'sound the model scores below 0.5 never stops TTS');

      const talk = await desktopVad(true, { onBargeIn: () => { barges++; } });
      await talk.feed(0.6, 2);
      assert.equal(barges, 0);
      await talk.feed(0.6, 1);
      assert.equal(barges, 1, 'third likely-speech frame interrupts');
    }],

    ['desktop post-playback cooldown ignores speech while no TTS session is active, like native', async () => {
      let now = 50000;
      const ended = [];
      const d = await desktopVad(false, { now: () => now, onSpeechEnd: (audio) => ended.push(audio) });
      d.lifecycle.armListenCooldown();
      await d.feed(0.9, 20);
      await d.feed(0, 50);
      assert.equal(ended.length, 0, 'echo tail during cooldown never starts capture');
      now += 1000;
      await d.feed(0.9, 20);
      await d.feed(0, 50);
      assert.equal(ended.length, 1, 'speech after the cooldown is captured');

      let barges = 0;
      const talk = await desktopVad(true, { now: () => now, onBargeIn: () => { barges++; } });
      talk.lifecycle.armListenCooldown();
      await talk.feed(0.6, 3);
      assert.equal(barges, 1, 'the cooldown never delays barge-in while TTS is active');
    }],

    ['desktop VAD construction failure rejects with the original error', async () => {
      const host = makeHost(makeLifecycle(false));
      host.vadLib = { MicVAD: { new: async () => { throw new Error('onnx runtime missing'); } } };
      await assert.rejects(() => capture.createVAD(host, { id: 'broken' }), /onnx runtime missing/);
    }],
  ],
};

(async () => {
  const cases = groups[group];
  assert(cases, 'unknown group: ' + group);
  const failures = [];
  for (const [name, fn] of cases) {
    try {
      await fn();
    } catch (e) {
      failures.push(name + ': ' + (e && e.message ? e.message : String(e)));
    }
  }
  if (failures.length) {
    console.error('voice capture (' + group + ') FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
    return;
  }
  console.log('voice capture (' + group + '): ' + cases.length + ' cases passed');
})().then(done).catch((e) => { console.error(e); process.exitCode = 1; });
