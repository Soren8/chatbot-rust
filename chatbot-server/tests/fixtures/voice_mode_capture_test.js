'use strict';
// Native utterance capture on the REAL owned unit (static/voice-capture.js)
// with the real NativeAudio timing/PCM helpers and voice lifecycle. Each
// packet is 32 ms of 16 kHz PCM carrying a fresh Silero probability.
// usage: node voice_mode_capture_test.js <static dir>
const assert = require('node:assert/strict');
const path = require('node:path');

const dir = path.resolve(process.argv[2] || '');
const capture = require(path.join(dir, 'voice-capture.js'));
require(path.join(dir, 'native-audio.js'));
const NativeAudio = globalThis.NativeAudio;
const lifecycleMod = require(path.join(dir, 'voice-lifecycle.js'));
assert.equal(typeof capture.NativeMicUtteranceVAD, 'function', 'voice-capture.js must export NativeMicUtteranceVAD');
assert(NativeAudio && NativeAudio.Pcm16RingBuffer, 'native-audio.js must define NativeAudio');

const FRAME = 512;
const FRAME_MS = 32;

function deferred() {
  let resolve;
  const promise = new Promise(res => { resolve = res; });
  return { promise, resolve };
}

function makeVad(opts) {
  opts = opts || {};
  const s = { ended: 0, reports: [], calls: [], voiceMode: true, current: null, stopPromise: null, stops: 0 };
  const lifecycle = lifecycleMod.createVoiceLifecycle({
    now: () => Date.now(), createAudio: () => null, isVoiceModeActive: () => true,
  });
  const host = {
    nativeAudio: NativeAudio, voiceLifecycle: lifecycle, now: () => Date.now(),
    log() {}, report(kind, msg) { s.reports.push(kind + ':' + msg); }, reportThrottled() {},
    isVoiceModeActive: () => s.voiceMode,
    onBargeIn() {},
    onUtteranceEnd() { s.ended++; },
    onUtteranceStartedAt() {},
    recorder: {
      ensurePermission: async () => { s.calls.push('permission'); },
      start: async () => { s.calls.push('start'); return { vadEnabled: true }; },
      stop: async () => { s.calls.push('stop'); s.stops++; },
      addListener: () => ({ remove() {} }),
    },
    registry: {
      isCurrent: inst => s.current === inst,
      getStopPromise: () => s.stopPromise,
      setStopPromise: promise => { s.stopPromise = promise; },
    },
  };
  const vad = new capture.NativeMicUtteranceVAD(host, () => {});
  s.current = vad;
  vad.isRecording = true;
  return { vad, s, lifecycle, host };
}

function feed(vad, probability, frames, amplitude) {
  for (let i = 0; i < frames; i++) {
    vad._onNativePcm(new Int16Array(FRAME).fill(amplitude == null ? 1000 : amplitude), probability, FRAME_MS);
  }
}

const cases = [
  ['a replacement bridge waits for an in-flight native stop before starting', async () => {
    const { vad, s } = makeVad();
    vad.isRecording = false;
    const pendingStop = deferred();
    s.stopPromise = pendingStop.promise;
    const started = vad.start();
    for (let i = 0; i < 10; i++) await Promise.resolve();
    assert.deepEqual(s.calls, [], 'no permission/start while the previous recorder is stopping');
    pendingStop.resolve();
    await started;
    assert.deepEqual(s.calls, ['permission', 'start']);
  }],
  ['PCM after voice-mode stop never becomes input', () => {
    const { vad, s } = makeVad();
    s.voiceMode = false;
    feed(vad, 0.9, 40);
    feed(vad, 0.05, 60);
    assert.equal(vad.inSpeech, false);
    assert.equal(vad.hasSpeechCapture(), false);
    assert.equal(s.ended, 0);
    const stopped = makeVad();
    stopped.vad.isRecording = false;
    feed(stopped.vad, 0.9, 40);
    assert.equal(stopped.vad.hasSpeechCapture(), false, 'a stopped recorder drops queued PCM');
  }],
  ['a short native sound is rejected instead of reaching STT', () => {
    const { vad, s } = makeVad();
    feed(vad, 0.8, 6);
    assert.equal(vad.inSpeech, true, '192 ms of speech starts recording');
    feed(vad, 0.05, 50);
    assert.equal(vad.inSpeech, false);
    assert.equal(s.ended, 0, 'under SPEECH_MIN_ACTIVE_MS is never submitted');
    assert.equal(vad.hasCompletedSpeechCapture(), false);
  }],
  ['a one-second pause mid-sentence does not split the utterance', () => {
    const { vad, s } = makeVad();
    feed(vad, 0.8, 16);
    feed(vad, 0.05, 31);
    assert.equal(vad.inSpeech, true, '992 ms of silence keeps the utterance open');
    assert.equal(s.ended, 0);
    feed(vad, 0.8, 16);
    feed(vad, 0.05, 31);
    assert.equal(s.ended, 0);
    feed(vad, 0.05, 20);
    assert.equal(s.ended, 1, 'sustained end silence completes one utterance');
    assert(vad.takeSpeechPcm16().length >= (16 + 31 + 16) * FRAME, 'both halves are one STT upload');
  }],
  ['the follow-up utterance is only complete once its end silence passes', () => {
    const { vad } = makeVad();
    feed(vad, 0.8, 16);
    assert.equal(vad.hasSpeechCapture(), true);
    assert.equal(vad.hasCompletedSpeechCapture(), false, 'speech in progress is not uploadable');
    feed(vad, 0.05, 50);
    assert.equal(vad.hasCompletedSpeechCapture(), true);
  }],
  ['leading audio before the start gate reaches STT', () => {
    const { vad } = makeVad();
    feed(vad, 0.05, 31, 7);
    feed(vad, 0.8, 16, 1000);
    feed(vad, 0.05, 50, 0);
    const pcm = vad.takeSpeechPcm16();
    let lead = 0;
    while (lead < pcm.length && pcm[lead] === 7) lead++;
    assert(lead >= 4800, 'at least 300 ms of pre-roll precedes the onset, got ' + lead + ' samples');
    assert.equal(pcm[lead], 1000, 'speech onset follows the pre-roll');
  }],
  ['speech starting during TTS keeps its start-gate audio', () => {
    const { vad, lifecycle } = makeVad();
    feed(vad, 0.05, 31, 7);
    lifecycle.beginDesktopPlayback({});
    vad.onTtsPlaybackStarted();
    feed(vad, 0.8, 16, 1000);
    feed(vad, 0.05, 50, 0);
    const pcm = vad.takeSpeechPcm16();
    assert.equal(pcm[0], 1000, 'pre-TTS audio is dropped');
    assert(pcm.filter(v => v === 1000).length >= 16 * FRAME, 'every speech frame since the onset is kept');
  }],
  ['listen cooldown ignores speech only when no TTS session is active', () => {
    const idle = makeVad();
    idle.lifecycle.armListenCooldown();
    feed(idle.vad, 0.9, 10);
    assert.equal(idle.vad.inSpeech, false, 'TTS tail echo during cooldown is ignored');
    const speaking = makeVad();
    speaking.lifecycle.beginDesktopPlayback({});
    speaking.lifecycle.armListenCooldown();
    feed(speaking.vad, 0.9, 10);
    assert.equal(speaking.vad.inSpeech, true, 'speech during an active TTS session is heard');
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
    console.error('voice mode capture FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
    return;
  }
  console.error('voice mode capture: ' + cases.length + ' cases passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
