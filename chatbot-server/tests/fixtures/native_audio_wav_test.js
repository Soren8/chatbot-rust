'use strict';
const done = require('./lib/settle_guard.js')('native_audio_wav_test');
// static/native-audio.js in a fresh vm context per case.
// Groups: wav (PCM16/Float32 WAV encoding, sample conversion, chunk merge,
// ADTS header) and stt-codec (encodeAudioForStt codec choice and fallbacks,
// each logged with a machine-readable reason to the console, logcat via
// nativeLog and the server via reportVoice).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const [path, group] = process.argv.slice(2);
assert(path && group, 'usage: node native_audio_wav_test.js <static/native-audio.js> <wav|stt-codec>');
const source = fs.readFileSync(path, 'utf8');

function load(globals) {
  const context = vm.createContext(Object.assign({ Blob, console }, globals));
  vm.runInContext(source, context, { filename: path });
  const audio = (globals && globals.window ? globals.window : context).NativeAudio;
  assert(audio, 'native-audio.js must expose NativeAudio');
  return audio;
}

function readText(view, offset, length) {
  return String.fromCharCode(...new Uint8Array(view.buffer, view.byteOffset + offset, length));
}

async function wavSamples(blob) {
  const bytes = new Uint8Array(await blob.arrayBuffer());
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  assert.equal(readText(view, 0, 4), 'RIFF');
  assert.equal(view.getUint32(4, true), bytes.length - 8);
  assert.equal(readText(view, 8, 4), 'WAVE');
  assert.equal(readText(view, 12, 4), 'fmt ');
  assert.equal(view.getUint32(16, true), 16);
  assert.equal(view.getUint16(20, true), 1);
  assert.equal(view.getUint16(22, true), 1);
  assert.equal(view.getUint32(24, true), 16000);
  assert.equal(view.getUint32(28, true), 32000);
  assert.equal(view.getUint16(32, true), 2);
  assert.equal(view.getUint16(34, true), 16);
  assert.equal(readText(view, 36, 4), 'data');
  assert.equal(view.getUint32(40, true), bytes.length - 44);
  return Array.from({ length: (bytes.length - 44) / 2 }, (_, i) => view.getInt16(44 + i * 2, true));
}

async function checkWav() {
  const audio = load();
  const samples = [0, 1000, -2500, 5000, -12000, 32767, -32768];
  const pcmWav = await wavSamples(audio.pcm16ToWavBlob(new Int16Array(samples), 16000));
  assert.deepEqual(pcmWav, samples, 'PCM16 samples must round-trip without amplitude clamping');
  assert.deepEqual(await wavSamples(audio.pcm16ToWavBlob(new Int16Array([1, 2, 3]), 16000)), [1, 2, 3]);

  const floatWav = await wavSamples(audio.float32ToWavBlob(new Float32Array([-1, 0, 1, -2, 2]), 16000));
  assert.deepEqual(floatWav, [-32768, 0, 32767, -32768, 32767], 'Float32 samples clamp to [-1, 1] and scale asymmetrically');

  const adts = Array.from(audio.createAdtsHeader(100, 16000, 1));
  assert.equal((adts[2] >> 2) & 0x0F, 8, 'sample-rate index for 16000 Hz');
  assert.deepEqual(adts, [0xFF, 0xF1, 0x60, 0x40, 0x0D, 0x7F, 0xFC]);

  assert.deepEqual(Array.from(audio.pcm16ToFloat32(new Int16Array([0, 32767, -32768]))), [0, 32767 / 32768, -1]);
  assert.deepEqual(Array.from(audio.mergePcm16Chunks([new Int16Array([1, 2]), new Int16Array([-3])])), [1, 2, -3]);
}

// Fake WebCodecs encoder. `mode`: ok (AAC packets), empty (no packets),
// error (flush rejects), unsupported (every config rejected).
function fakeWebCodecs(mode) {
  function AudioEncoder(init) { this.init = init; }
  AudioEncoder.isConfigSupported = async (config) => ({ supported: mode !== 'unsupported' && config.codec === 'mp4a.40.2' });
  AudioEncoder.prototype.configure = function () {};
  AudioEncoder.prototype.encode = function () {
    if (mode === 'ok') this.init.output({ byteLength: 4, duration: 64000, copyTo(buf) { buf.set([1, 2, 3, 4]); } });
  };
  AudioEncoder.prototype.flush = function () {
    return mode === 'error' ? Promise.reject(new Error('encoder exploded')) : Promise.resolve();
  };
  AudioEncoder.prototype.close = function () {};
  function AudioData() {}
  AudioData.prototype.close = function () {};
  return { AudioEncoder, AudioData };
}

async function encodeWith(globals) {
  const logs = { console: [], native: [], server: [] };
  const quietConsole = {
    info: (m) => logs.console.push(String(m)),
    warn: () => {},
    error: () => {},
    log: () => {},
  };
  const audio = load(Object.assign({
    console: quietConsole,
    nativeLog: (tag, m) => logs.native.push(tag + ' ' + m),
    reportVoice: (kind, m) => logs.server.push(kind + ' ' + m),
    performance: { now: () => 0 },
  }, globals));
  const samples = new Int16Array(2048).fill(1000);
  const result = await audio.encodeAudioForStt(samples, 16000);
  const decisions = logs.native.filter((line) => !line.includes('codec probe'));
  assert.equal(decisions.length, 1, 'exactly one codec decision per utterance: ' + JSON.stringify(logs.native));
  assert.equal(logs.console.filter((line) => !line.includes('codec probe')).length, 1, 'the decision reaches the console');
  assert.equal(logs.server.filter((line) => !line.includes('codec probe')).length, 1, 'the decision reaches the server');
  return { result, decision: decisions[0] };
}

async function checkSttCodec() {
  const wavBytes = 44 + 2048 * 2;

  {
    const { result, decision } = await encodeWith(fakeWebCodecs('ok'));
    assert.equal(result.mimeType, 'audio/aac');
    assert.equal(result.filename, 'recording.aac');
    assert.match(decision, /^VAD STT codec: aac bytes=\d+ pcmBytes=4096 ratio=[\d.]+x variant=aac-32k encodeMs=\d+$/);
  }

  const fallbacks = [
    ['no-webcodecs', {}],
    ['insecure-context', Object.assign({ window: { isSecureContext: false } }, fakeWebCodecs('ok'))],
    ['unsupported-config', fakeWebCodecs('unsupported')],
    ['empty-output', fakeWebCodecs('empty')],
    ['encoder-error', fakeWebCodecs('error')],
  ];
  for (const [reason, globals] of fallbacks) {
    const { result, decision } = await encodeWith(globals);
    assert.equal(result.mimeType, 'audio/wav', reason + ' falls back to WAV');
    assert.equal(result.blob.size, wavBytes, reason + ' sends the full WAV');
    assert(decision.startsWith('VAD STT codec fallback: reason=' + reason), reason + ' is logged with its reason: ' + decision);
    assert(decision.includes('bytes=4096'), reason + ' logs the WAV payload size: ' + decision);
  }
}

const groups = { wav: checkWav, 'stt-codec': checkSttCodec };
const run = groups[group];
assert(run, 'unknown group: ' + group);
run().then(
  () => { console.log('native-audio.js ' + group + ' ok'); done(); },
  (error) => { console.error(error); process.exitCode = 1; }
);
