'use strict';
// STT upload encoding on the REAL static/native-audio.js, loaded fresh per
// case (its probe cache is per page) with a fake WebCodecs device whose
// encoder support matrix the case chooses. Server telemetry is the page's
// reportVoice global.
// usage: node voice_mode_stt_encoding_test.js <static dir>
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const dir = path.resolve(process.argv[2] || '');
const source = fs.readFileSync(path.join(dir, 'native-audio.js'), 'utf8');
const WIRE_BUDGET_BPS = 500000;

function load(device) {
  const s = { reports: [], probed: [], configured: [] };
  const ctx = {
    Blob, console: { info() {}, warn() {} }, performance, setTimeout,
    reportVoice(kind, msg) { s.reports.push(kind + ':' + msg); },
  };
  if (device) {
    class FakeAudioEncoder {
      constructor(init) { this.init = init; this.frames = 0; }
      configure(config) {
        if (device.throwOnConfigure) throw new Error('codec busy');
        this.config = config;
        s.configured.push(config);
      }
      encode(data) {
        this.frames += data.numberOfFrames;
        const bitrate = this.config.bitrate || 64000;
        const bytes = Math.ceil(bitrate * data.numberOfFrames / this.config.sampleRate / 8);
        this.init.output({ byteLength: bytes, duration: 20000, copyTo(buf) { buf.fill(0x5a); } });
      }
      flush() { return Promise.resolve(); }
      close() {}
    }
    FakeAudioEncoder.isConfigSupported = async config => {
      s.probed.push(config);
      return { supported: device.supports(config) };
    };
    ctx.AudioEncoder = FakeAudioEncoder;
    ctx.AudioData = class { constructor(init) { this.numberOfFrames = init.numberOfFrames; } close() {} };
  }
  vm.createContext(ctx);
  vm.runInContext(source, ctx, { filename: 'native-audio.js' });
  assert(ctx.NativeAudio && typeof ctx.NativeAudio.encodeAudioForStt === 'function',
    'native-audio.js must define NativeAudio.encodeAudioForStt');
  return { NativeAudio: ctx.NativeAudio, s };
}

function oneSecond(NativeAudio) {
  return new Int16Array(NativeAudio.NATIVE_MIC_SAMPLE_RATE).fill(1200);
}

async function bytesOf(blob) {
  return new Uint8Array(await blob.arrayBuffer());
}

function crc32Ogg(bytes) {
  let crc = 0;
  for (const b of bytes) {
    crc ^= b << 24;
    for (let k = 0; k < 8; k++) crc = (crc & 0x80000000) ? ((crc << 1) ^ 0x04C11DB7) : (crc << 1);
    crc >>>= 0;
  }
  return crc >>> 0;
}

function parseOggPages(bytes) {
  const pages = [];
  let off = 0;
  while (off < bytes.length) {
    assert.equal(String.fromCharCode(...bytes.slice(off, off + 4)), 'OggS', 'page capture pattern at ' + off);
    const segCount = bytes[off + 26];
    const lacing = bytes.slice(off + 27, off + 27 + segCount);
    const bodyLen = lacing.reduce((a, b) => a + b, 0);
    const headerLen = 27 + segCount;
    const page = bytes.slice(off, off + headerLen + bodyLen);
    const view = new DataView(page.buffer, page.byteOffset, page.byteLength);
    const stored = view.getUint32(22, true);
    const zeroed = page.slice();
    zeroed.fill(0, 22, 26);
    assert.equal(crc32Ogg(zeroed), stored, 'page CRC must verify');
    pages.push({ headerType: page[5], body: page.slice(headerLen) });
    off += headerLen + bodyLen;
  }
  return pages;
}

const cases = [
  ['every encoder the device is asked for stays within the 500 kbps STT budget', async () => {
    const { NativeAudio, s } = load({ supports: () => true });
    const out = await NativeAudio.encodeAudioForStt(oneSecond(NativeAudio), NativeAudio.NATIVE_MIC_SAMPLE_RATE);
    assert(s.probed.length >= 1);
    for (const config of s.probed.concat(s.configured)) {
      if (config.bitrate != null) assert(config.bitrate <= WIRE_BUDGET_BPS, JSON.stringify(config));
    }
    assert(out.blob.size * 8 <= WIRE_BUDGET_BPS, 'one second of encoded audio is ' + out.blob.size * 8 + ' bits');
  }],
  ['the WAV fallback stays within the 500 kbps STT budget', async () => {
    const { NativeAudio } = load(null);
    const out = await NativeAudio.encodeAudioForStt(oneSecond(NativeAudio), NativeAudio.NATIVE_MIC_SAMPLE_RATE);
    assert.equal(out.filename, 'recording.wav');
    assert(out.blob.size * 8 <= WIRE_BUDGET_BPS, 'one second of WAV is ' + out.blob.size * 8 + ' bits');
  }],
  ['the first AAC encoder the device accepts wins', async () => {
    const { NativeAudio, s } = load({ supports: config => config.codec === 'mp4a.40.2' });
    const out = await NativeAudio.encodeAudioForStt(oneSecond(NativeAudio), NativeAudio.NATIVE_MIC_SAMPLE_RATE);
    assert.equal(out.filename, 'recording.aac');
    assert.equal(s.configured.length, 1);
    assert.equal(s.configured[0].codec, 'mp4a.40.2');
    const bytes = await bytesOf(out.blob);
    assert.equal(bytes[0], 0xFF, 'ADTS sync word');
    assert.equal(bytes[1] & 0xF0, 0xF0, 'ADTS sync word');
  }],
  ['a device without AAC encoding uploads opus in a demuxable Ogg stream', async () => {
    const { NativeAudio, s } = load({ supports: config => config.codec === 'opus' });
    const out = await NativeAudio.encodeAudioForStt(oneSecond(NativeAudio), NativeAudio.NATIVE_MIC_SAMPLE_RATE);
    assert.equal(out.filename, 'recording.opus', 'the opus leg uploads under its own filename');
    assert.equal(out.mimeType, 'audio/ogg;codecs=opus');
    assert.deepEqual(s.configured.map(c => c.codec), ['opus']);
    assert(s.probed.some(c => c.codec === 'mp4a.40.2'), 'AAC is probed before opus');
    const pages = parseOggPages(await bytesOf(out.blob));
    assert(pages.length >= 3);
    assert.equal(pages[0].headerType, 2, 'first page begins the stream');
    assert.equal(String.fromCharCode(...pages[0].body.slice(0, 8)), 'OpusHead');
    assert.equal(String.fromCharCode(...pages[1].body.slice(0, 8)), 'OpusTags');
    assert.equal(pages[pages.length - 1].headerType, 4, 'last page ends the stream');
    assert(s.reports.some(r => /^VOICE:STT codec probe @16000Hz: .*opus-16k=yes selected=opus-16k$/.test(r)),
      'the device support matrix reaches the server: ' + s.reports.join('\n'));
  }],
  ['the codec decision and fallback reason reach the server log', async () => {
    const none = load(null);
    await none.NativeAudio.encodeAudioForStt(oneSecond(none.NativeAudio), 16000);
    assert(none.s.reports.some(r => r.startsWith('VOICE:STT codec fallback: reason=no-webcodecs')), none.s.reports.join('\n'));

    const unsupported = load({ supports: () => false });
    await unsupported.NativeAudio.encodeAudioForStt(oneSecond(unsupported.NativeAudio), 16000);
    assert(unsupported.s.reports.some(r => r.startsWith('VOICE:STT codec fallback: reason=unsupported-config')));

    const broken = load({ supports: () => true, throwOnConfigure: true });
    const out = await broken.NativeAudio.encodeAudioForStt(oneSecond(broken.NativeAudio), 16000);
    assert.equal(out.filename, 'recording.wav', 'an encoder error still uploads speech');
    assert(broken.s.reports.some(r => r.startsWith('VOICE:STT codec fallback: reason=encoder-error')));

    const aac = load({ supports: () => true });
    await aac.NativeAudio.encodeAudioForStt(oneSecond(aac.NativeAudio), 16000);
    assert(aac.s.reports.some(r => r.startsWith('VOICE:STT codec: aac bytes=')));
  }],
  ['the device probe runs once per page', async () => {
    const { NativeAudio, s } = load({ supports: config => config.codec === 'opus' });
    await NativeAudio.encodeAudioForStt(oneSecond(NativeAudio), 16000);
    const probes = s.probed.length;
    await NativeAudio.encodeAudioForStt(oneSecond(NativeAudio), 16000);
    assert.equal(s.probed.length, probes);
    assert.equal(s.configured.length, 2);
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
    console.error('voice mode STT encoding FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
    return;
  }
  console.error('voice mode STT encoding: ' + cases.length + ' cases passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
