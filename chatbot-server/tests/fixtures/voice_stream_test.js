'use strict';
const done = require('./lib/settle_guard.js')('voice_stream_test');
// static/voice-stream.js against a scripted /stt/stream socket.
const assert = require('node:assert/strict');
const path = require('node:path');
const VoiceStream = require(path.join(process.argv[2], 'voice-stream.js'));

function rig(opts) {
  opts = opts || {};
  const r = { sockets: [], timers: [], delays: [], texts: [] };
  r.streams = VoiceStream.createSpeechStreams({
    isEnabled: () => opts.enabled !== false,
    createSocket() {
      if (opts.blocked) throw new Error('blocked by policy');
      const socket = { readyState: 0, bufferedAmount: 0, sent: [], closed: false,
        send(data) { socket.sent.push(data); }, close() { socket.closed = true; socket.readyState = 3; },
        accept() { socket.readyState = 1; socket.onopen(); },
        reply(message) { socket.onmessage({ data: JSON.stringify(message) }); } };
      r.sockets.push(socket);
      return socket;
    },
    startMessage: (binding) => ({ csrf_token: 't', set_id: binding.setId }),
    setTimeout(fn, ms) { r.delays.push(ms); r.timers.push(fn); return r.timers.length - 1; },
    clearTimeout(id) { r.timers[id] = null; },
    log() {},
  });
  r.open = () => r.streams.open({ setId: 'A' }, text => r.texts.push(text));
  return r;
}
const audio = (count, value) => new Int16Array(count).fill(value === undefined ? 1 : value);
const controls = socket => socket.sent.filter(d => typeof d === 'string').map(d => JSON.parse(d));
const samples = socket => socket.sent.filter(d => typeof d !== 'string').reduce((sum, d) => sum + d.byteLength / 2, 0);

const cases = [
  ['audio spoken before the socket opens follows the start message and nothing is lost', async () => {
    const r = rig();
    const stream = r.open();
    stream.push(audio(1000));
    stream.push(audio(1000));
    const [socket] = r.sockets;
    assert.equal(socket.sent.length, 0);
    socket.accept();
    assert.deepEqual(JSON.parse(socket.sent[0]), { type: 'start', csrf_token: 't', set_id: 'A' });
    stream.push(audio(100));
    const finished = stream.finish();
    assert.equal(samples(socket), 2100, 'the last partial batch is sent too');
    assert.deepEqual(JSON.parse(socket.sent[socket.sent.length - 1]), { type: 'finish' });
    socket.reply({ type: 'delta', text: 'hello ' });
    socket.reply({ type: 'done', text: 'hello world' });
    assert.equal(await finished, 'hello world');
    assert.deepEqual(r.texts, ['hello ']);
    assert.equal(socket.closed, true);
    assert.equal(r.timers[0], null);
  }],
  ['speech that ends before the socket opens is still recognized', async () => {
    const r = rig();
    const stream = r.open();
    stream.push(audio(10));
    const finished = stream.finish();
    r.sockets[0].accept();
    assert.deepEqual(controls(r.sockets[0]).map(m => m.type), ['start', 'finish']);
    assert.equal(samples(r.sockets[0]), 10);
    r.sockets[0].reply({ type: 'done', text: 'hi' });
    assert.equal(await finished, 'hi');
  }],
  ['a socket that is still not open at the end of speech gives up quickly', async () => {
    const hung = rig();
    const stream = hung.open();
    stream.push(audio(1600));
    const finished = stream.finish();
    assert(hung.delays[0] <= 500, 'waits ' + hung.delays[0] + ' ms for the socket');
    hung.timers[0]();
    await assert.rejects(finished, /did not open/);
    assert.equal(hung.sockets[0].closed, true);

    const late = rig();
    const recovered = late.open();
    recovered.push(audio(1600));
    const text = recovered.finish();
    late.sockets[0].accept();
    assert.equal(late.timers[0], null, 'the short wait ends when the socket opens');
    assert.equal(late.delays[1], 5000, 'the transcript gets the full wait');
    late.sockets[0].reply({ type: 'done', text: 'hi' });
    assert.equal(await text, 'hi');
    assert.equal(late.timers[1], null);

    const open = rig();
    const ready = open.open();
    open.sockets[0].accept();
    ready.push(audio(1600));
    ready.finish().catch(() => {});
    assert.deepEqual(open.delays, [5000]);
  }],
  ['float samples are clamped little-endian PCM16', async () => {
    const r = rig();
    const stream = r.open();
    r.sockets[0].accept();
    stream.push(new Float32Array(1600).fill(-2));
    const view = new DataView(r.sockets[0].sent[1]);
    assert.equal(view.getInt16(0, true), -32768);
  }],
  ['every failure rejects finish so that the caller uploads the recording', async () => {
    const failures = {
      'server error': s => s.reply({ type: 'error', error: 'privacy_restricted' }),
      'connection error': s => s.onerror(),
      'server close': s => s.onclose(),
      'bad message': s => s.onmessage({ data: 'x' }),
      'transcript before the end of speech': s => s.reply({ type: 'done', text: 'x' }),
      'slow uplink': s => { s.bufferedAmount = 64001; },
    };
    for (const [name, failNow] of Object.entries(failures)) {
      const r = rig();
      const stream = r.open();
      r.sockets[0].accept();
      stream.push(audio(1600));
      failNow(r.sockets[0]);
      stream.push(audio(1600));
      await assert.rejects(stream.finish(), undefined, name);
      assert.equal(r.sockets[0].closed, true, name);
    }
    const late = rig();
    const stream = late.open();
    late.sockets[0].accept();
    stream.push(audio(1600));
    const finished = stream.finish();
    late.timers[0]();
    await assert.rejects(finished, /timed out/);
    await assert.rejects(rig().open().finish(), /no audio/);
  }],
  ['streaming that is off or blocked opens nothing', () => {
    const off = rig({ enabled: false });
    assert.equal(off.open(), null);
    assert.equal(off.sockets.length, 0);
    assert.equal(rig({ blocked: true }).open(), null);
  }],
  ['abort closes the socket, stops text and rejects a pending finish', async () => {
    const r = rig();
    const stream = r.open();
    const other = r.open();
    r.sockets.forEach(s => s.accept());
    stream.push(audio(1600));
    const finished = stream.finish();
    r.streams.abortAll();
    await assert.rejects(finished, /aborted/);
    await assert.rejects(other.finish(), /aborted/);
    r.sockets[0].reply({ type: 'delta', text: 'late' });
    assert.deepEqual(r.texts, []);
    assert(r.sockets.every(s => s.closed));
  }],
  ['dictated text follows what is typed and the final transcript replaces it', () => {
    let value = 'note:';
    const make = () => VoiceStream.createDictation({ get: () => value, set: (v) => { value = v; } });
    let dictation = make();
    dictation.append(' hello');
    dictation.append(' word');
    assert.equal(value, 'note: hello word');
    dictation.settle('Hello world.');
    assert.equal(value, 'note: Hello world.');

    value = '';
    dictation = make();
    dictation.append('one two');
    value = 'One two (edited)';
    dictation.settle('one two three');
    assert.equal(value, 'One two (edited) three', 'edits made meanwhile are kept');

    value = 'typed';
    make().settle('uploaded');
    assert.equal(value, 'typed uploaded');
    make().settle('');
    assert.equal(value, 'typed uploaded');
  }],
  ['the microphone tap delivers samples and closes on failure', async () => {
    const got = [];
    let context;
    const deps = fail => ({
      AudioContext: class {
        constructor(options) {
          this.options = options; this.closed = false; context = this;
          this.audioWorklet = { addModule: async () => { if (fail) throw new Error('no worklet'); } };
        }
        async resume() {}
        async close() { this.closed = true; }
        createMediaStreamSource() { return { connect(node) { node.port.onmessage({ data: 'samples' }); } }; }
      },
      AudioWorkletNode: class { constructor() { this.port = {}; } },
      stream: {}, onSamples: data => got.push(data),
    });
    const tap = await VoiceStream.tapMicrophone(deps(false));
    assert.equal(context.options.sampleRate, 16000);
    assert.deepEqual(got, ['samples']);
    tap.stop();
    assert.equal(context.closed, true);
    await assert.rejects(VoiceStream.tapMicrophone(deps(true)), /no worklet/);
    assert.equal(context.closed, true);
  }],
];

(async () => {
  for (const [name, fn] of cases) {
    try { await fn(); } catch (error) { console.error('FAILED ' + name); throw error; }
  }
  console.log('voice stream: ' + cases.length + ' cases passed');
})().then(done).catch(error => { console.error(error); process.exitCode = 1; });
