(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.ChatVoiceStream = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Live speech recognition: sends 16 kHz microphone audio to /stt/stream
  // while the user speaks. Streaming only shortens the wait for the text. The
  // caller keeps the recording, and uploads it to /stt when finish() rejects.
  // - isEnabled: () => bool (the STT provider streams and may be used now)
  // - createSocket: () => WebSocket-like connection to /stt/stream
  // - startMessage: (binding) => { csrf_token, set_id? | remote_session_id? }
  // - setTimeout/clearTimeout: timer adapters
  // - log: (message) => void
  // No window/document access inside.

  var BATCH_SAMPLES = 1600;
  // Two seconds of unsent audio at the end of speech: the uplink cannot carry
  // raw audio, and a compressed upload is faster.
  var MAX_BACKLOG_BYTES = 64000;
  // A socket still not open at the end of speech is probably held up by a proxy
  // that does not forward WebSockets, so the upload starts almost at once.
  var LATE_OPEN_TIMEOUT_MS = 500;
  var FINISH_TIMEOUT_MS = 5000;
  var OPEN = 1;

  function toPcm16(samples) {
    if (samples instanceof Int16Array) return samples;
    var out = new Int16Array(samples.length);
    for (var i = 0; i < samples.length; i++) {
      var s = Math.max(-1, Math.min(1, samples[i]));
      out[i] = s < 0 ? s * 0x8000 : s * 0x7fff;
    }
    return out;
  }

  function createSpeechStreams(deps) {
    var live = new Set();

    // Returns { push(samples), finish() -> Promise<text>, abort() }, or null
    // when streaming is unavailable. Samples are Int16 or Float32.
    function open(binding, onText) {
      if (!deps.isEnabled()) return null;
      var socket;
      try {
        socket = deps.createSocket();
      } catch (err) {
        deps.log('speech stream unavailable: ' + (err && err.message));
        return null;
      }
      var unsent = [];
      var pending = [];
      var pendingSamples = 0;
      var pushed = false;
      var finishing = false;
      var closed = false;
      var failure = null;
      var transcript = null;
      var waiter = null;
      var timer = null;

      function close() {
        closed = true;
        unsent = [];
        pending = [];
        if (timer !== null) deps.clearTimeout(timer);
        timer = null;
        live.delete(stream);
        try { socket.close(); } catch (e) { /* already closed */ }
      }

      function fail(message) {
        if (closed) return;
        failure = new Error(message);
        deps.log('speech stream failed: ' + message);
        close();
        if (waiter) waiter.reject(failure);
      }

      function failAfter(ms, message) {
        if (timer !== null) deps.clearTimeout(timer);
        timer = deps.setTimeout(function () { fail(message); }, ms);
      }

      function send(data) {
        if (socket.readyState !== OPEN) { unsent.push(data); return; }
        try { socket.send(data); } catch (err) { fail('send failed'); }
      }

      function flush() {
        if (!pendingSamples) return;
        var bytes = new DataView(new ArrayBuffer(pendingSamples * 2));
        var offset = 0;
        pending.forEach(function (chunk) {
          for (var i = 0; i < chunk.length; i++, offset += 2) bytes.setInt16(offset, chunk[i], true);
        });
        pending = [];
        pendingSamples = 0;
        send(bytes.buffer);
      }

      socket.onopen = function () {
        if (closed) return;
        if (finishing) failAfter(FINISH_TIMEOUT_MS, 'timed out');
        var start;
        try {
          start = Object.assign({ type: 'start' }, deps.startMessage(binding));
        } catch (err) {
          fail('no session');
          return;
        }
        var queued = unsent;
        unsent = [];
        send(JSON.stringify(start));
        queued.forEach(function (data) { if (!closed) send(data); });
      };
      socket.onmessage = function (event) {
        if (closed) return;
        var message;
        try { message = JSON.parse(event.data); } catch (e) { fail('bad message'); return; }
        if (message.type === 'delta') {
          if (onText) onText(message.text);
        } else if (message.type === 'done' && finishing) {
          transcript = message.text;
          close();
          waiter.resolve(transcript);
        } else {
          fail(message.error || 'unexpected message');
        }
      };
      socket.onerror = function () { fail('connection failed'); };
      socket.onclose = function () { fail('connection closed'); };

      var stream = {
        push: function (samples) {
          if (closed || finishing || !samples.length) return;
          pushed = true;
          var chunk = toPcm16(samples);
          pending.push(chunk);
          pendingSamples += chunk.length;
          if (pendingSamples >= BATCH_SAMPLES) flush();
        },
        finish: function () {
          if (failure) return Promise.reject(failure);
          if (closed || finishing) return Promise.reject(new Error('speech stream closed'));
          if (!pushed) fail('no audio captured');
          else if (socket.bufferedAmount > MAX_BACKLOG_BYTES) fail('connection too slow');
          if (failure) return Promise.reject(failure);
          finishing = true;
          return new Promise(function (resolve, reject) {
            waiter = { resolve: resolve, reject: reject };
            if (socket.readyState === OPEN) failAfter(FINISH_TIMEOUT_MS, 'timed out');
            else failAfter(LATE_OPEN_TIMEOUT_MS, 'connection did not open');
            flush();
            if (!closed) send(JSON.stringify({ type: 'finish' }));
          });
        },
        abort: function () {
          if (closed) return;
          failure = new Error('speech stream aborted');
          close();
          if (waiter) waiter.reject(failure);
        }
      };
      live.add(stream);
      return stream;
    }

    return {
      open: open,
      abortAll: function () {
        Array.from(live).forEach(function (stream) { stream.abort(); });
      }
    };
  }

  // Dictated text in an input the user may edit meanwhile. append() adds text
  // as it is recognized; settle() puts the whole transcript in place of it.
  function createDictation(input) {
    var written = '';

    function add(text) {
      var current = input.get();
      input.set(current + (text && current.trim() && !/\s$/.test(current) ? ' ' : '') + text);
    }

    return {
      append: function (text) {
        if (!written) text = text.replace(/^\s+/, '');
        if (!text) return;
        if (written) input.set(input.get() + text);
        else add(text);
        written += text;
      },
      settle: function (text) {
        var current = input.get();
        if (!written) add(text);
        else if (current.endsWith(written)) {
          input.set(current.slice(0, -written.length) + text);
        } else if (text.startsWith(written)) {
          input.set(current + text.slice(written.length));
        } else {
          add(text);
        }
        written = '';
      }
    };
  }

  // Taps a microphone MediaStream as 16 kHz samples. Resolves once audio
  // flows, to { stop() }; rejects where the browser cannot do this.
  async function tapMicrophone(deps) {
    var context = new deps.AudioContext({ sampleRate: 16000 });
    try {
      await context.audioWorklet.addModule('/static/pcm-tap-worklet.js');
      await context.resume();
      var node = new deps.AudioWorkletNode(context, 'pcm-tap', { numberOfOutputs: 0, channelCount: 1, channelCountMode: 'explicit' });
      node.port.onmessage = function (event) { deps.onSamples(event.data); };
      context.createMediaStreamSource(deps.stream).connect(node);
    } catch (err) {
      Promise.resolve(context.close()).catch(function () {});
      throw err;
    }
    return {
      stop: function () { Promise.resolve(context.close()).catch(function () {}); }
    };
  }

  return {
    createSpeechStreams: createSpeechStreams,
    createDictation: createDictation,
    tapMicrophone: tapMicrophone
  };
}));
