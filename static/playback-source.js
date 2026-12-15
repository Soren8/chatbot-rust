(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.ChatPlaybackSource = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Per-message TTS playback source: answer text plus generation progress
  // for one AI message, shared by the desktop and native queues.
  //
  // Text arrives via publish() from the sites that render it; progress is
  // the bound request-tracker sequence plus an explicit finished flag.
  // isGenerating() holds only while unfinished, bound, current, and
  // generating. retarget() restarts sequence, text, and finished flag
  // atomically with a single notify. projectSpeakableText() strips think
  // blocks, falls back to visible text, sanitizes, and silences
  // Thinking.../Error placeholders; getText() caches it until the text
  // changes. No DOM access.

  function projectSpeakableText(original, fallbackVisible, sanitize) {
    var full = original || '';
    if (full) {
      full = String(full).replace(/<think>[\s\S]*?<\/think>/g, '').trim();
    }
    if (!full) {
      full = String(fallbackVisible || '').trim();
    }
    full = sanitize(full);
    if (full === 'Thinking...') return '';
    if (/^\[Error\]/.test(full) || /^Error:/.test(full)) return '';
    return full;
  }

  function createMessageSource(deps) {
    deps = deps || {};
    var sanitize = deps.sanitize;
    var isTrackerGenerating = deps.isTrackerGenerating;
    var isTrackerLive = deps.isTrackerLive;

    var original = '';
    var fallbackVisible = '';
    var finished = false;
    var projected = null;
    var boundSeq = (deps.boundSeq != null) ? deps.boundSeq : null;
    var listeners = [];

    function getText() {
      if (projected === null) projected = projectSpeakableText(original, fallbackVisible, sanitize);
      return projected;
    }

    // Event-fed progress: terminal once finished, otherwise live only while
    // the bound request sequence is still current and generating. A null
    // bound sequence (historical/settled messages) never reports generating,
    // so finished messages cannot stall on generation happening elsewhere.
    function isGenerating() {
      if (finished) return false;
      if (boundSeq == null) return false;
      if (typeof isTrackerLive === 'function' && !isTrackerLive(boundSeq)) return false;
      if (typeof isTrackerGenerating === 'function' && !isTrackerGenerating()) return false;
      return true;
    }

    function notify() {
      var pending = listeners.slice();
      for (var i = 0; i < pending.length; i++) {
        try { pending[i](); } catch (e) { /* ignore */ }
      }
    }

    function subscribe(listener) {
      if (typeof listener !== 'function') return null;
      listeners.push(listener);
      var active = true;
      return function () {
        if (!active) return;
        active = false;
        var idx = listeners.indexOf(listener);
        if (idx !== -1) listeners.splice(idx, 1);
      };
    }

    // Text event from a producing/updating site.
    function publish(next) {
      next = next || {};
      var prevOriginal = original;
      var prevFallback = fallbackVisible;
      if (next.original !== undefined) original = next.original || '';
      if (next.fallbackVisible !== undefined) fallbackVisible = next.fallbackVisible || '';
      if (original !== prevOriginal || fallbackVisible !== prevFallback) projected = null;
      notify();
    }

    // Terminal progress event: done, cancelled, or failed. Text is kept so
    // already-queued sentences drain.
    function finish() {
      finished = true;
      notify();
    }

    // Restart for a replacement generation on the same message: rebind the
    // sequence, replace the text, and clear the terminal flag together, then
    // notify once. Subscribers never observe the old text on the new
    // sequence, and a fresh queue never completes before chunks arrive.
    function retarget(seq, text) {
      boundSeq = (seq != null) ? seq : null;
      text = text || {};
      original = text.original || '';
      fallbackVisible = text.fallbackVisible || '';
      projected = null;
      finished = false;
      notify();
    }

    return {
      getText: getText,
      isGenerating: isGenerating,
      subscribe: subscribe,
      publish: publish,
      finish: finish,
      retarget: retarget
    };
  }

  // Per-message sources keyed by AI message host. bind() finishes any prior
  // source on the host so replaced sessions do not leak; retarget() restarts
  // the bound source (binding one if absent); lookup() of an unbound host
  // returns a finished, silent source; publish()/finish() on an unbound host
  // do nothing.
  function createMessageSourceRegistry(deps) {
    var sources = new WeakMap();

    function create(boundSeq) {
      return createMessageSource(deps.sourceDeps(boundSeq));
    }

    function get(host) {
      return (host && sources.get(host)) || null;
    }

    function bind(host, site) {
      site = site || {};
      var prev = get(host);
      if (prev) prev.finish();
      var source = create(site.boundSeq != null ? site.boundSeq : null);
      source.voiceBinding = deps.captureVoiceBinding();
      source.publish({ original: site.original || '', fallbackVisible: site.visible || '' });
      if (site.finished) source.finish();
      if (host) sources.set(host, source);
      return source;
    }

    function retarget(host, seq) {
      var source = get(host);
      if (!source) return bind(host, { original: '', visible: '', boundSeq: seq });
      source.retarget(seq, { original: '', fallbackVisible: '' });
      source.voiceBinding = deps.captureVoiceBinding();
      return source;
    }

    function lookup(host) {
      var source = get(host);
      if (source) return source;
      var silent = create(null);
      silent.finish();
      return silent;
    }

    function publish(host, original, visible) {
      var source = get(host);
      if (source) source.publish({ original: original || '', fallbackVisible: visible || '' });
    }

    function finish(host) {
      var source = get(host);
      if (source) source.finish();
      return source;
    }

    return {
      get: get,
      bind: bind,
      retarget: retarget,
      lookup: lookup,
      publish: publish,
      finish: finish
    };
  }

  return {
    projectSpeakableText: projectSpeakableText,
    createMessageSource: createMessageSource,
    createMessageSourceRegistry: createMessageSourceRegistry
  };
}));
