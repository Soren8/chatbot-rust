(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) module.exports = factory();
  else root.ChatThreadSync = factory();
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Resuming without replay needs a snapshot from GET /threads/{id}/items passed as initialState.
  // Terminal 401/403/404 responses are reported through the optional onError(error) dependency.
  function createThreadSync(deps) {
    deps = deps || {};
    var fetchImpl = deps.fetch;
    var reducer = deps.reducer;
    var rng = deps.rng || Math.random;
    var clock = deps.clock || Date.now;
    var schedule = deps.setTimeout || setTimeout;
    var unschedule = deps.clearTimeout || clearTimeout;
    var currentState = null;
    var currentThread = null;
    var generation = 0;
    var controller = null;
    var silenceTimer = null;
    var retryTimer = null;

    function backoff(attempt) { return rng() * Math.min(30000, 500 * Math.pow(2, Math.min(attempt, 16))); }
    function clearTimers() {
      if (silenceTimer !== null) { unschedule(silenceTimer); silenceTimer = null; }
      if (retryTimer !== null) { unschedule(retryTimer); retryTimer = null; }
    }
    function report(error) { if (deps.onError) deps.onError(error); }
    function active(id) { return id === generation; }
    function armSilence(id, abortController) {
      if (silenceTimer !== null) unschedule(silenceTimer);
      silenceTimer = schedule(function () {
        silenceTimer = null;
        if (active(id) && controller === abortController) abortController.abort();
      }, 15000);
    }
    function waitRetry(id, ms) {
      return new Promise(function (resolve) {
        if (!active(id)) { resolve(); return; }
        retryTimer = schedule(function () { retryTimer = null; resolve(); }, ms);
      });
    }
    async function run(id, threadId) {
      var attempt = 0;
      while (active(id)) {
        var abortController = new AbortController();
        controller = abortController;
        var reader = null;
        var retry = true;
        try {
          armSilence(id, abortController);
          var response = await fetchImpl('/threads/' + encodeURIComponent(threadId) + '/events?after_seq=' + encodeURIComponent(currentState.last_seq || 0), {
            credentials: 'same-origin', signal: abortController.signal
          });
          if (!active(id)) return;
          if (response.status === 401 || response.status === 403 || response.status === 404) {
            retry = false;
            report({ status: response.status, thread_id: threadId });
            return;
          }
          if (!response.ok || !response.body || !response.body.getReader) throw new Error('Thread event stream unavailable');
          reader = response.body.getReader();
          var decoder = new TextDecoder();
          var buffer = '';
          var ended = false;
          while (active(id) && !ended) {
            var result = await new Promise(function (resolve, reject) {
              function aborted() { var error = new Error('Thread stream aborted'); error.name = 'AbortError'; reject(error); }
              abortController.signal.addEventListener('abort', aborted, { once: true });
              reader.read().then(function (value) {
                abortController.signal.removeEventListener('abort', aborted);
                resolve(value);
              }, function (error) {
                abortController.signal.removeEventListener('abort', aborted);
                reject(error);
              });
            });
            if (!active(id)) return;
            if (result.done) {
              buffer += decoder.decode();
              ended = true;
            } else {
              buffer += decoder.decode(result.value, { stream: true });
            }
            var lines = buffer.split('\n');
            buffer = lines.pop();
            if (ended && buffer) { lines.push(buffer); buffer = ''; }
            var changed = false;
            for (var i = 0; i < lines.length; i++) {
              if (!active(id)) return;
              var line = lines[i].trim();
              if (!line) continue;
              armSilence(id, abortController);
              var event = JSON.parse(line);
              if (event.type === 'heartbeat') continue;
              var next = reducer.reduce(currentState, event);
              if (next !== currentState) {
                currentState = next;
                changed = true;
              }
              attempt = 0;
            }
            if (changed && active(id) && deps.onState) deps.onState(currentState);
          }
        } catch (error) {
          if (!active(id)) return;
          // Aborts caused by the silence timer reconnect; close() invalidates the generation.
        } finally {
          if (silenceTimer !== null) { unschedule(silenceTimer); silenceTimer = null; }
          if (reader && reader.cancel) { try { Promise.resolve(reader.cancel()).catch(function () {}); } catch (e) {} }
          if (controller === abortController) controller = null;
        }
        if (!active(id) || !retry) return;
        await waitRetry(id, backoff(attempt++));
      }
    }
    function open(threadId, initialState) {
      close();
      var id = generation;
      currentThread = String(threadId);
      currentState = initialState == null ? reducer.initialState() : initialState;
      run(id, currentThread);
      return currentState;
    }
    function close() {
      generation++;
      clearTimers();
      if (controller) { controller.abort(); controller = null; }
      currentThread = null;
    }
    return { open: open, close: close, state: function () { return currentState; } };
  }
  return { createThreadSync: createThreadSync };
}));
