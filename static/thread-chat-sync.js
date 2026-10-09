(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) module.exports = factory();
  else root.ChatThreadChatSync = factory();
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  function textOf(input) {
    if (typeof input === 'string') return input;
    if (!Array.isArray(input)) return '';
    return input.map(function (part) { return part && typeof part.text === 'string' ? part.text : ''; }).join('');
  }

  function initialState() { return { last_seq: 0, turns: [], items: {}, timeline: [] }; }
  function clone(state) {
    return { last_seq: state.last_seq, turns: state.turns.slice(), items: Object.assign({}, state.items), timeline: state.timeline.slice() };
  }
  function reduce(state, event) {
    state = state || initialState();
    if (!event || typeof event.seq !== 'number' || event.seq <= state.last_seq) return state;
    if (event.seq !== state.last_seq + 1) return state;
    var body = event.body || event;
    var next = clone(state);
    var type = body.type || event.type;
    var turnId = event.turn_id || (body.turn && body.turn.id) || null;
    function turn(id) {
      var entry = next.turns.find(function (value) { return value.id === id; });
      if (!entry) { entry = { id: id, item_ids: [] }; next.turns.push(entry); }
      return entry;
    }
    function putItem(item, status) {
      if (!item || item.id == null) return;
      var id = String(item.id);
      next.items[id] = Object.assign({}, next.items[id] || {}, item, { status: item.status || status });
      var parent = turn(turnId);
      if (parent.item_ids.indexOf(id) === -1) parent.item_ids.push(id);
    }
    switch (type) {
      case 'turn_started':
        if (body.turn) {
          var started = turn(body.turn.id);
          Object.assign(started, body.turn);
        }
        break;
      case 'item_started': putItem(body.item, 'in_progress'); break;
      case 'item_updated': putItem(body.item, 'in_progress'); break;
      case 'item_completed': putItem(body.item, 'completed'); break;
      case 'agent_message_delta': {
        var message = next.items[String(body.item_id)];
        if (!message) { message = { id: String(body.item_id), type: 'agent_message', text: '', status: 'in_progress' }; next.items[message.id] = message; turn(turnId).item_ids.push(message.id); }
        else { message = Object.assign({}, message); next.items[message.id] = message; }
        message.text = String(message.text || '') + String(body.delta || '');
        break;
      }
      case 'turn_completed': {
        var completed = body.turn || { id: turnId };
        if (completed.id != null) Object.assign(turn(completed.id), completed);
        break;
      }
      default: break;
    }
    next.last_seq = event.seq;
    next.timeline = threadPairs(next);
    return next;
  }

  function threadPairs(state) {
    var pairs = [];
    (state.turns || []).forEach(function (turn) {
      var user = '';
      var assistant = '';
      (turn.item_ids || []).forEach(function (id) {
        var item = state.items[id];
        if (!item) return;
        if (item.type === 'user_message') user = textOf(item.content || item.text);
        if (item.type === 'agent_message') assistant += String(item.text || '');
      });
      if (user || assistant) pairs.push([user, assistant]);
    });
    return pairs;
  }

  function mergePairsAndThreads(pairs, refs, timelines) {
    var legacy = Array.isArray(pairs) ? pairs : [];
    var byIndex = Object.create(null);
    (Array.isArray(refs) ? refs : []).forEach(function (ref) {
      if (!ref || ref.thread_id == null) return;
      var after = Number(ref.after_pair_index);
      var index = Math.max(0, Math.min(legacy.length, Number.isFinite(after) ? after : legacy.length));
      (byIndex[index] || (byIndex[index] = [])).push(ref);
    });
    var merged = [];
    for (var i = 0; i <= legacy.length; i++) {
      (byIndex[i] || []).forEach(function (ref) {
        var values = timelines && timelines[ref.thread_id];
        (Array.isArray(values) ? values : []).forEach(function (pair) { merged.push({ type: 'thread', thread_id: String(ref.thread_id), pair: pair }); });
      });
      if (i < legacy.length) merged.push({ type: 'legacy', pair: legacy[i] });
    }
    return merged;
  }

  function createThreadChatSync(deps) {
    deps = deps || {};
    var fetcher = deps.fetch || fetch;
    var schedule = deps.setTimeout || setTimeout;
    var unschedule = deps.clearTimeout || clearTimeout;
    var random = deps.rng || Math.random;
    var state = initialState();
    var generation = 0;
    var controller = null;
    var retryTimer = null;
    function active(id) { return id === generation; }
    function backoff(attempt) { return random() * Math.min(30000, 500 * Math.pow(2, Math.min(attempt, 16))); }
    function close() {
      generation++;
      if (retryTimer !== null) { unschedule(retryTimer); retryTimer = null; }
      if (controller) { controller.abort(); controller = null; }
    }
    function wait(id, delay) {
      return new Promise(function (resolve) {
        if (!active(id)) { resolve(); return; }
        retryTimer = schedule(function () { retryTimer = null; resolve(); }, delay);
      });
    }
    async function run(id, threadId) {
      var attempt = 0;
      while (active(id)) {
        var abort = new AbortController();
        controller = abort;
        var reader = null;
        var gap = false;
        try {
          var response = await fetcher('/threads/' + encodeURIComponent(threadId) + '/events?after=' + encodeURIComponent(state.last_seq), { credentials: 'same-origin', signal: abort.signal, headers: { Accept: 'application/x-ndjson' } });
          if (!active(id)) return;
          if ([401, 403, 404].indexOf(response.status) !== -1) { if (deps.onError) deps.onError({ status: response.status, thread_id: threadId }); return; }
          if (!response.ok || !response.body || !response.body.getReader) throw new Error('Thread event stream unavailable');
          reader = response.body.getReader();
          var decoder = new TextDecoder();
          var buffer = '';
          var done = false;
          while (active(id) && !done) {
            var part = await reader.read();
            if (!active(id)) return;
            buffer += part.done ? decoder.decode() : decoder.decode(part.value, { stream: true });
            done = part.done;
            var lines = buffer.split('\n');
            buffer = lines.pop();
            if (done && buffer) { lines.push(buffer); buffer = ''; }
            for (var i = 0; i < lines.length; i++) {
              var line = lines[i].trim();
              if (!line) continue;
              var event = JSON.parse(line);
              if (event.type === 'heartbeat' || event.body && event.body.type === 'heartbeat') continue;
              if (event.seq <= state.last_seq) continue;
              if (event.seq !== state.last_seq + 1) { gap = true; break; }
              var next = reduce(state, event);
              if (next !== state) { state = next; if (deps.onState) deps.onState(state); }
              attempt = 0;
            }
            if (gap) break;
          }
        } catch (error) {
          if (!active(id)) return;
        } finally {
          if (reader && reader.cancel) { try { Promise.resolve(reader.cancel()).catch(function () {}); } catch (e) {} }
          if (controller === abort) controller = null;
        }
        if (!active(id)) return;
        await wait(id, gap ? 0 : backoff(attempt++));
      }
    }
    function open(threadId, initial) {
      close();
      state = initial ? Object.assign(initialState(), initial, { timeline: threadPairs(initial) }) : initialState();
      var id = generation;
      run(id, String(threadId));
      return state;
    }
    return { open: open, close: close, state: function () { return state; } };
  }

  return { initialState: initialState, reduce: reduce, threadPairs: threadPairs,
    mergePairsAndThreads: mergePairsAndThreads, createThreadChatSync: createThreadChatSync };
}));
