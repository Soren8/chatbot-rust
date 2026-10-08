(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.ChatThreadState = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  function copy(value) {
    if (Array.isArray(value)) return value.map(copy);
    if (value && typeof value === 'object') {
      var out = {};
      Object.keys(value).forEach(function (key) { out[key] = copy(value[key]); });
      return out;
    }
    return value;
  }

  function initialState(thread) {
    return { thread: thread || null, last_seq: 0, turns: [], items: {}, pending: {}, diff: null, usage: null,
      rate_limits: null, status: thread && thread.status ? thread.status : null, lost_ranges: [], stream_error: null,
      repository: null, pull_requests: [] };
  }

  function fromSnapshot(snapshot) {
    var source = snapshot || {};
    var state = initialState(source.thread || null);
    state.last_seq = Number(source.last_seq || source.head_seq || 0);
    state.turns = copy(source.turns || []);
    state.items = copy(source.items || {});
    state.pending = copy(source.pending || source.pending_requests || {});
    state.diff = copy(source.diff == null ? null : source.diff);
    state.usage = copy(source.usage == null ? null : source.usage);
    state.rate_limits = copy(source.rate_limits == null ? null : source.rate_limits);
    state.status = source.status || (source.thread && source.thread.status) || null;
    state.lost_ranges = copy(source.lost_ranges || []);
    state.repository = copy(source.repository == null ? null : source.repository);
    state.pull_requests = copy(source.pull_requests || []);
    return state;
  }

  function turnId(ev, body) { return ev.turn_id || (body.turn && body.turn.id) || null; }
  function itemId(item) { return item && item.id != null ? String(item.id) : null; }

  function decodeBase64(value) {
    if (typeof atob === 'function') {
      var binary = atob(value);
      var bytes = [];
      for (var i = 0; i < binary.length; i++) bytes.push(binary.charCodeAt(i));
      return bytes;
    }
    if (typeof Buffer !== 'undefined') return Array.from(Buffer.from(value, 'base64'));
    return [];
  }

  function decodeUtf8(bytes) {
    var text = '';
    var i = 0;
    while (i < bytes.length) {
      var first = bytes[i];
      var count = first < 0x80 ? 1 : first >= 0xC2 && first <= 0xDF ? 2 : first >= 0xE0 && first <= 0xEF ? 3 : first >= 0xF0 && first <= 0xF4 ? 4 : 1;
      if (i + count > bytes.length) break;
      var point = count === 1 ? first : first & (0x7F >> count);
      var valid = true;
      for (var j = 1; j < count; j++) {
        var next = bytes[i + j];
        if ((next & 0xC0) !== 0x80) { valid = false; break; }
        point = (point << 6) | (next & 0x3F);
      }
      if (!valid || (count === 2 && point < 0x80) || (count === 3 && point < 0x800) || (count === 4 && point < 0x10000) || point > 0x10FFFF || (point >= 0xD800 && point <= 0xDFFF)) {
        text += '�';
        i++;
      } else {
        if (point <= 0xFFFF) text += String.fromCharCode(point);
        else { point -= 0x10000; text += String.fromCharCode(0xD800 + (point >> 10), 0xDC00 + (point & 0x3FF)); }
        i += count;
      }
    }
    return { text: text, pending: bytes.slice(i) };
  }

  function reduce(input, event) {
    var state = Object.assign({}, input || initialState());
    var copied = { turns: false, items: false, pending: false, lost_ranges: false };
    function ensureTurns() { if (!copied.turns) { state.turns = state.turns.slice(); copied.turns = true; } }
    function ensureItems() { if (!copied.items) { state.items = Object.assign({}, state.items); copied.items = true; } }
    function ensurePending() { if (!copied.pending) { state.pending = Object.assign({}, state.pending); copied.pending = true; } }
    function ensureLostRanges() { if (!copied.lost_ranges) { state.lost_ranges = state.lost_ranges.slice(); copied.lost_ranges = true; } }
    function mutableItem(id) {
      ensureItems();
      var item = Object.assign({}, state.items[id]);
      if (item.delta_buffers) item.delta_buffers = Object.assign({}, item.delta_buffers);
      if (item.output_buffers) item.output_buffers = Object.assign({}, item.output_buffers);
      if (item.output_pending_bytes) item.output_pending_bytes = Object.assign({}, item.output_pending_bytes);
      if (item.summary) item.summary = item.summary.slice();
      state.items[id] = item;
      return item;
    }
    function upsertTurn(turn) {
      if (!turn || turn.id == null) return null;
      ensureTurns();
      var index = state.turns.findIndex(function (entry) { return entry.id === turn.id; });
      var entry = { id: turn.id, summary: copy(turn), item_ids: index === -1 ? [] : (state.turns[index].item_ids || []).slice() };
      if (index === -1) state.turns.push(entry);
      else state.turns[index] = entry;
      return entry;
    }
    function addItem(item, target) {
      var id = itemId(item);
      if (id == null) return;
      ensureItems();
      state.items[id] = Object.assign({}, item, { status: item.status || 'in_progress' });
      target = target || (state.turns.length ? state.turns[state.turns.length - 1].id : null);
      for (var i = 0; target != null && i < state.turns.length; i++) {
        if (state.turns[i].id === target) {
          ensureTurns();
          var entry = Object.assign({}, state.turns[i], { item_ids: (state.turns[i].item_ids || []).slice() });
          if (entry.item_ids.indexOf(id) === -1) entry.item_ids.push(id);
          state.turns[i] = entry;
          break;
        }
      }
    }

    if (!event || typeof event.seq !== 'number') return state;
    if (event.seq <= state.last_seq) return state;
    var body = event.body || event;
    var type = body.type || event.type;
    if (!type) { state.last_seq = event.seq; return state; }
    if (type === 'history_append' || type === 'history_replace') { state.last_seq = event.seq; return state; }

    switch (type) {
      case 'thread_started':
        state.thread = copy(body.thread);
        state.status = body.thread && body.thread.status || state.status;
        break;
      case 'thread_settings_changed':
        if (state.thread) state.thread = Object.assign({}, state.thread, { settings: copy(body.settings) });
        break;
      case 'thread_status_changed':
        state.status = body.status;
        if (state.thread) state.thread = Object.assign({}, state.thread, { status: body.status });
        break;
      case 'turn_started':
      case 'turn_completed': {
        var turn = upsertTurn(body.turn);
        if (type === 'turn_completed' && turn) {
          turn.item_ids.forEach(function (id) {
            if (state.items[id] && state.items[id].status === 'in_progress') mutableItem(id).status = 'completed';
          });
        }
        state.stream_error = null;
        break;
      }
      case 'item_started':
      case 'item_updated':
        addItem(body.item, turnId(event, body));
        state.stream_error = null;
        break;
      case 'item_completed': {
        addItem(body.item, turnId(event, body));
        var completedId = itemId(body.item);
        if (completedId != null && state.items[completedId]) {
          var completed = mutableItem(completedId);
          delete completed.delta_buffer;
          delete completed.delta_buffers;
          delete completed.output_buffers;
          delete completed.output_pending_bytes;
          delete completed.input_buffer;
          completed.status = body.item.status || 'completed';
        }
        state.stream_error = null;
        break;
      }
      case 'agent_message_delta':
      case 'reasoning_delta':
      case 'command_output_delta':
      case 'tool_input_delta': {
        var id = String(body.item_id);
        if (!state.items[id]) addItem({ id: id, type: 'unknown', status: 'in_progress', placeholder: true }, turnId(event, body));
        var item = mutableItem(id);
        if (type === 'agent_message_delta') {
          item.delta_buffer = (item.delta_buffer || '') + body.delta;
          if (item.type === 'agent_message') item.text = (item.text || '') + body.delta;
        } else if (type === 'reasoning_delta') {
          var index = Number(body.summary_index || 0);
          item.delta_buffers = item.delta_buffers || {};
          item.delta_buffers[index] = (item.delta_buffers[index] || '') + body.delta;
          if (item.type === 'reasoning') {
            item.summary = item.summary || [];
            item.summary[index] = (item.summary[index] || '') + body.delta;
          }
        } else if (type === 'command_output_delta') {
          var stream = body.stream;
          var combined = (item.output_pending_bytes && item.output_pending_bytes[stream] || []).concat(decodeBase64(body.chunk || ''));
          var decoded = decodeUtf8(combined);
          item.output_buffers = item.output_buffers || {};
          item.output_pending_bytes = item.output_pending_bytes || {};
          item.output_buffers[stream] = (item.output_buffers[stream] || '') + decoded.text;
          item.output_pending_bytes[stream] = decoded.pending;
        } else {
          item.input_buffer = (item.input_buffer || '') + body.delta;
        }
        state.stream_error = null;
        break;
      }
      case 'approval_requested':
        ensurePending();
        state.pending[body.request.id] = copy(body.request);
        break;
      case 'user_input_requested':
        ensurePending();
        state.pending[body.request_id] = { request_id: body.request_id, type: 'user_input_requested', questions: copy(body.questions) };
        break;
      case 'client_tool_call':
        ensurePending();
        state.pending[body.request_id] = { request_id: body.request_id, type: 'client_tool_call', tool: body.tool, arguments: copy(body.arguments) };
        break;
      case 'approval_resolved':
      case 'user_input_answered':
        ensurePending();
        delete state.pending[body.request_id];
        break;
      case 'turn_diff':
        state.diff = { unified_diff: body.unified_diff, exact: body.exact };
        break;
      case 'token_count':
        state.usage = { last: copy(body.last), total: copy(body.total), context_window: body.context_window };
        break;
      case 'rate_limits':
        state.rate_limits = copy(body.snapshot);
        break;
      case 'events_lost':
        ensureLostRanges();
        state.lost_ranges.push({ from_seq: body.from_seq, to_seq: body.to_seq });
        break;
      case 'repository_attached':
        state.repository = copy(body.repository);
        break;
      case 'pull_request_created':
        state.pull_requests = (state.pull_requests || []).concat([{ number: body.number, url: body.url, head: body.head, base: body.base }]);
        break;
      case 'stream_error':
        state.stream_error = { message: body.message, retrying_in_ms: body.retrying_in_ms, attempt: body.attempt };
        break;
      default:
        break;
    }
    state.last_seq = event.seq;
    return state;
  }

  return { initialState: initialState, fromSnapshot: fromSnapshot, reduce: reduce };
}));
