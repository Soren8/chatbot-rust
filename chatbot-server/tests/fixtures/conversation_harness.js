'use strict';
// Shared world for the conversation fixtures: the real page units from
// static/ (set context, privacy gate, history view, mutations, generation,
// session client, stream decoder, request tracker, history window) composed
// exactly as chat.js composes them, over deferred fetch/readers and fake
// jQuery/DOM leaves. Every unit reads its deps late through `env`, so a
// scenario can swap one leaf sink after the world is built.
const assert = require('node:assert/strict');
const path = require('node:path');

function loadUnits(staticDir) {
  assert(staticDir, 'usage: node <fixture> <static dir>');
  const unit = (file) => require(path.join(staticDir, file));
  const units = {
    C: unit('conversation-state.js'),
    S: unit('session-client.js'),
    D: unit('stream-decoder.js'),
    A: unit('activity-sync.js'),
    P: unit('chat-privacy.js'),
    H: unit('history-view.js'),
    M: unit('conversation-mutations.js'),
    G: unit('chat-generation.js'),
  };
  for (const [name, fn] of [
    ['C.createSetContext', units.C.createSetContext],
    ['P.createChatPrivacy', units.P.createChatPrivacy],
    ['H.createHistoryView', units.H.createHistoryView],
    ['M.createConversationMutations', units.M.createConversationMutations],
    ['G.createChatGeneration', units.G.createChatGeneration],
    ['A.createActivitySync', units.A.createActivitySync],
  ]) {
    assert.equal(typeof fn, 'function', name + ' must be exported');
  }
  return units;
}

async function flush(n) {
  for (let i = 0; i < (n || 60); i++) await Promise.resolve();
}

function abortError() {
  const e = new Error('Aborted');
  e.name = 'AbortError';
  return e;
}

function makeController() {
  const listeners = [];
  const signal = {
    aborted: false,
    addEventListener(t, f) { listeners.push(f); },
    removeEventListener() {},
  };
  return {
    signal,
    abort() {
      signal.aborted = true;
      listeners.slice().forEach((f) => { try { f(); } catch (e) {} });
    },
  };
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

function makeFake(tag) {
  const el = {
    _isFake: true,
    _tag: tag,
    _attrs: {},
    _val: '',
    _text: '',
    _classes: {},
    length: 1,
    calls: { html: [], append: [], attrSet: [], remove: 0 },
    attr(k, v) {
      if (v === undefined) return el._attrs[k];
      el._attrs[k] = v;
      el.calls.attrSet.push([k, v]);
      return el;
    },
    removeAttr(k) { delete el._attrs[k]; return el; },
    val(v) {
      if (v === undefined) return el._val;
      el._val = v;
      return el;
    },
    text(v) {
      if (v === undefined) return el._text;
      el._text = v;
      return el;
    },
    html(v) {
      if (v === undefined) return el._html || '';
      el._html = v;
      el.calls.html.push(v);
      return el;
    },
    find(sel) {
      if (el._find) return el._find(sel);
      return makeFake(tag + '>' + sel);
    },
    closest() { return el._closest || makeFake(tag + '^'); },
    prev() { return el._prev || makeFake(tag + '-'); },
    next() { return makeFake(tag + '+'); },
    last() { return el._last || el; },
    is() { return !!el._checked; },
    each(fn) { if (typeof fn === 'function') fn.call(el, 0, el); return el; },
    hasClass(c) { return !!el._classes[c]; },
    addClass(c) { el._classes[c] = true; return el; },
    removeClass(c) { delete el._classes[c]; return el; },
    prop(k, v) {
      el._props = el._props || {};
      if (v === undefined) return el._props[k];
      el._props[k] = v;
      return el;
    },
    css() { return 'none'; },
    show() { return el; },
    on() { return el; },
    append(v) { el.calls.append.push(v); return el; },
    remove() { el.calls.remove++; return el; },
    empty() { return el; },
    trigger(name) { (el.triggered = el.triggered || []).push(name); return el; },
  };
  return el;
}

function okJson(obj) {
  return {
    status: 200,
    ok: true,
    headers: { get: () => null },
    json: async () => obj,
    text: async () => JSON.stringify(obj),
    clone() { return okJson(obj); },
  };
}

function lateDeps(env) {
  return new Proxy({}, { get: (_, key) => env[key], has: (_, key) => key in env });
}

// opts.durable: use the real activity sync (durable admission) instead of
// the leaf transport fake that hands /chat and /regenerate straight to fetch.
function makeWorld(units, opts) {
  opts = opts || {};
  const { C, S, D, A, P, H, M, G } = units;
  const sel = { id: 'set-A', name: 'A', version: '5' };
  const chatRequests = C.createChatRequestTracker(makeController);
  const historyWindow = C.createHistoryWindow(40);
  const APP_DATA = {
    loggedIn: true,
    lastSetId: 'set-A',
    lastSet: 'A',
    setVersion: 5,
    autoplayTTS: false,
    userTier: 'free',
    webSearch: false,
    availableModels: [
      { provider_name: 'model-a', tier: 'free', privacy_level: 'private', search: true, search_privacy_level: 'private' },
    ],
    voiceCapabilities: { stt: { privacy_level: 'private' }, tts: { privacy_level: 'private' } },
  };
  const window = { APP_DATA, DEFAULT_SYSTEM_PROMPT: 'base prompt', voiceModeActive: false };
  const fetchCalls = [];
  function fetch(url, init) {
    const d = deferred();
    const call = { url, init, resolve: d.resolve, reject: d.reject, readers: [] };
    fetchCalls.push(call);
    const sig = init && init.signal;
    if (sig && typeof sig.addEventListener === 'function') {
      sig.addEventListener('abort', () => {
        call.aborted = true;
        d.reject(abortError());
        call.readers.forEach((r) => r.abortPending());
      });
    }
    return d.promise;
  }
  function makeStream(call) {
    const events = { cancels: [] };
    const pending = [];
    const cancelRejected = () => Promise.reject(new Error('cancelled'));
    const reader = {
      read() {
        const d = deferred();
        pending.push(d);
        const sig = call && call.init && call.init.signal;
        if (sig && sig.aborted) d.reject(abortError());
        return d.promise;
      },
      cancel() { events.cancels.push('reader'); return cancelRejected(); },
      abortPending() { pending.splice(0).forEach((d) => d.reject(abortError())); },
    };
    if (call) call.readers.push(reader);
    const body = {
      cancel() { events.cancels.push('body'); return cancelRejected(); },
      getReader() { return reader; },
    };
    return { body, reader, pending, events };
  }

  const appended = [];
  const loads = [];
  const paints = [];
  const ttsPlays = [];
  const timers = [];
  const playback = { binds: [], retargets: [], publishes: [], finishes: [] };
  const errors = [];
  let redirects = 0;
  let csrf = 'csrf-test';

  const optionFake = makeFake('option:selected');
  const userInput = makeFake('#user-input');
  const systemPromptInput = makeFake('#user-system-prompt');
  systemPromptInput._val = 'prompt A';
  const modelSelect = makeFake('#modelSelect');
  modelSelect._val = 'model-a';
  const userFake = makeFake('user-message');
  const aiFake = makeFake('ai-message');
  const textFake = makeFake('ai-message-text');
  const thinkFake = makeFake('thinking-content');
  const playButtonFake = makeFake('play-button');
  playButtonFake[0] = playButtonFake;
  aiFake._find = (s) => {
    if (String(s).includes('ai-message-text')) return textFake;
    if (String(s).includes('thinking')) return thinkFake;
    if (String(s).includes('play-button')) return playButtonFake;
    return makeFake('ai' + s);
  };
  userFake._last = userFake;
  function syncOption() {
    optionFake._attrs['data-name'] = sel.name;
    optionFake._attrs['data-version'] = sel.version;
    optionFake._text = sel.name;
  }
  syncOption();

  const setSelector = makeFake('#set-selector');
  setSelector.val = () => sel.id;
  setSelector.find = () => optionFake;
  const selectors = {
    '#user-input': userInput,
    '#user-system-prompt': systemPromptInput,
    '#modelSelect': modelSelect,
    '#set-selector': setSelector,
    '#set-selector option:selected': optionFake,
    '#chat-content .message.user-message': userFake,
    '.ai-message:last-child': aiFake,
  };
  function $(s) {
    if (s && s._isFake) return s;
    if (typeof s !== 'string') return makeFake('obj');
    if (s.startsWith('<')) return makeFake(s);
    if (!selectors[s]) selectors[s] = makeFake(s);
    return selectors[s];
  }

  const sessionClient = S.createSessionClient({
    getLoggedIn: () => !!window.APP_DATA.loggedIn,
    getCsrfToken: () => csrf,
    setCsrfToken: (t) => { csrf = t; },
    redirectHome: () => { redirects++; },
    sleep: () => Promise.resolve(),
    fetchImpl: (url, init) => fetch(url, init),
  });

  const env = {};
  const deps = lateDeps(env);
  // Leaf transport fake for rendering/fencing scenarios: /chat and
  // /regenerate go straight to fetch, and a completed live stream advances
  // the version like the sync owner's authoritative settlement.
  const leafActivitySync = {
    request: (url, init) => fetch(url, init),
    generationResponse: async (kind, init) => {
      const initiatingSet = APP_DATA.lastSetId;
      const initiatingSeq = chatRequests.seq();
      const response = await fetch('/' + kind, init);
      if (response.ok && response.body) {
        const getReader = response.body.getReader.bind(response.body);
        response.body.getReader = () => {
          const reader = getReader();
          return { cancel: () => reader.cancel(), read: async () => {
            const chunk = await reader.read();
            if (chunk.done && initiatingSet === APP_DATA.lastSetId && chatRequests.isLive(initiatingSeq)) APP_DATA.setVersion++;
            return chunk;
          } };
        };
      }
      return response;
    },
    queued: () => null,
    interrupted: () => false,
    navigate() {},
    stop: () => Promise.resolve(),
    recover: () => Promise.resolve(),
  };
  const durableTimers = [];
  const activitySync = opts.durable
    ? A.createActivitySync({
      fetch: (url, init) => fetch(url, init),
      sleep: async () => {},
      setTimeout: (fn) => { durableTimers.push(fn); return durableTimers.length; },
      clearTimeout: () => {},
      refreshSession: () => sessionClient.refreshSession(),
      refreshCsrfInit: (init) => sessionClient.refreshCsrfInit(init),
      headers: () => sessionClient.withCsrf({ 'Content-Type': 'application/json' }),
    })
    : leafActivitySync;

  const domDocument = {
    hidden: false,
    querySelectorAll: () => env.__domList,
    getElementById: () => null,
    createDocumentFragment: () => ({ children: [], appendChild(n) { this.children.push(n); return n; } }),
  };

  Object.assign(env, {
    __domList: [],
    $,
    document: domDocument,
    querySelectorAll: (s) => env.document.querySelectorAll(s),
    isDocumentHidden: () => !!env.document.hidden,
    conversationState: C,
    streamDecoder: D,
    historyWindow,
    chatRequests,
    activitySync,
    voiceLifecycle: { isTtsActive: () => false, getCurrentButton: () => null },
    console: { error(...a) { errors.push(a.map(String).join(' ')); }, debug() {}, log() {} },
    getAppData: () => window.APP_DATA,
    ensureAppData: () => window.APP_DATA,
    getDefaultSystemPrompt: () => window.DEFAULT_SYSTEM_PROMPT,
    isVoiceModeActive: () => !!window.voiceModeActive,
    withCsrf: (h) => sessionClient.withCsrf(h),
    withCsrfAsync: (h) => sessionClient.withCsrfAsync(h),
    request: (url, init) => env.activitySync.request(url, init),
    refreshSession: () => sessionClient.refreshSession(),
    redirectHomeOnAuthFailure: () => sessionClient.redirectHomeOnAuthFailure(),
    handle401OrRetry: (r, retry) => sessionClient.handle401OrRetry(r, retry),
    sessionExpiredSendMessage: S.SESSION_EXPIRED_SEND_MSG,
    // set context (chat.js selection adapters)
    selectorValue: () => setSelector.val(),
    selectedOption: () => ({ name: optionFake._attrs['data-name'], text: optionFake._text, value: setSelector.val() }),
    syncSelectedOptionVersion: (v) => { optionFake._attrs['data-version'] = String(v); },
    currentGen: () => historyWindow.snapshot().setGen,
    isLiveGen: (gen) => historyWindow.isLiveGen(gen),
    isLiveSeq: (seq) => chatRequests.isLive(seq),
    // leaf DOM/render/playback sinks
    appendMessage: (m, c, p) => { appended.push({ message: m, className: c, pairIndex: p }); return makeFake('appended'); },
    getLoadSets: () => (b) => { loads.push(b); return Promise.resolve(); },
    paintFailedAiTurn: (u, t) => { paints.push(String(t)); return aiFake; },
    bindMessagePlaybackSource: (h, s) => {
      const src = { finished: false, finish() { src.finished = true; playback.finishes.push('source'); } };
      playback.binds.push(s);
      return src;
    },
    retargetMessagePlaybackSource: (h, s) => {
      const src = { finished: false, finish() { src.finished = true; playback.finishes.push('retargeted'); } };
      playback.retargets.push(s);
      return src;
    },
    publishMessagePlaybackText: (e, o, v) => { playback.publishes.push([o, v]); },
    finishMessagePlayback: () => { playback.finishes.push(true); },
    renderMarkdown: (t) => t,
    formatAiMessage: (t) => t,
    buildAiStreamChildren: () => ({}),
    buildAiErrorChildren: (m) => ({ msg: m }),
    buildAiHistoryChildren: () => ({}),
    replaceChildrenNative: () => {},
    clearLocalOnlyTurn: () => {},
    removeLocalOnlyTurn: () => {},
    isLocalOnlyTurn: () => false,
    reindexUserPairIndices: () => {},
    liveUserPairIndex: (el) => {
      const i = env.__domList.indexOf(el);
      return i < 0 ? -1 : C.userPairIndexForDomIndex(historyWindow.getOffset(), i);
    },
    startDeferredThumbs: () => {},
    scrollToBottom: () => {},
    shouldStickChatToBottom: () => false,
    setGeneratingState: () => {},
    syncSendButtonState: () => {},
    playMessageTts: (b) => { ttsPlays.push(b); },
    primeDesktopTtsAudioFromGesture: () => {},
    setTimeout: (fn) => { timers.push(fn); return timers.length; },
    confirm: () => true,
    stopVoiceAndTts: () => {},
  });

  const setContext = C.createSetContext(deps);
  env.setContext = setContext;
  env.currentSetId = () => setContext.currentSetId();
  env.captureBinding = () => setContext.captureVoiceBinding();
  env.isLiveBinding = (b) => setContext.isLiveTargetBinding(b);
  env.noteSetVersionFromResponse = (d) => setContext.noteSetVersionFromResponse(d);
  const privacy = P.createChatPrivacy(deps);
  env.privacy = privacy;
  const historyView = H.createHistoryView(deps);
  env.fetchHistoryPair = (i) => historyView.fetchHistoryPair(i);
  env.updateLoadOlderBar = () => historyView.updateLoadOlderBar();
  const mutations = M.createConversationMutations(deps);
  const gen = G.createChatGeneration(deps);
  env.finishLiveStreamSource = () => gen.finishLiveStreamSource();

  // Model the loaded server policy for the initially selected set.
  privacy.setLoaded({ setId: 'set-A', level: 'private' });

  return {
    sel, syncOption, env, chatRequests, historyWindow, window, APP_DATA,
    fetchCalls, fetch, makeStream, appended, loads, paints, ttsPlays, timers,
    fireTimers() { timers.splice(0).forEach((fn) => fn()); },
    playback, errors, redirects: () => redirects, csrf: () => csrf,
    setContext, privacy, historyView, mutations, gen, activitySync, $,
    userFake, aiFake, textFake, userInput, systemPromptInput, imageInput: $('#image-input'),
    // The selection-change effects chat.js applies on a set switch.
    switchTo(id, name, version) {
      sel.id = id;
      sel.name = name;
      sel.version = String(version);
      syncOption();
      APP_DATA.lastSetId = id;
      APP_DATA.lastSet = name;
      APP_DATA.setVersion = version;
      historyWindow.beginSetLoad();
      privacy.setLoaded({ setId: id, level: 'private' });
      gen.settleForSetSwitch();
    },
  };
}

function lastFetch(world) {
  return world.fetchCalls[world.fetchCalls.length - 1];
}

function fetchBody(call) {
  return JSON.parse(call.init.body);
}

function header(call, name) {
  const headers = (call.init && call.init.headers) || {};
  const key = Object.keys(headers).find((k) => k.toLowerCase() === name.toLowerCase());
  return key ? headers[key] : undefined;
}

// A durable admission response: the generation id header plus the NDJSON
// event stream the activity sync attaches to.
function durableResponse(generationId, events) {
  const lines = events.map((e, i) => JSON.stringify(Object.assign({ seq: i + 1, generation_id: generationId }, e)) + '\n');
  const encoder = new TextEncoder();
  return {
    status: 200,
    ok: true,
    headers: { get: (k) => (k === 'X-Generation-Id' ? generationId : null) },
    body: {
      getReader() {
        return {
          read: async () => (lines.length ? { done: false, value: encoder.encode(lines.shift()) } : { done: true }),
          cancel: async () => {},
        };
      },
    },
  };
}

function errorResponse(status, data) {
  return {
    status,
    ok: false,
    headers: { get: () => null },
    json: async () => data,
    text: async () => JSON.stringify(data),
  };
}

// Runs named async scenarios; a scenario that never settles fails the
// process instead of exiting quietly with an empty event loop.
function runCases(label, cases) {
  const unhandled = [];
  process.on('unhandledRejection', (e) => { unhandled.push(String((e && e.message) || e)); });
  let current = 'setup';
  process.on('exit', () => {
    if (current !== null) {
      console.error(label + ': never settled: ' + current);
      process.exitCode = 1;
    }
  });
  (async () => {
    const failures = [];
    for (const [name, fn] of cases) {
      current = name;
      try {
        await fn();
      } catch (e) {
        failures.push(name + ': ' + (e && e.stack ? e.stack : String(e)));
      }
    }
    await flush();
    current = null;
    if (unhandled.length) failures.push('unhandledRejection: ' + unhandled.join('; '));
    if (failures.length) {
      console.error(label + ' FAILED:\n' + failures.join('\n'));
      process.exitCode = 1;
      return;
    }
    console.error(label + ': ' + cases.length + ' scenarios passed');
  })().catch((e) => { console.error(e); process.exitCode = 1; });
}

module.exports = {
  loadUnits, flush, makeFake, makeWorld, okJson, lastFetch, fetchBody, header,
  durableResponse, errorResponse, deferred, runCases,
};
