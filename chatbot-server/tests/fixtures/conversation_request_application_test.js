'use strict';
// Composed request-application tests over the actual chat.js adapters.
//
// The real named functions are read out of static/chat.js and evaluated in a
// vm sandbox wired with the real owners (request tracker, history window,
// stream decoder, session client) and deferred fetch/readers. Only leaf
// DOM/render/playback sinks are stubbed. A set switch mid-flight must settle
// the old ownership without touching the new selection, and a replacement
// request must stay usable.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const chatPath = process.argv[2];
const convPath = process.argv[3];
const sessPath = process.argv[4];
const decPath = process.argv[5];
assert(
  chatPath && convPath && sessPath && decPath,
  'usage: node conversation_request_application_test.js <static/chat.js> <static/conversation-state.js> <static/session-client.js> <static/stream-decoder.js>'
);
const C = require(convPath);
const S = require(sessPath);
const D = require(decPath);
const chatSrc = fs.readFileSync(chatPath, 'utf8');

const unhandled = [];
process.on('unhandledRejection', (e) => { unhandled.push(String((e && e.message) || e)); });

async function flush(n) {
  for (let i = 0; i < (n || 60); i++) await Promise.resolve();
}

function abortError() {
  const e = new Error('Aborted');
  e.name = 'AbortError';
  return e;
}

// Bounded explicit slices: [startAnchor, endAnchor) spans evaluated as-is.
// Both anchors are verified present and ordered, and every slice must parse,
// so a shifted source fails loudly instead of testing the wrong code.
const slices = [
  ['function redirectHomeOnAuthFailure() {', 'try {\n  var appRoot = document.getElementById'],
  ['function refreshSession() {', 'function historyImageUrl(pairIndex, imageIndex) {'],
  ['function withCsrf(headers) {', 'var historyWindow = ChatConversationState.createHistoryWindow'],
  ['function liveUserPairIndex(userMessageElement) {', 'function isLocalOnlyTurn(el) {'],
  ['function syncSelectedOptionVersion(version) {', 'function noteSetVersionFromRead(data) {'],
  ['function submitResetChat(isRetry, capturedTarget, capturedGen) {', 'function submitRenameSet(setId, oldName, newName, isRetry, capturedTarget, capturedGen) {'],
  ['function captureMemoryBinding(target, gen) {', 'function finishChatRequest(seq) {'],
  ['function submitRenameSet(setId, oldName, newName, isRetry, capturedTarget, capturedGen) {', 'function showEncKeyGateLoading(message) {'],
  ['function isSupportedChatImageFile(file) {', '// Build the user-message display node'],
  ['let loadedPrivacy = null;', 'function refreshPrivacyControls() {'],
  ['async function response401Message(response) {', 'function logoutThisComputer() {'],
  ['function mountChatMessage(hostEl, mountOpts) {', 'function appendSetsLoadError(errorText) {'],
  ['var recoveredActivity = null;', 'function recoverActivity() {'],
  ['function fetchHistoryPair(pairIndex, extra) {', 'function sizeEditTextarea(textarea) {'],
  ['function beginChatRequest() {', '// Sanitize raw markdown text for TTS'],
  ['function combinedAiOriginal(fullVisibleText, fullThinkingText) {', 'function getDomPlainText(element) {'],
  ['window.regenerateMessage = function regenerateMessage(button) {', 'function handleDeleteMessage(buttonElement, isRetry, capturedTarget, capturedGen) {'],
  ['function handleDeleteMessage(buttonElement, isRetry, capturedTarget, capturedGen) {', '// Fork the conversation at a user turn'],
  ['function handleForkMessage(buttonElement, isRetry, capturedTarget, capturedGen) {', '// Long press logic for delete button'],
  ['function saveSystemPromptNow(sysPromptText, isRetry, capturedTarget, capturedGen) {', 'window.sendMessage = sendMessage;'],
];

function loadSlice(startAnchor, endAnchor) {
  const start = chatSrc.indexOf(startAnchor);
  assert(start !== -1, 'chat.js must contain ' + startAnchor);
  const end = chatSrc.indexOf(endAnchor, start + startAnchor.length);
  assert(end !== -1 && end > start, 'chat.js slice end missing after ' + startAnchor);
  const src = chatSrc.slice(start, end);
  try {
    new vm.Script(src);
  } catch (e) {
    assert.fail('chat.js slice [' + startAnchor + ' .. ' + endAnchor + '] is not valid JS: ' + e.message);
  }
  return src;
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
    trigger() { return el; },
  };
  return el;
}

function okJson(obj) {
  return {
    status: 200,
    ok: true,
    json: async () => obj,
    text: async () => JSON.stringify(obj),
    clone() { return okJson(obj); },
  };
}

function makeWorld() {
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
      {
        provider_name: 'model-a',
        tier: 'free',
        privacy_level: 'private',
        search: true,
        search_privacy_level: 'private',
      },
    ],
    voiceCapabilities: {
      stt: { privacy_level: 'private' },
      tts: { privacy_level: 'private' },
    },
  };
  const window = {
    APP_DATA,
    CSRF_TOKEN: 'csrf-test',
    DEFAULT_SYSTEM_PROMPT: 'base prompt',
    location: { href: '' },
    voiceModeActive: false,
  };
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
  const regenCalls = [];

  const optionFake = makeFake('option:selected');
  const sendButton = makeFake('#send-button');
  const userInput = makeFake('#user-input');
  const systemPromptInput = makeFake('#user-system-prompt');
  systemPromptInput._val = 'prompt A';
  const modelSelect = makeFake('#modelSelect');
  modelSelect._val = 'model-a';
  const imageInput = makeFake('#image-input');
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
    '#user-memory': makeFake('#user-memory'),
    '#modelSelect': modelSelect,
    '#web-search-toggle': makeFake('#web-search-toggle'),
    '#check-save-thoughts': makeFake('#check-save-thoughts'),
    '#check-send-thoughts': makeFake('#check-send-thoughts'),
    '#check-repeat-system-prompt': makeFake('#check-repeat-system-prompt'),
    '#set-selector': setSelector,
    '#set-selector option:selected': optionFake,
    '#send-button': sendButton,
    '#image-input': imageInput,
    '#chat-content .message.user-message': userFake,
    '.ai-message:last-child': aiFake,
    '#chat-content': makeFake('#chat-content'),
  };
  function $(s) {
    if (s && s._isFake) return s;
    if (typeof s !== 'string') return makeFake('obj');
    return selectors[s] || makeFake(s);
  }

  const sessionClient = S.createSessionClient({
    getLoggedIn: () => !!window.APP_DATA.loggedIn,
    getCsrfToken: () => csrf,
    setCsrfToken: (t) => { csrf = t; },
    redirectHome: () => { redirects++; },
    sleep: () => Promise.resolve(),
    fetchImpl: (url, init) => fetch(url, init),
  });

  const box = {
    console: { error(e) { errors.push(String(e)); }, debug() {}, log() {} },
    window,
    document: { querySelectorAll: () => box.__domList || [], getElementById: () => null },
    __domList: [],
    $,
    fetch,
    ChatConversationState: C,
    ChatSessionClient: S,
    ChatStreamDecoder: D,
    sessionClient,
    // This adapter fixture tests rendering/fencing, not wire admission; transport
    // behavior (including durable recovery) is covered by activity_sync_test.js.
    activitySync: {
      request: (url, init) => fetch(url, init),
      generationResponse: async (kind, init) => {
        const initiatingSet = APP_DATA.lastSetId;
        const initiatingSeq = chatRequests.seq();
        const response = await fetch('/' + kind, init);
        // Model the sync owner's authoritative settlement, rather than the
        // retired renderer-local version bump, in this leaf transport fake.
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
      recover: () => Promise.resolve()
    },
    discoverActivity: () => Promise.resolve(),
    voiceLifecycle: { isTtsActive: () => false, getCurrentButton: () => null },
    TextDecoder,
    TextEncoder,
    setTimeout: (fn) => { timers.push(fn); return timers.length; },
    clearTimeout: () => {},
    Promise,
    SESSION_EXPIRED_SEND_MSG: S.SESSION_EXPIRED_SEND_MSG,
    pendingImageData: null,
    pendingImagePreview: null,
    liveStreamPlaybackSource: null,
    chatRequests,
    historyWindow,
    appendMessage: (m, c, p) => { appended.push({ message: m, className: c, pairIndex: p }); return makeFake('appended'); },
    loadSets: (b) => { loads.push(b); return Promise.resolve(); },
    paintFailedAiTurn: (u, t) => { paints.push(String(t)); return aiFake; },
    bindMessagePlaybackSource: (h, s) => {
      const src = { finished: false, finish() { src.finished = true; playback.finishes.push('source'); } };
      playback.binds.push(s);
      return src;
    },
    retargetMessagePlaybackSource: (h, s) => { playback.retargets.push(s); return {}; },
    publishMessagePlaybackText: (e, o, v) => { playback.publishes.push([o, v]); },
    finishMessagePlayback: () => { playback.finishes.push(true); },
    renderMarkdown: (t) => t,
    buildAiStreamChildren: () => ({}),
    buildAiErrorChildren: (m) => ({ msg: m }),
    replaceChildrenNative: () => {},
    markLocalOnlyTurn: () => {},
    clearLocalOnlyTurn: () => {},
    removeLocalOnlyTurn: () => {},
    reindexUserPairIndices: () => {},
    scrollToBottom: () => {},
    shouldStickChatToBottom: () => false,
    // Leaf DOM sink: control-state projection with no request-ownership role.
    refreshPrivacyControls: () => {},
    playMessageTts: (b) => { ttsPlays.push(b); },
    primeDesktopTtsAudioFromGesture: () => {},
    activeSetName: () => sel.name,
  };
  box.window.sendMessage = function () {};
  box.window.performRegeneration = function () { regenCalls.push(Array.from(arguments)); };
  const ctx = vm.createContext(box);

  for (const [startAnchor, endAnchor] of slices) {
    vm.runInContext(loadSlice(startAnchor, endAnchor), ctx);
  }
  // Model the loaded server privacy policy for the initially selected set,
  // so the real eligibility chain authorizes sends (search toggle stays off).
  vm.runInContext('loadedPrivacy = ({ setId: "set-A", level: "private" });', ctx);
  // The regen slice assigns window handlers; expose bare aliases for direct
  // calls, then point the window entry at the submit spy for the pair tests.
  vm.runInContext('var regenerateMessage = window.regenerateMessage; var performRegeneration = window.performRegeneration;', ctx);
  box.window.performRegeneration = function () { regenCalls.push(Array.from(arguments)); };

  const world = {
    sel,
    syncOption,
    chatRequests,
    historyWindow,
    window,
    APP_DATA,
    fetchCalls,
    fetch,
    makeStream,
    appended,
    loads,
    paints,
    ttsPlays,
    timers,
    fireTimers() { timers.splice(0).forEach((fn) => fn()); },
    playback,
    errors,
    regenCalls,
    redirects: () => redirects,
    ctx,
    userFake,
    aiFake,
    textFake,
    userInput,
    systemPromptInput,
    sendButton,
    imageInput,
    switchTo(id, name, version) {
      sel.id = id;
      sel.name = name;
      sel.version = String(version);
      syncOption();
      APP_DATA.lastSetId = id;
      APP_DATA.lastSet = name;
      APP_DATA.setVersion = version;
      // Model the policy load for the newly selected set, as production does.
      vm.runInContext('loadedPrivacy = ({ setId: ' + JSON.stringify(id) + ', level: "private" });', ctx);
      historyWindow.beginSetLoad();
      vm.runInContext('settleChatRequestForSetSwitch()', ctx);
    },
  };
  return world;
}

function lastFetch(world) {
  return world.fetchCalls[world.fetchCalls.length - 1];
}

function fetchBody(call) {
  return JSON.parse(call.init.body);
}

async function scenarioChatSwitch() {
  const w = makeWorld();
  w.userInput._val = 'hello A';
  vm.runInContext('sendMessage({ message: "hello A" })', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'chat-switch: one request sent');
  const first = lastFetch(w);
  assert.equal(first.url, '/chat', 'chat-switch: posts to /chat');
  assert.deepEqual(
    { set_id: fetchBody(first).set_id, message: fetchBody(first).message },
    { set_id: 'set-A', message: 'hello A' },
    'chat-switch: body targets the initiating set'
  );
  assert.equal(w.chatRequests.isGenerating(), true, 'chat-switch: request generates');

  // Headers arrive only after the switch to B.
  w.switchTo('set-B', 'B', 3);
  assert.equal(w.chatRequests.isGenerating(), false, 'chat-switch: switch settles the old ownership');
  assert.equal(first.init.signal.aborted, true, 'chat-switch: switch aborts the old fetch');
  const stream = w.makeStream(first);
  first.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  assert(
    !w.appended.some((a) => a.className === 'ai-message'),
    'chat-switch: delayed headers append nothing into B'
  );

  // A replacement request in B stays fully usable.
  w.userInput._val = 'hi B';
  vm.runInContext('sendMessage({ message: "hi B" })', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 2, 'chat-switch: replacement sends');
  const second = lastFetch(w);
  assert.equal(fetchBody(second).set_id, 'set-B', 'chat-switch: replacement targets B');
  const stream2 = w.makeStream(second);
  second.resolve({ status: 200, ok: true, body: stream2.body });
  await flush();
  assert(w.appended.some((a) => a.className === 'ai-message'), 'chat-switch: replacement appends');
  const enc = new TextEncoder();
  stream2.pending[0].resolve({ done: false, value: enc.encode('Hello. ') });
  await flush();
  assert(w.textFake.calls.html.length > 0, 'chat-switch: replacement chunks render');
  stream2.pending[1].resolve({ done: true, value: enc.encode('') });
  await flush();
  assert.equal(w.APP_DATA.setVersion, 4, 'chat-switch: replacement advances B');
  assert.equal(w.historyWindow.snapshot().total, 1, 'chat-switch: replacement accounts B');
  assert.equal(w.chatRequests.isGenerating(), false, 'chat-switch: replacement settles');
  assert(w.loads.length > 0, 'chat-switch: replacement refreshes the set list');
}

async function scenarioChatQueuedHeaders() {
  const w = makeWorld();
  w.userInput._val = 'B DRAFT';
  w.imageInput._val = 'picked.png';
  w.userFake._attrs['data-local-only'] = '1';
  w.ctx.pendingImageData = 'IMGDATA';
  w.ctx.pendingImagePreview = { remove() {} };
  vm.runInContext('sendMessage({ message: "hello A" })', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'queued-headers: request sent');
  const first = lastFetch(w);
  // Headers resolve, but the switch lands before the microtask runs; an
  // abort cannot unresolve the already-resolved fetch.
  first.resolve({ status: 200, ok: true, body: w.makeStream(first).body });
  w.switchTo('set-B', 'B', 3);
  await flush();
  assert.equal(w.userInput._val, 'B DRAFT', 'queued-headers: B draft untouched');
  assert.equal(w.imageInput._val, 'picked.png', 'queued-headers: B attachment untouched');
  assert.equal(w.ctx.pendingImageData, 'IMGDATA', 'queued-headers: image payload retained');
  assert.notEqual(w.ctx.pendingImagePreview, null, 'queued-headers: preview retained');
  assert.equal(w.userFake._attrs['data-local-only'], '1', 'queued-headers: ghost flag retained');
  assert(!w.appended.some((a) => a.className === 'ai-message'), 'queued-headers: no bubble into B');

  // Same-set control still clears after live headers.
  const v = makeWorld();
  v.userInput._val = 'draft';
  v.imageInput._val = 'picked.png';
  vm.runInContext('sendMessage({ message: "hi" })', v.ctx);
  await flush();
  const vf = lastFetch(v);
  const vstream = v.makeStream(vf);
  vf.resolve({ status: 200, ok: true, body: vstream.body });
  await flush();
  assert.equal(v.userInput._val, '', 'queued-headers: live headers clear the draft');
  assert.equal(v.imageInput._val, '', 'queued-headers: live headers clear the attachment');
  assert.equal(v.ctx.pendingImageData, null, 'queued-headers: live headers clear the payload');
  assert(v.appended.some((a) => a.className === 'ai-message'), 'queued-headers: live headers append');
}

async function scenarioChatAutoplayTimer() {
  const w = makeWorld();
  w.APP_DATA.autoplayTTS = true;
  w.userInput._val = 'hello A';
  vm.runInContext('sendMessage({ message: "hello A" })', w.ctx);
  await flush();
  const first = lastFetch(w);
  first.resolve({ status: 200, ok: true, body: w.makeStream(first).body });
  await flush();
  assert.equal(w.timers.length, 1, 'chat-timer: autoplay schedules one timer');
  w.switchTo('set-B', 'B', 3);
  w.fireTimers();
  await flush();
  assert.equal(w.ttsPlays.length, 0, 'chat-timer: queued A timer never plays into B');

  const v = makeWorld();
  v.APP_DATA.autoplayTTS = true;
  v.userInput._val = 'hi';
  vm.runInContext('sendMessage({ message: "hi" })', v.ctx);
  await flush();
  const vf = lastFetch(v);
  vf.resolve({ status: 200, ok: true, body: v.makeStream(vf).body });
  await flush();
  v.fireTimers();
  await flush();
  assert.equal(v.ttsPlays.length, 1, 'chat-timer: live timer plays');
}

async function scenarioRegenAutoplayTimer() {
  const w = makeWorld();
  w.APP_DATA.autoplayTTS = true;
  w.ctx.__ai = w.aiFake;
  w.ctx.__utext = 'q';
  w.ctx.__pair = 0;
  vm.runInContext('performRegeneration(__ai, __utext, __pair)', w.ctx);
  assert.equal(w.timers.length, 1, 'regen-timer: autoplay schedules one timer');
  await flush();
  vm.runInContext('performRegeneration(__ai, __utext, __pair)', w.ctx);
  await flush();
  assert.equal(w.timers.length, 2, 'regen-timer: replacement schedules again');
  w.fireTimers();
  await flush();
  assert.equal(w.ttsPlays.length, 1, 'regen-timer: only the replacement plays');

  const v = makeWorld();
  v.APP_DATA.autoplayTTS = true;
  v.ctx.__ai = v.aiFake;
  v.ctx.__utext = 'q';
  v.ctx.__pair = 0;
  vm.runInContext('performRegeneration(__ai, __utext, __pair)', v.ctx);
  v.fireTimers();
  await flush();
  assert.equal(v.ttsPlays.length, 1, 'regen-timer: live timer plays');
}

async function scenarioAbortedStreamStaysSilent() {
  const w = makeWorld();
  w.userInput._val = 'hello A';
  vm.runInContext('sendMessage({ message: "hello A" })', w.ctx);
  await flush();
  const first = lastFetch(w);
  const stream = w.makeStream(first);
  first.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  assert(w.appended.some((a) => a.className === 'ai-message'), 'aborted-stream: live headers append');
  w.switchTo('set-B', 'B', 3);
  await flush();
  assert(w.playback.finishes.includes('source'), 'aborted-stream: switch finishes the outgoing source');
  assert.equal(w.textFake.calls.append.length, 0, 'aborted-stream: no [Stopped] painted into B');
  assert.equal(w.APP_DATA.setVersion, 3, 'aborted-stream: B version untouched');
  assert.equal(w.historyWindow.snapshot().total, 0, 'aborted-stream: B accounting untouched');
}

async function scenarioChatQueuedStale() {
  // Chunk bytes already resolved, then the switch lands before the loop runs.
  const w = makeWorld();
  w.userInput._val = 'hello A';
  vm.runInContext('sendMessage({ message: "hello A" })', w.ctx);
  await flush();
  const first = lastFetch(w);
  const stream = w.makeStream(first);
  first.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  assert(w.appended.some((a) => a.className === 'ai-message'), 'queued-chat: live headers append');
  stream.pending[0].resolve({ done: false, value: new TextEncoder().encode('Hello. ') });
  w.switchTo('set-B', 'B', 3);
  await flush();
  assert.equal(w.textFake.calls.html.length, 0, 'queued-chat: resolved chunk never renders into B');
  assert.deepEqual(stream.events.cancels, ['reader'], 'queued-chat: resolved stream is cancelled');
  assert.equal(w.APP_DATA.setVersion, 3, 'queued-chat: B version untouched');
  assert.equal(w.historyWindow.snapshot().total, 0, 'queued-chat: B accounting untouched');

  // Completion bytes already resolved, then the switch lands first.
  const v = makeWorld();
  v.userInput._val = 'hello A';
  vm.runInContext('sendMessage({ message: "hello A" })', v.ctx);
  await flush();
  const vf = lastFetch(v);
  const vstream = v.makeStream(vf);
  vf.resolve({ status: 200, ok: true, body: vstream.body });
  await flush();
  vstream.pending[0].resolve({ done: true, value: new TextEncoder().encode('') });
  v.switchTo('set-B', 'B', 3);
  await flush();
  assert.equal(v.APP_DATA.setVersion, 3, 'queued-chat: resolved completion never bumps B');
  assert.equal(v.historyWindow.snapshot().total, 0, 'queued-chat: resolved completion never accounts B');
  assert.equal(v.loads.length, 0, 'queued-chat: resolved completion never refreshes for B');
}

async function scenarioRegenReplacement() {
  const w = makeWorld();
  w.ctx.__ai = w.aiFake;
  w.ctx.__utext = 'q';
  w.ctx.__pair = 0;
  vm.runInContext('performRegeneration(__ai, __utext, __pair)', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'regen: first sends');
  const stale = w.makeStream(w.fetchCalls[0]);
  w.fetchCalls[0].resolve({ status: 200, ok: true, body: stale.body });
  await flush();
  // A chunk resolves, then the replacement starts before the loop continues.
  stale.pending[0].resolve({ done: false, value: new TextEncoder().encode('Stale text. ') });
  vm.runInContext('performRegeneration(__ai, __utext, __pair)', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 2, 'regen: replacement sends');
  assert.equal(w.textFake.calls.html.length, 0, 'regen: stale chunk never renders');
  assert.deepEqual(stale.events.cancels, ['reader'], 'regen: stale stream is cancelled');
  assert.equal(w.APP_DATA.setVersion, 5, 'regen: stale work never bumps the version');
  if (stale.pending.length > 1) {
    stale.pending[1].resolve({ done: true, value: new TextEncoder().encode('') });
    await flush();
    assert.equal(w.APP_DATA.setVersion, 5, 'regen: stale completion never applies');
  }
  const live = w.makeStream(w.fetchCalls[1]);
  w.fetchCalls[1].resolve({ status: 200, ok: true, body: live.body });
  await flush();
  live.pending[0].resolve({ done: false, value: new TextEncoder().encode('Fresh answer. ') });
  await flush();
  assert.deepEqual(w.textFake.calls.html, ['Fresh answer. '], 'regen: replacement renders once');
  live.pending[1].resolve({ done: true, value: new TextEncoder().encode('') });
  await flush();
  assert.equal(w.APP_DATA.setVersion, 6, 'regen: replacement advances the version');
  assert.equal(w.chatRequests.isGenerating(), false, 'regen: replacement settles');
  assert.equal(w.playback.finishes.length, 1, 'regen: only the replacement settles playback');
}

async function scenarioMemoryRetry() {
  const w = makeWorld();
  vm.runInContext('saveMemoryNow("A-memory", false)', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'memory: save sends');
  assert.equal(fetchBody(lastFetch(w)).set_id, 'set-A', 'memory: body targets A');
  const first = lastFetch(w);
  w.switchTo('set-B', 'B', 3);
  first.resolve({ status: 401, ok: false, json: async () => ({}), text: async () => '{}' });
  await flush(120);
  const boot = w.fetchCalls.find((c) => c.url === '/login');
  assert(boot, 'memory: 401 refreshes the session');
  boot.resolve({
    status: 200,
    ok: true,
    text: async () => '<input name="csrf_token" value="boot-csrf">',
    json: async () => ({}),
  });
  await flush(120);
  const remember = w.fetchCalls.find((c) => c.url === '/login/remember');
  assert(remember, 'memory: refresh redeems the remember cookie');
  remember.resolve({ status: 200, ok: true, json: async () => ({ csrf_token: 'new-csrf' }) });
  await flush(120);
  const second = w.fetchCalls.find((c) => c.url === '/update_memory' && c !== first);
  assert(second, 'memory: retries after refresh');
  assert.deepEqual(
    {
      set_id: fetchBody(second).set_id,
      memory: fetchBody(second).memory,
      expected_version: fetchBody(second).expected_version,
    },
    { set_id: 'set-A', memory: 'A-memory', expected_version: 5 },
    'memory: retry resends A against A, never B'
  );
  second.resolve(okJson({ status: 'success', set_id: 'set-A', version: 6 }));
  await flush();
  assert.equal(w.APP_DATA.setVersion, 3, 'memory: stale success never syncs into B');
  assert(
    !w.appended.some((a) => /Memory saved/.test(String(a.message))),
    'memory: stale success stays silent in B'
  );

  // Same-set conflict retries with the authoritative version and applies.
  const v = makeWorld();
  vm.runInContext('saveMemoryNow("m", false)', v.ctx);
  await flush();
  const m1 = lastFetch(v);
  m1.resolve(okJson({ error: 'version_conflict', set_id: 'set-A', current_version: 6 }));
  await flush();
  const m2 = lastFetch(v);
  assert(m2 !== m1, 'memory: conflict retries once');
  assert.equal(fetchBody(m2).expected_version, 6, 'memory: retry uses the authoritative version');
  assert.equal(fetchBody(m2).set_id, 'set-A', 'memory: retry keeps the set');
  m2.resolve(okJson({ status: 'success', set_id: 'set-A', version: 7 }));
  await flush();
  assert.equal(v.APP_DATA.setVersion, 7, 'memory: same-set success syncs');
  assert(v.appended.some((a) => /Memory saved/.test(String(a.message))), 'memory: same-set confirms');
}

async function scenarioSystemPromptRetry() {
  const w = makeWorld();
  vm.runInContext('saveSystemPromptNow("A-prompt", false)', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'prompt: save sends');
  assert.equal(w.fetchCalls[0].url, '/update_system_prompt', 'prompt: posts to /update_system_prompt');
  assert.deepEqual(
    {
      set_id: fetchBody(lastFetch(w)).set_id,
      system_prompt: fetchBody(lastFetch(w)).system_prompt,
      expected_version: fetchBody(lastFetch(w)).expected_version,
    },
    { set_id: 'set-A', system_prompt: 'A-prompt', expected_version: 5 },
    'prompt: body targets A'
  );
  const first = lastFetch(w);
  w.switchTo('set-B', 'B', 3);
  first.resolve({ status: 401, ok: false, json: async () => ({}), text: async () => '{}' });
  await flush(120);
  w.fetchCalls.find((c) => c.url === '/login').resolve({
    status: 200,
    ok: true,
    text: async () => '<input name="csrf_token" value="boot-csrf">',
    json: async () => ({}),
  });
  await flush(120);
  w.fetchCalls.find((c) => c.url === '/login/remember').resolve({
    status: 200,
    ok: true,
    json: async () => ({ csrf_token: 'new-csrf' }),
  });
  await flush(120);
  const second = w.fetchCalls.find((c) => c.url === '/update_system_prompt' && c !== first);
  assert(second, 'prompt: retries after refresh');
  assert.deepEqual(
    {
      set_id: fetchBody(second).set_id,
      system_prompt: fetchBody(second).system_prompt,
      expected_version: fetchBody(second).expected_version,
    },
    { set_id: 'set-A', system_prompt: 'A-prompt', expected_version: 5 },
    'prompt: retry resends A against A, never B'
  );
  second.resolve(okJson({ status: 'success', set_id: 'set-A', version: 6 }));
  await flush();
  assert.equal(w.APP_DATA.setVersion, 3, 'prompt: stale success never syncs into B');
  assert(
    !w.appended.some((a) => /System prompt saved/.test(String(a.message))),
    'prompt: stale success stays silent in B'
  );

  // Same-set conflict retries with the authoritative version and applies.
  const v = makeWorld();
  vm.runInContext('saveSystemPromptNow("p", false)', v.ctx);
  await flush();
  const m1 = lastFetch(v);
  m1.resolve(okJson({ error: 'version_conflict', set_id: 'set-A', current_version: 6 }));
  await flush();
  const m2 = lastFetch(v);
  assert(m2 !== m1, 'prompt: conflict retries once');
  assert.equal(fetchBody(m2).expected_version, 6, 'prompt: retry uses the authoritative version');
  m2.resolve(okJson({ status: 'success', set_id: 'set-A', version: 7 }));
  await flush();
  assert.equal(v.APP_DATA.setVersion, 7, 'prompt: same-set success syncs');
  assert(v.appended.some((a) => /System prompt saved/.test(String(a.message))), 'prompt: same-set confirms');
}

async function scenarioMemoryErrorUi() {
  const w = makeWorld();
  vm.runInContext('saveMemoryNow("A-memory", false)', w.ctx);
  await flush();
  const first = lastFetch(w);
  w.switchTo('set-B', 'B', 3);
  first.resolve(okJson({ error: 'boom' }));
  await flush();
  assert.equal(w.appended.length, 0, 'memory-error: stale failure stays silent in B');
  const v = makeWorld();
  vm.runInContext('saveMemoryNow("m", false)', v.ctx);
  await flush();
  lastFetch(v).reject(new Error('net down'));
  await flush();
  assert(v.appended.some((a) => /net down/.test(String(a.message))), 'memory-error: live failure reports');
  const u = makeWorld();
  vm.runInContext('saveMemoryNow("m", false)', u.ctx);
  await flush();
  lastFetch(u).resolve(okJson({ error: 'boom' }));
  await flush();
  assert(u.appended.some((a) => /boom/.test(String(a.message))), 'memory-error: live error reports');
}

async function scenarioPairPreread() {
  const w = makeWorld();
  w.ctx.__domList = [w.userFake];
  w.userFake._attrs['data-thumb'] = '1';
  w.userFake._attrs['data-local-only'] = '0';
  w.userFake._text = 'thumb [IMAGE:x]';
  const btn = makeFake('regen-button');
  btn._closest = w.aiFake;
  w.aiFake._prev = w.userFake;
  w.ctx.__btn = btn;
  vm.runInContext('regenerateMessage(__btn)', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'pair: pre-read fetches');
  assert.equal(w.fetchCalls[0].url, '/history_pair', 'pair: pre-read hits history_pair');
  assert.equal(fetchBody(w.fetchCalls[0]).set_id, 'set-A', 'pair: pre-read targets A');
  w.switchTo('set-B', 'B', 3);
  w.fetchCalls[0].resolve(okJson({ user: 'full A text', set_id: 'set-A', version: 6 }));
  await flush();
  assert.equal(w.regenCalls.length, 0, 'pair: stale pre-read never submits A into B');
  assert.equal(w.APP_DATA.lastSetId, 'set-B', 'pair: stale pre-read never rebinds the selection');
  assert.equal(w.APP_DATA.setVersion, 3, 'pair: stale pre-read never syncs B');

  const v = makeWorld();
  v.ctx.__domList = [v.userFake];
  v.userFake._attrs['data-thumb'] = '1';
  v.userFake._attrs['data-local-only'] = '0';
  v.userFake._text = 'thumb [IMAGE:x]';
  const btn2 = makeFake('regen-button');
  btn2._closest = v.aiFake;
  v.aiFake._prev = v.userFake;
  v.ctx.__btn = btn2;
  vm.runInContext('regenerateMessage(__btn)', v.ctx);
  await flush();
  v.fetchCalls[0].resolve(okJson({ user: 'full A text', set_id: 'set-A', version: 6 }));
  await flush();
  assert.equal(v.regenCalls.length, 1, 'pair: live pre-read submits');
  assert.equal(v.regenCalls[0][1], 'full A text', 'pair: live pre-read submits the full text');
}

async function scenarioPagination() {
  const w = makeWorld();
  w.historyWindow.applyPage(
    { history: [['u', 'a']], history_start: 8, history_total: 10, has_more: true },
    'replace'
  );
  const applied = [];
  w.ctx.applyHistoryPage = function (d, m) { applied.push(d); };
  vm.runInContext('loadOlderMessages()', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'pagination: older page fetches');
  assert.equal(fetchBody(lastFetch(w)).before, 8, 'pagination: pages before the offset');
  const first = lastFetch(w);
  w.switchTo('set-B', 'B', 3);
  w.historyWindow.applyPage(
    { history: [['b', 'c']], history_start: 5, history_total: 6, has_more: true },
    'replace'
  );
  vm.runInContext('loadOlderMessages()', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 2, 'pagination: new selection pages while old is in flight');
  first.resolve(okJson({ history: [['stale', 'x']], history_start: 7, history_total: 10, has_more: false, set_id: 'set-A' }));
  await flush(120);
  assert.equal(applied.length, 0, 'pagination: stale page never renders');
  assert.equal(w.historyWindow.snapshot().loadingOlder, true, 'pagination: stale settlement keeps the new load');
  const second = lastFetch(w);
  second.resolve(okJson({ history: [['older', 'y']], history_start: 4, history_total: 6, has_more: false, set_id: 'set-B' }));
  await flush(120);
  assert.equal(applied.length, 1, 'pagination: live page renders once');
  assert.equal(applied[0].history_start, 4, 'pagination: live page carries its offset');
  assert.equal(w.historyWindow.snapshot().loadingOlder, false, 'pagination: live settlement clears');
}

async function scenarioBlockedSendWithoutPolicy() {
  const w = makeWorld();
  // Policy has not loaded yet: the gate must block before any fetch.
  vm.runInContext('loadedPrivacy = null;', w.ctx);
  w.userInput._val = 'hello A';
  vm.runInContext('sendMessage({ message: "hello A" })', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 0, 'blocked-send: no request without a loaded policy');
  assert(
    w.appended.some((a) => a.className === 'error-message' && /still loading/.test(a.message)),
    'blocked-send: explains that chat privacy is still loading'
  );
  assert.equal(w.chatRequests.isGenerating(), false, 'blocked-send: nothing generates');
}

async function scenarioGuestPrivacyControls() {
  const w = makeWorld();
  w.APP_DATA.loggedIn = false;
  vm.runInContext('loadedPrivacy = null;', w.ctx);
  assert.doesNotThrow(() => vm.runInContext('refreshPrivacyControls()', w.ctx),
    'guest startup must refresh controls without dereferencing saved-set privacy');
}

async function scenarioSvgUploadRejected() {
  const w = makeWorld();
  assert.equal(vm.runInContext("isSupportedChatImageFile({type:'image/svg+xml', name:'photo.svg'})", w.ctx), false,
    'SVG is rejected by MIME type');
  assert.equal(vm.runInContext("isSupportedChatImageFile({type:'image/png', name:'photo.svg'})", w.ctx), false,
    'SVG is rejected even when its MIME type is mislabeled');
  assert.equal(vm.runInContext("isSupportedChatImageFile({type:'image/png', name:'photo.png'})", w.ctx), true,
    'ordinary raster uploads remain supported');
}

async function scenarioResetConflictAfterSetSwitch() {
  const w = makeWorld();
  vm.runInContext('submitResetChat(false)', w.ctx);
  await flush();
  const first = lastFetch(w);
  assert.equal(fetchBody(first).set_id, 'set-A', 'reset captures the initiating set');
  w.switchTo('set-B', 'B', 3);
  first.resolve(okJson({ error: 'version_conflict', set_id: 'set-A', current_version: 8 }));
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'stale conflict is not retried against a replacement view');
  assert.equal(w.APP_DATA.lastSetId, 'set-B', 'stale reset response cannot rebind the selected set');
  assert.equal(w.APP_DATA.setVersion, 3, 'stale reset response cannot alter replacement version');
}

async function staleMutationReply(name, invoke, bodyCheck, payload) {
  const w = makeWorld();
  invoke(w);
  await flush();
  assert.equal(w.fetchCalls.length, 1, name + ': sends once');
  assert.equal(fetchBody(lastFetch(w)).set_id, 'set-A', name + ': wire target is the initiating set');
  if (bodyCheck) bodyCheck(fetchBody(lastFetch(w)));
  w.switchTo('set-B', 'B', 3);
  lastFetch(w).resolve(okJson(payload));
  await flush();
  assert.equal(w.fetchCalls.length, 1, name + ': stale conflict does not retry against B');
  assert.equal(w.APP_DATA.lastSetId, 'set-B', name + ': stale reply keeps B selected');
  assert.equal(w.APP_DATA.setVersion, 3, name + ': stale reply cannot alter B version');
  assert.equal(w.appended.length, 0, name + ': stale reply does not report status in B');
  assert.equal(w.userFake.calls.remove, 0, name + ': stale reply does not remove the replacement DOM');
  assert.equal(w.aiFake.calls.remove, 0, name + ': stale reply does not remove the replacement DOM');
  return w;
}

async function scenarioRemainingMutationSwitchFences() {
  const staleConflict = { error: 'version_conflict', set_id: 'set-A', current_version: 8 };
  const staleSuccess = { status: 'success', set_id: 'set-A', version: 6, name: 'A fork' };
  const prepareMessageAction = w => {
    w.userFake._attrs['data-original'] = 'saved user text';
    w.userFake.next = () => w.aiFake;
    w.ctx.liveUserPairIndex = () => 0;
    w.ctx.isLocalOnlyTurn = () => false;
    w.ctx.__button = makeFake('message-action');
    w.ctx.__button._closest = w.userFake;
  };

  for (const result of [staleConflict, staleSuccess]) {
    await staleMutationReply('delete-message', w => {
      prepareMessageAction(w);
      vm.runInContext('handleDeleteMessage(__button, false)', w.ctx);
    }, body => assert.equal(body.user_message, 'saved user text'), result);
    await staleMutationReply('fork', w => {
      prepareMessageAction(w);
      vm.runInContext('handleForkMessage(__button, false)', w.ctx);
    }, body => assert.equal(body.pair_index, 0), result);
    await staleMutationReply('rename-set', w => {
      vm.runInContext('submitRenameSet("set-A", "A", "A renamed", false)', w.ctx);
    }, body => assert.equal(body.new_name, 'A renamed'), result);
    await staleMutationReply('delete-set', w => {
      vm.runInContext('submitDeleteSet("set-A", "A", false)', w.ctx);
    }, body => assert.equal(body.set_name, 'A'), result);
  }
}

async function scenarioRemainingMutationConflictRetriesStayBound() {
  const prepareMessageAction = w => {
    w.userFake._attrs['data-original'] = 'saved user text';
    w.userFake.next = () => w.aiFake;
    w.ctx.liveUserPairIndex = () => 0;
    w.ctx.isLocalOnlyTurn = () => false;
    w.ctx.__button = makeFake('message-action');
    w.ctx.__button._closest = w.userFake;
  };
  const scenarios = [
    ['delete-message', w => { prepareMessageAction(w); vm.runInContext('handleDeleteMessage(__button, false)', w.ctx); }],
    ['fork', w => { prepareMessageAction(w); vm.runInContext('handleForkMessage(__button, false)', w.ctx); }],
    ['rename-set', w => vm.runInContext('submitRenameSet("set-A", "A", "A renamed", false)', w.ctx)],
    ['delete-set', w => vm.runInContext('submitDeleteSet("set-A", "A", false)', w.ctx)],
  ];
  for (const [name, invoke] of scenarios) {
    const w = makeWorld();
    invoke(w);
    await flush();
    lastFetch(w).resolve(okJson({ error: 'version_conflict', set_id: 'set-A', current_version: 8 }));
    await flush();
    assert.equal(w.fetchCalls.length, 2, name + ': retries one live conflict');
    const retry = fetchBody(lastFetch(w));
    assert.equal(retry.set_id, 'set-A', name + ': retry retains target set');
    assert.equal(retry.expected_version, 8, name + ': retry uses authoritative version');
  }
}

async function scenarioBlockedRegenWithoutPolicy() {
  const w = makeWorld();
  vm.runInContext('loadedPrivacy = null;', w.ctx);
  w.ctx.__ai = w.aiFake;
  w.ctx.__utext = 'q';
  w.ctx.__pair = 0;
  vm.runInContext('performRegeneration(__ai, __utext, __pair)', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 0, 'blocked-regen: no request without a loaded policy');
  assert(
    w.appended.some((a) => a.className === 'error-message' && /still loading/.test(a.message)),
    'blocked-regen: explains that chat privacy is still loading'
  );
  assert.equal(w.chatRequests.isGenerating(), false, 'blocked-regen: nothing generates');
}

async function scenarioBlockedSendBeforePolicyLoadAfterSwitch() {
  const w = makeWorld();
  w.userInput._val = 'hello A';
  vm.runInContext('sendMessage({ message: "hello A" })', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'switch-load: A sends while its policy is loaded');
  w.switchTo('set-B', 'B', 3);
  // B's policy has not arrived yet: the replacement must wait for it.
  vm.runInContext('loadedPrivacy = null;', w.ctx);
  w.userInput._val = 'hi B';
  vm.runInContext('sendMessage({ message: "hi B" })', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 1, 'switch-load: B replacement waits for its policy');
  assert(
    w.appended.some((a) => a.className === 'error-message' && /still loading/.test(a.message)),
    'switch-load: explains that chat privacy is still loading'
  );
  // Policy arrives: the same draft now sends against B.
  vm.runInContext('loadedPrivacy = ({ setId: "set-B", level: "private" });', w.ctx);
  vm.runInContext('sendMessage({ message: "hi B" })', w.ctx);
  await flush();
  assert.equal(w.fetchCalls.length, 2, 'switch-load: replacement sends once the policy loads');
  assert.equal(fetchBody(lastFetch(w)).set_id, 'set-B', 'switch-load: replacement targets B');
}

async function scenarioVoiceSttReplay() {
  const w = makeWorld();
  const activity = require(require('node:path').join(require('node:path').dirname(chatPath), 'activity-sync.js'));
  let uploads = 0;
  const keys = [];
  const sync = activity.createActivitySync({
    fetch: async (url, init) => {
      assert.equal(url, '/stt');
      keys.push(init.headers['Idempotency-Key']);
      if (++uploads === 1) throw new TypeError('transcript response lost after admission');
      return { ok: true, status: 200, text: async () => '{"text":"one voice turn"}' };
    },
    sleep: async () => {}, refreshSession: async () => true,
    refreshCsrfInit: init => init
  });
  const box = w.ctx;
  box.activitySync.request = sync.request;
  w.window.voiceModeActive = true;
  vm.runInContext(loadSlice('async function fetchVoiceRetry(url, buildOptions, attempts) {', 'function withCsrf(headers) {'), box);
  const staticDir = require('node:path').dirname(chatPath);
  const VoiceMode = require(require('node:path').join(staticDir, 'voice-mode.js'));
  const voiceText = require(require('node:path').join(staticDir, 'voice-text.js'));
  const voiceMode = VoiceMode.createVoiceMode({
    isActive: () => true,
    isLiveVoiceBinding: () => true,
    getSttAbort: () => null,
    now: () => 1000,
    nativeAudio: { NATIVE_MIC_SAMPLE_RATE: 16000,
      encodeAudioForStt: async () => ({ blob: { size: 100 }, filename: 'capture.wav' }) },
    postVoiceSttXhr: (url, build) => box.postVoiceSttXhr(url, build),
    createFormData: () => ({ append() {} }),
    appendVoiceSetId() {},
    withCsrf: headers => headers,
    reportVoice() {}, reportVoiceThrottled() {}, log() {},
    appendMessage: (text, className) => w.appended.push({ text, className }),
    setTimeout: () => 0,
    lastUserMessage: () => null,
    chatRequests: { isGenerating: () => false },
    isSendButtonGenerating: () => false,
    voiceLifecycle: { hasActiveVoiceSession: () => false },
    voiceText,
    setUserInput: text => { w.userInput._val = text; },
    sendMessage: options => vm.runInContext('sendMessage', box)(options),
    scrollToBottom() {},
  });
  await voiceMode.handleSpeechEnd(new Float32Array([0.1]), {});
  await flush();
  assert.equal(uploads, 2, 'lost transcript response is replayed: ' + JSON.stringify(w.appended));
  assert.ok(keys[0]);
  assert.equal(keys[0], keys[1], 'STT replay keeps the key');
  assert.equal(w.fetchCalls.filter(call => call.url === '/chat').length, 1, 'whole voice flow submits one chat turn');
}

// A burst of streamed chunks renders the bubble's Markdown once per
// animation frame, and the final text is flushed at stream end.
async function streamBurst(w, stream, words) {
  const enc = new TextEncoder();
  for (let i = 0; i < words; i++) {
    stream.pending[i].resolve({ done: false, value: enc.encode('word' + i + ' ') });
    await flush();
  }
  return Array.from({ length: words }, (_, i) => 'word' + i + ' ').join('');
}

function installFrames(w) {
  const frames = [];
  w.ctx.requestAnimationFrame = (fn) => { frames.push(fn); return frames.length; };
  w.ctx.cancelAnimationFrame = (id) => { frames[id - 1] = () => {}; };
  return () => frames.splice(0).forEach((fn) => fn());
}

async function scenarioChatRenderCoalescing() {
  const w = makeWorld();
  const runFrames = installFrames(w);
  w.userInput._val = 'hi';
  vm.runInContext('sendMessage({ message: "hi" })', w.ctx);
  await flush();
  const call = lastFetch(w);
  const stream = w.makeStream(call);
  call.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  const text = await streamBurst(w, stream, 20);
  assert.equal(w.textFake.calls.html.length, 0, 'chat-render: chunks wait for a frame');
  runFrames();
  assert.deepEqual(w.textFake.calls.html, [text], 'chat-render: one frame renders the burst once');
  stream.pending[20].resolve({ done: false, value: new TextEncoder().encode('tail.') });
  await flush();
  stream.pending[21].resolve({ done: true, value: new TextEncoder().encode('') });
  await flush();
  assert.deepEqual(w.textFake.calls.html, [text, text + 'tail.'], 'chat-render: stream end flushes the pending render');
  runFrames();
  assert.equal(w.textFake.calls.html.length, 2, 'chat-render: a flushed frame never renders again');
}

async function scenarioRegenRenderCoalescing() {
  const w = makeWorld();
  const runFrames = installFrames(w);
  w.ctx.__ai = w.aiFake;
  w.ctx.__utext = 'q';
  w.ctx.__pair = 0;
  vm.runInContext('performRegeneration(__ai, __utext, __pair)', w.ctx);
  await flush();
  const call = w.fetchCalls[0];
  const stream = w.makeStream(call);
  call.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  const text = await streamBurst(w, stream, 20);
  assert.equal(w.textFake.calls.html.length, 0, 'regen-render: chunks wait for a frame');
  stream.pending[20].resolve({ done: true, value: new TextEncoder().encode('') });
  await flush();
  assert.deepEqual(w.textFake.calls.html, [text], 'regen-render: stream end renders the burst once');
  runFrames();
  assert.equal(w.textFake.calls.html.length, 1, 'regen-render: a flushed frame never renders again');
}

// Stream bookkeeping for the K-chunk coalescing scenarios: data-original
// writes, playback publishes, stick-to-bottom samples (layout reads) and
// bottom pins (a scrollTop write plus two frames each).
function trackStreamSinks(w) {
  const t = { sticks: 0, pins: 0 };
  w.ctx.shouldStickChatToBottom = () => { t.sticks++; return true; };
  w.ctx.scrollToBottom = () => { t.pins++; };
  t.reset = () => {
    t.sticks = 0;
    t.pins = 0;
    w.aiFake.calls.attrSet.length = 0;
    w.playback.publishes.length = 0;
  };
  t.originals = () => w.aiFake.calls.attrSet.filter(([k]) => k === 'data-original').map(([, v]) => v);
  return t;
}

async function checkOriginalCoalescing(w, label, words, endStream) {
  const runFrames = installFrames(w);
  const t = trackStreamSinks(w);
  return {
    t,
    async run(stream) {
      t.reset();
      const text = await streamBurst(w, stream, words);
      assert.deepEqual(t.originals(), [], label + ': data-original waits for a frame');
      assert.equal(w.playback.publishes.length, 0, label + ': playback publish waits for a frame');
      assert.equal(t.pins, 0, label + ': no per-chunk bottom pin');
      runFrames();
      assert.deepEqual(t.originals(), [text], label + ': one frame writes data-original once');
      assert.deepEqual(w.playback.publishes, [[text, text]], label + ': one frame publishes once');
      assert.equal(t.sticks, 1, label + ': one frame samples stick-to-bottom once');
      assert.equal(t.pins, 1, label + ': one frame pins once');
      const final = await endStream(text);
      runFrames();
      const originals = t.originals();
      assert.equal(originals[originals.length - 1], final, label + ': final data-original is the whole reply');
      assert.deepEqual(w.playback.publishes[w.playback.publishes.length - 1], [final, final], label + ': final publish is the whole reply');
      assert(w.playback.publishes.length <= 2, label + ': ' + w.playback.publishes.length + ' publishes for ' + words + ' chunks');
      const bytes = originals.reduce((n, v) => n + v.length, 0);
      assert(originals.length <= 3 && bytes <= 3 * final.length,
        label + ': ' + originals.length + ' data-original writes / ' + bytes + ' bytes for ' + words + ' chunks');
      assert(t.sticks <= 2 && t.pins <= 2, label + ': ' + t.sticks + ' stick samples / ' + t.pins + ' pins for ' + words + ' chunks');
    },
  };
}

async function scenarioChatOriginalCoalescing() {
  const w = makeWorld();
  w.userInput._val = 'hi';
  vm.runInContext('sendMessage({ message: "hi" })', w.ctx);
  await flush();
  const call = lastFetch(w);
  const stream = w.makeStream(call);
  const c = await checkOriginalCoalescing(w, 'chat-original', 20, async (text) => {
    stream.pending[20].resolve({ done: false, value: new TextEncoder().encode('tail.') });
    await flush();
    stream.pending[21].resolve({ done: true, value: new TextEncoder().encode('') });
    await flush();
    return text + 'tail.';
  });
  call.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  await c.run(stream);
  assert.equal(w.playback.finishes.length > 0, true, 'chat-original: stream end settles playback');
}

async function scenarioRegenOriginalCoalescing() {
  const w = makeWorld();
  w.ctx.__ai = w.aiFake;
  w.ctx.__utext = 'q';
  w.ctx.__pair = 0;
  vm.runInContext('performRegeneration(__ai, __utext, __pair)', w.ctx);
  await flush();
  const call = w.fetchCalls[0];
  const stream = w.makeStream(call);
  const c = await checkOriginalCoalescing(w, 'regen-original', 20, async (text) => {
    stream.pending[20].resolve({ done: false, value: new TextEncoder().encode('tail.') });
    await flush();
    stream.pending[21].resolve({ done: true, value: new TextEncoder().encode('') });
    await flush();
    return text + 'tail.';
  });
  call.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  await c.run(stream);
}

// A stream error mid-frame still writes and publishes the pending text plus
// the error suffix before playback settles.
async function scenarioChatOriginalErrorFlush() {
  const w = makeWorld();
  installFrames(w);
  const t = trackStreamSinks(w);
  w.userInput._val = 'hi';
  vm.runInContext('sendMessage({ message: "hi" })', w.ctx);
  await flush();
  const call = lastFetch(w);
  const stream = w.makeStream(call);
  call.resolve({ status: 200, ok: true, body: stream.body });
  await flush();
  t.reset();
  const text = await streamBurst(w, stream, 3);
  stream.pending[3].reject(new Error('net down'));
  await flush();
  const final = text + '\n[Error] The response stream was interrupted.';
  const originals = t.originals();
  assert.equal(originals[originals.length - 1], final, 'chat-original-error: data-original carries the error suffix');
  assert.deepEqual(w.playback.publishes, [[final, final]], 'chat-original-error: one terminal publish');
  assert(w.playback.finishes.length > 0, 'chat-original-error: playback settles');
}

// A reattach replays many generation events; Markdown renders once per frame
// and terminal events paint the exact final state.
async function scenarioRecoveredActivityCoalescing() {
  const w = makeWorld();
  const runFrames = installFrames(w);
  let renders = 0;
  w.ctx.renderMarkdown = (t) => { renders++; return t; };
  let frames = 0;
  const frameRun = () => { frames++; runFrames(); };
  const ev = (type, text) => vm.runInContext('renderRecoveredActivity(__ev)', Object.assign(w.ctx, { __ev: { generation_id: 'g1', type, text } }));
  let visible = '';
  ev('thinking', 'pondering');
  for (let i = 0; i < 100; i++) {
    ev('delta', 'w' + i + ' ');
    visible += 'w' + i + ' ';
    if (i === 49) frameRun();
  }
  assert(renders <= frames, 'recovered: replayed deltas render once per frame (' + renders + ' renders / ' + frames + ' frames)');
  ev('saved');
  assert(renders <= frames + 1, 'recovered: ' + renders + ' renders for 100 replayed deltas over ' + frames + ' frames');
  assert.equal(w.textFake.calls.html[w.textFake.calls.html.length - 1], visible, 'recovered: saved paints the whole reply');
  assert.equal(w.aiFake._attrs['data-original'], visible + '<think>pondering</think>', 'recovered: saved writes the final data-original');
  const before = renders;
  runFrames();
  assert.equal(renders, before, 'recovered: a terminal paint leaves no pending frame');

  // Error after pending deltas: the bubble keeps the synced data-original
  // and its children become the error chrome.
  const w2 = makeWorld();
  installFrames(w2);
  const replaced = [];
  w2.ctx.replaceChildrenNative = (host, node) => { replaced.push(node); };
  const ev2 = (type, text) => vm.runInContext('renderRecoveredActivity(__ev)', Object.assign(w2.ctx, { __ev: { generation_id: 'g2', type, text } }));
  ev2('delta', 'partial ');
  ev2('delta', 'answer');
  ev2('error', 'boom');
  assert.equal(w2.aiFake._attrs['data-original'], 'partial answer', 'recovered-error: data-original synced before error chrome');
  assert.deepEqual(replaced[replaced.length - 1], { msg: 'boom' }, 'recovered-error: error chrome replaces the bubble');
}

// A replace-mode set load builds the page off-DOM and mounts it once: one
// stick sample and one pin, not one per bubble.
async function scenarioHistoryReplaceMount() {
  const w = makeWorld();
  const t = trackStreamSinks(w);
  const chatEl = {
    children: [],
    appends: 0,
    appendChild(n) {
      chatEl.appends++;
      if (n && n.isFrag) chatEl.children.push(...n.children.splice(0));
      else chatEl.children.push(n);
      return n;
    },
    insertBefore(n) { return chatEl.appendChild(n); },
  };
  const $chat = makeFake('#chat-content');
  $chat[0] = chatEl;
  const baseDollar = w.ctx.$;
  w.ctx.$ = (sel) => {
    if (sel === '#chat-content') return $chat;
    if (sel === '<div>') { const f = makeFake('div'); f[0] = { tag: 'div' }; return f; }
    return baseDollar(sel);
  };
  w.ctx.document = {
    getElementById: (id) => (id === 'chat-content' ? chatEl : null),
    createDocumentFragment: () => ({ isFrag: true, children: [], appendChild(n) { this.children.push(n); return n; } }),
    querySelectorAll: () => [],
  };
  w.ctx.appendMessage = (m, c, p, opts) => {
    const host = { role: c, text: m };
    w.ctx.mountChatMessage(host, opts);
    const f = makeFake('appended'); f[0] = host; return f;
  };
  w.ctx.buildAiHistoryChildren = () => ({});
  w.ctx.formatAiMessage = (x) => x;
  w.ctx.ensureLoadOlderBar = () => null;
  w.ctx.updateLoadOlderBar = () => {};
  w.ctx.startDeferredThumbs = () => {};
  const history = Array.from({ length: 40 }, (_, i) => ['u' + i, 'a' + i]);
  w.ctx.__page = { history, history_start: 0, history_total: 40, has_more: false };
  vm.runInContext('applyHistoryPage(__page, "replace")', w.ctx);
  assert.equal(chatEl.children.length, 80, 'history-replace: every bubble mounts');
  assert.deepEqual(chatEl.children.filter((n) => n.role === 'user-message').map((n) => n.text), history.map((h) => h[0]),
    'history-replace: user bubbles in order');
  assert.equal(chatEl.children[0].role, 'user-message', 'history-replace: pairs interleave user first');
  assert.equal(chatEl.appends, 1, 'history-replace: ' + chatEl.appends + ' live-container appends for 40 pairs');
  assert(t.sticks <= 1 && t.pins <= 1, 'history-replace: ' + t.sticks + ' stick samples / ' + t.pins + ' pins for 40 pairs');
  w.fireTimers();
  assert(t.pins >= 1, 'history-replace: the deferred pin still lands');
}

(async () => {
  const cases = [
    ['voice-stt-replay', scenarioVoiceSttReplay],
    ['chat-switch', scenarioChatSwitch],
    ['aborted-stream', scenarioAbortedStreamStaysSilent],
    ['chat-queued-headers', scenarioChatQueuedHeaders],
    ['chat-queued-stale', scenarioChatQueuedStale],
    ['chat-autoplay-timer', scenarioChatAutoplayTimer],
    ['regen-autoplay-timer', scenarioRegenAutoplayTimer],
    ['regen-replacement', scenarioRegenReplacement],
    ['chat-render-coalescing', scenarioChatRenderCoalescing],
    ['regen-render-coalescing', scenarioRegenRenderCoalescing],
    ['chat-original-coalescing', scenarioChatOriginalCoalescing],
    ['regen-original-coalescing', scenarioRegenOriginalCoalescing],
    ['chat-original-error-flush', scenarioChatOriginalErrorFlush],
    ['recovered-activity-coalescing', scenarioRecoveredActivityCoalescing],
    ['history-replace-mount', scenarioHistoryReplaceMount],
    ['memory-retry', scenarioMemoryRetry],
    ['prompt-retry', scenarioSystemPromptRetry],
    ['memory-error-ui', scenarioMemoryErrorUi],
    ['pair-preread', scenarioPairPreread],
    ['pagination', scenarioPagination],
    ['blocked-send', scenarioBlockedSendWithoutPolicy],
    ['guest-privacy-controls', scenarioGuestPrivacyControls],
    ['svg-upload-rejected', scenarioSvgUploadRejected],
    ['reset-switch-fence', scenarioResetConflictAfterSetSwitch],
    ['remaining-mutation-switch-fences', scenarioRemainingMutationSwitchFences],
    ['remaining-mutation-conflict-retries', scenarioRemainingMutationConflictRetriesStayBound],
    ['blocked-regen', scenarioBlockedRegenWithoutPolicy],
    ['switch-load', scenarioBlockedSendBeforePolicyLoadAfterSwitch],
  ];
  const failures = [];
  for (const [name, fn] of cases) {
    try {
      await fn();
    } catch (e) {
      failures.push(name + ': ' + (e && e.message ? e.message : String(e)));
    }
  }
  await flush();
  if (unhandled.length) {
    failures.push('unhandledRejection: ' + unhandled.join('; '));
  }
  if (failures.length) {
    console.error('conversation application FAILED:\n' + failures.join('\n'));
    process.exitCode = 1;
    return;
  }
  console.error('conversation application: actual adapters fence every stale response');
})().catch((e) => { console.error(e); process.exitCode = 1; });
