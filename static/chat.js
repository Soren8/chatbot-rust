// Configure onnxruntime-web WASM path (must run before vad initializes)
if (typeof ort !== 'undefined') {
  ort.env.wasm.wasmPaths = '/static/deps/vad/ort/';
}

// Native logging helper - logs to both browser console AND adb logcat
window.nativeLog = function(tag, msg) {
  console.log('[' + tag + ']', msg);
  if (window.Capacitor && window.Capacitor.Plugins && window.Capacitor.Plugins.Logger) {
    window.Capacitor.Plugins.Logger.log({ tag: tag, message: msg });
  }
};

// Ship uncaught JS errors to the Android app (ClientLogReporter -> server
// /client_logs) so field failures are visible in host logs, not only adb.
// Native side no-ops outside debug builds; web browsers have no Logger plugin.
function reportClientErrorToNative(kind, message) {
  window.NativeBridge.reportClientError(kind, message);
}

// Voice-pipeline telemetry for field debugging (Android debug builds only).
// reportVoice() mirrors nativeLog(): always console, plus an async upload to
// the webserver's POST /client_logs via the Logger plugin. The native side
// no-ops outside debug builds and the server rate-limits + sanitizes, so:
// - call it on lifecycle/failure events, never per-audio-frame,
// - metadata only: counts, sizes, durations, status codes. Never transcripts,
//   audio bytes, cookies, tokens, or URLs.
function reportVoice(kind, message) {
  try {
    console.log('[VOICE-REPORT ' + kind + ']', message);
  } catch (e) { /* ignore */ }
  reportClientErrorToNative(kind, 'voice: ' + message);
}
// Throttled voice reports for hot paths (e.g. dropped PCM frames): at most
// one upload per window per key; quiet periods stay fully silent.
var _voiceReportThrottle = {};
function reportVoiceThrottled(key, windowMs, kind, message) {
  var now = Date.now();
  if (_voiceReportThrottle[key] && now - _voiceReportThrottle[key] < windowMs) return;
  _voiceReportThrottle[key] = now;
  reportVoice(kind, message);
}
// Explicit global: native-audio.js (loaded earlier, separate scope) forwards
// STT codec decisions here so compression engagement is visible server-side.
window.reportVoice = reportVoice;
window.NativeBridge.installErrorReporting(window);

function ttHtml(html) {
  if (html == null || typeof html !== 'string') {
    return html;
  }
  if (window.__chatbotTt && typeof window.__chatbotTt.createHTML === 'function') {
    return window.__chatbotTt.createHTML(html);
  }
  return html;
}
// ttHtml is only for direct element.innerHTML sinks (they accept TrustedHTML).
// Never feed ttHtml output into jQuery setters: jQuery 3.6.0's .html() treats
// TrustedHTML as a non-node object and empties the element instead of
// rendering it. jQuery/vendor .html(string) calls rely on the identity
// `default` Trusted-Types policy registered in static/tt.js.

// Message rendering lives in static/chat-renderer.js; chat keeps DOM/event
// composition and thin adapters here. Explicit deps only (no generic bag):
// document, marked/highlight.js, Trusted-Types wrapper, markdown flag,
// location and the shared stream decoder.
var chatRenderer = ChatRenderer.createChatRenderer({
  document: document,
  getMarked: function () { return (typeof marked !== 'undefined') ? marked : undefined; },
  getHljs: function () { return (typeof hljs !== 'undefined') ? hljs : undefined; },
  createTrustedHtml: ttHtml,
  isMarkdownEnabled: function () { return !(window.APP_DATA && window.APP_DATA.renderMarkdown === false); },
  getLocation: function () { return window.location; },
  getStreamDecoder: function () { return ChatStreamDecoder; },
  loadHistoryImage: loadHistoryImage
});

var historyImages = ChatHistoryImages.createHistoryImageLoader({
  request: function (url) { return activitySync.request(url); },
  currentGen: function () { return historyWindow.snapshot().setGen; },
  isLiveGen: function (gen) { return historyWindow.isLiveGen(gen); },
  dataImageObjectUrl: function (src) { return chatRenderer.dataImageObjectUrl(src); },
  sanitizeSrc: function (src) { return chatRenderer.sanitizeLightboxSrc(src); },
  createObjectURL: function (blob) { return URL.createObjectURL(blob); },
  revokeObjectURL: function (url) { URL.revokeObjectURL(url); }
});

// Ensure config exists before any DOM-ready handlers use it
try {
  if (!window.APP_DATA || typeof window.APP_DATA !== 'object') {
    const tpl = document.getElementById('app-data');
    if (tpl) {
      const rawText = (tpl.textContent || tpl.innerHTML || '').trim();
      const cfg = JSON.parse(rawText || '{}');
      window.APP_DATA = {
        userTier: (cfg && cfg.userTier) || 'free',
        availableModels: (cfg && cfg.availableModels) || [],
        voiceCapabilities: (cfg && cfg.voiceCapabilities) || {},
        loggedIn: !!(cfg && cfg.loggedIn),
        username: (cfg && cfg.username) || null,
        saveThoughts: cfg && cfg.saveThoughts !== undefined ? cfg.saveThoughts : true,
        sendThoughts: cfg && cfg.sendThoughts !== undefined ? cfg.sendThoughts : false,
        renderMarkdown: cfg && cfg.renderMarkdown !== undefined ? cfg.renderMarkdown : true,
        autoplayTTS: cfg && cfg.autoplayTTS !== undefined ? cfg.autoplayTTS : false,
        webSearch: cfg && cfg.webSearch !== undefined ? cfg.webSearch : false,
        voiceMode: cfg && cfg.voiceMode !== undefined ? cfg.voiceMode : false,
        lastSet: (cfg && cfg.lastSet) || null,
        lastModel: (cfg && cfg.lastModel) || null,
      };
      window.DEFAULT_SYSTEM_PROMPT = (cfg && cfg.defaultSystemPrompt) || window.DEFAULT_SYSTEM_PROMPT || '';
    } else {
      window.APP_DATA = { userTier: 'free', availableModels: [], loggedIn: false, saveThoughts: true, sendThoughts: false, renderMarkdown: true, autoplayTTS: false, webSearch: false, voiceMode: false };
      window.DEFAULT_SYSTEM_PROMPT = window.DEFAULT_SYSTEM_PROMPT || '';
    }
  }
  // Fallback: if template was empty or missing values, populate from DOM
  try {
    const root = document.getElementById('app-root') || document.body;
    const ds = root ? root.dataset : {};
    if (ds) {
      if ((ds.loggedIn || '').length) { window.APP_DATA.loggedIn = (ds.loggedIn === 'true'); }
      if ((ds.userTier || '').length) { window.APP_DATA.userTier = ds.userTier; }
      if ((ds.defaultSystemPrompt || '').length && !window.DEFAULT_SYSTEM_PROMPT) {
        window.DEFAULT_SYSTEM_PROMPT = ds.defaultSystemPrompt;
      }
    }
    if (!window.APP_DATA.availableModels || window.APP_DATA.availableModels.length === 0) {
      const opts = Array.from(document.querySelectorAll('#modelSelect option'));
      window.APP_DATA.availableModels = opts.map(o => ({ provider_name: o.value, tier: o.getAttribute('data-tier') || 'free' }));
    }
  } catch (_) {}
} catch (e) { /* no-op */ }

if (window.EncKey && window.EncKey.purgeNonRememberedSlots && (!window.APP_DATA || !window.APP_DATA.loggedIn)) {
  window.EncKey.purgeNonRememberedSlots();
}

// ── Native Mic Bridge ────────────────────────────────────────────────────────
(function() {
  const hasCapacitor = !!(window.Capacitor && window.Capacitor.nativePromise);
  const isAndroid = /Android/.test(navigator.userAgent);
  window.nativeMicAvailable = false;

  if (hasCapacitor && isAndroid) {
    window.NativeMic = {
      isAvailable: function() { 
        return !!(window.Capacitor && window.Capacitor.nativePromise);
      },
      requestPermission: function() {
        return window.Capacitor.nativePromise('NativeMic', 'requestPermission', {});
      },
      isRecording: function() {
        return window.Capacitor.nativePromise('NativeMic', 'isRecording', {});
      },
      start: function(options) {
        return window.Capacitor.nativePromise('NativeMic', 'start', options || {});
      },
      stop: function() {
        return window.Capacitor.nativePromise('NativeMic', 'stop', {});
      },
      enterVoiceRoute: function() {
        return window.Capacitor.nativePromise('NativeMic', 'enterVoiceRoute', {});
      },
      exitVoiceRoute: function() {
        return window.Capacitor.nativePromise('NativeMic', 'exitVoiceRoute', {});
      },
      addListener: function(eventName, callback) {
        return window.Capacitor.addListener('NativeMic', eventName, callback);
      }
    };
    window.nativeMicAvailable = true;

    window._recoverNativeVoice = function () {
      return ChatVoiceMode.releaseNativeVoice(window.NativeMic, window.NativeVoiceTts);
    };
    window.addEventListener('pagehide', function () {
      ChatVoiceMode.releaseNativeVoice(window.NativeMic, window.NativeVoiceTts);
    });

    window.NativeVoiceTts = {
      isAvailable: function () {
        return !!(window.Capacitor && window.Capacitor.nativePromise);
      },
      beginSession: function () {
        return window.Capacitor.nativePromise('NativeVoiceTts', 'beginSession', {});
      },
      enqueue: function (url) {
        return window.Capacitor.nativePromise('NativeVoiceTts', 'enqueue', { url: url });
      },
      markEndOfQueue: function () {
        return window.Capacitor.nativePromise('NativeVoiceTts', 'markEndOfQueue', {});
      },
      play: function (url) {
        return window.Capacitor.nativePromise('NativeVoiceTts', 'play', { url: url });
      },
      stop: function () {
        return window.Capacitor.nativePromise('NativeVoiceTts', 'stop', {});
      },
      // Older APKs lack these; the call rejects and barge-in stops instead.
      pause: function () {
        return window.Capacitor.nativePromise('NativeVoiceTts', 'pause', {});
      },
      resume: function () {
        return window.Capacitor.nativePromise('NativeVoiceTts', 'resume', {});
      },
      addListener: function (eventName, callback) {
        return window.Capacitor.addListener('NativeVoiceTts', eventName, callback);
      }
    };
    window.nativeVoiceTtsAvailable = true;
  }
})();

// HTTP/session client (static/session-client.js): single owner of fetch
// bootstrap, CSRF refresh, 401 retry, generate retry and voice HTTP helpers.
// Chat keeps DOM callbacks (location, CSRF meta, login state) here.
const SESSION_EXPIRED_SEND_MSG = ChatSessionClient.SESSION_EXPIRED_SEND_MSG;

var sessionClient = ChatSessionClient.createSessionClient({
  getLoggedIn: function () { return !!(window.APP_DATA && window.APP_DATA.loggedIn); },
  getCsrfToken: function () { return window.CSRF_TOKEN; },
  setCsrfToken: function (token) {
    window.CSRF_TOKEN = token;
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) meta.setAttribute('content', token);
  },
  redirectHome: function () { window.location.href = '/'; }
});
sessionClient.installFetchInterceptor();

var activitySync = ChatActivitySync.createActivitySync({
  fetch: function (url, init) { return fetch(url, init); },
  refreshSession: function () { return sessionClient.refreshSession(); },
  refreshCsrfInit: function (init) { return sessionClient.refreshCsrfInit(init); },
  response401Kind: function (response) { return sessionClient.response401Kind(response); },
  headers: function () { return sessionClient.withCsrf({ 'Content-Type': 'application/json' }); },
  createSetName: function () {
    var names = new Set();
    $('#set-selector option').each(function () { names.add($(this).attr('data-name') || $(this).text()); });
    var name = 'New Chat';
    var n = 2;
    while (names.has(name)) name = 'New Chat ' + n++;
    return name;
  },
  onState: function (state) {
    var indicator = document.getElementById('activity-status');
    if (!indicator) {
      indicator = document.createElement('span');
      indicator.id = 'activity-status';
      indicator.setAttribute('role', 'status');
      var button = document.getElementById('send-button');
      if (button) button.parentNode.appendChild(indicator);
    }
    indicator.textContent = state === 'idle' ? '' : ' ' + state.replace('-', ' ');
    if (window.activityUiReady && typeof chatRequests !== 'undefined' && !window.voiceModeActive) {
      setGeneratingState(state === 'sending' || state === 'streaming' || state === 'saving' || chatRequests.isGenerating());
    }
  },
  onEvent: renderRecoveredActivity,
  onInterrupted: renderInterruptedActivity,
  reconcile: async function (setId) {
    if (!setId || setId !== currentSetId()) return;
    var response = await activitySync.request('/load_set', {
      method: 'POST', headers: withCsrf({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ set_id: setId, limit: 1, thumbnails: true })
    });
    if (response.ok && setId === currentSetId()) noteSetVersionFromResponse(await response.json());
  }
});
window.activitySync = activitySync;
// Recovered-activity rendering lives in static/chat-generation.js.
function renderRecoveredActivity(event) {
  chatGeneration.renderRecoveredActivity(event);
}
function renderInterruptedActivity() {
  chatGeneration.renderInterruptedActivity();
}
function discoverActivity(setId, loadGen) {
  return chatGeneration.discoverActivity(setId, loadGen);
}
function recoverActivity() { activitySync.recover().catch(function () {}); }
window.addEventListener('online', recoverActivity);
window.addEventListener('focus', recoverActivity);
window.addEventListener('resume', recoverActivity);
document.addEventListener('visibilitychange', function () { if (!document.hidden) recoverActivity(); });

function redirectHomeOnAuthFailure() {
  return sessionClient.redirectHomeOnAuthFailure();
}

try {
  var appRoot = document.getElementById('app-root');
  if (appRoot && appRoot.dataset) {
    window.CSRF_TOKEN = appRoot.dataset.csrfToken || window.CSRF_TOKEN;
  }
  if (!window.CSRF_TOKEN) {
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) {
      window.CSRF_TOKEN = meta.getAttribute('content');
    }
  }
} catch (e) { /* no-op */ }

// Session bootstrap lives in the owned client (single shared attempt,
// guest bypass, error recovery). Chat keeps only the thin adapter.
function refreshSession() {
  return sessionClient.refreshSession();
}

// Rebuild a cached fetch init's X-CSRF-Token header after a session
// refresh (headers were snapshotted by withCsrf at call time).
function refreshCsrfInit(init) {
  return sessionClient.refreshCsrfInit(init);
}



function historyImageUrl(pairIndex, imageIndex) {
  var setId = (window.APP_DATA && window.APP_DATA.lastSetId) || '';
  var version = (window.APP_DATA && window.APP_DATA.setVersion != null)
    ? window.APP_DATA.setVersion : 0;
  var idx = imageIndex == null ? 0 : imageIndex;
  return '/history_image/' + encodeURIComponent(setId)
    + '/' + encodeURIComponent(String(version))
    + '/' + encodeURIComponent(String(pairIndex))
    + '/' + encodeURIComponent(String(idx));
}

function historyThumbUrl(pairIndex, imageIndex) {
  return historyImageUrl(pairIndex, imageIndex) + '?size=thumb';
}

function sleepMs(ms) {
  return sessionClient.sleepMs(ms);
}

function isRetryableVoiceStatus(status) {
  return sessionClient.isRetryableVoiceStatus(status);
}

// Voice HTTP goes through activitySync.request (static/activity-sync.js).
var voiceHttp = ChatActivitySync.createVoiceHttp(activitySync);

function fetchVoiceRetry(url, buildOptions) {
  return voiceHttp.fetchVoiceRetry(url, buildOptions);
}

function postVoiceSttXhr(url, buildOptions) {
  return voiceHttp.postVoiceSttXhr(url, buildOptions);
}

function withCsrf(headers) {
  return sessionClient.withCsrf(headers);
}

async function withCsrfAsync(headers) {
  return sessionClient.withCsrfAsync(headers);
}


function syncSelectedOptionVersion(version) {
  var $opt = $('#set-selector option:selected');
  if ($opt.length) $opt.attr('data-version', String(version));
}

/** Live selection, version transitions and request bindings live in
 *  static/conversation-state.js (reads advance only; mutations/409
 *  authoritative). window.APP_DATA stays the single store; the option sync
 *  above is the DOM callback. */
var setContext = ChatConversationState.createSetContext({
  getAppData: function () { return window.APP_DATA; },
  ensureAppData: function () {
    if (!window.APP_DATA) window.APP_DATA = {};
    return window.APP_DATA;
  },
  selectorValue: function () { return $('#set-selector').val(); },
  selectedOption: function () {
    var $o = $('#set-selector option:selected');
    return { name: $o.attr('data-name'), text: $o.text(), value: $o.val() };
  },
  syncSelectedOptionVersion: syncSelectedOptionVersion,
  currentGen: function () { return historyWindow.snapshot().setGen; },
  isLiveGen: function (gen) { return historyWindow.isLiveGen(gen); },
  isLiveSeq: function (seq) { return chatRequests.isLive(seq); }
});

function applySetVersion(version, setId, options) {
  setContext.applySetVersion(version, setId, options);
}

function currentSetId() {
  return setContext.currentSetId();
}

function currentSetIdentity() {
  return setContext.currentSetIdentity();
}

function noteSetVersionFromResponse(data) {
  setContext.noteSetVersionFromResponse(data);
}

function noteSetVersionFromRead(data) {
  setContext.noteSetVersionFromRead(data);
}

/** After chat/regenerate persist, CAS version advances by one. Update immediately
 *  so delete/reset don't race the async loadSets() refresh. */
function noteLocalVersionBumpAfterPersist() {
  if (!window.APP_DATA) return;
  var result = ChatConversationState.noteLocalVersionBumpAfterPersistTo(window.APP_DATA);
  if (result && result.syncVersion != null) syncSelectedOptionVersion(result.syncVersion);
}

// History window and set-generation fencing (static/conversation-state.js).
// Single authority for offset/total/has-more/loading/generation.
var historyWindow = ChatConversationState.createHistoryWindow(ChatConversationState.HISTORY_PAGE_SIZE);
var HISTORY_PAGE_SIZE = ChatConversationState.HISTORY_PAGE_SIZE;

function liveUserPairIndex(userMessageElement) {
  var el = userMessageElement && userMessageElement.jquery ? userMessageElement[0] : userMessageElement;
  if (!el) return -1;
  var nodes = document.querySelectorAll('#chat-content .message.user-message');
  var i = Array.prototype.indexOf.call(nodes, el);
  if (i < 0) return -1;
  return ChatConversationState.userPairIndexForDomIndex(historyWindow.getOffset(), i);
}

function isLocalOnlyTurn(el) {
  var node = el && el.jquery ? el[0] : el;
  if (!node) return false;
  if (node.getAttribute('data-local-only') === '1') return true;
  var prev = node.previousElementSibling;
  if (node.classList && node.classList.contains('ai-message') && prev
      && prev.classList.contains('user-message')
      && prev.getAttribute('data-local-only') === '1') {
    return true;
  }
  return false;
}

function markLocalOnlyTurn($user, $ai) {
  if ($user && $user.length) $user.attr('data-local-only', '1');
  if ($ai && $ai.length) $ai.attr('data-local-only', '1');
}

function clearLocalOnlyTurn($user, $ai) {
  if ($user && $user.length) $user.removeAttr('data-local-only');
  if ($ai && $ai.length) $ai.removeAttr('data-local-only');
}

function removeLocalOnlyTurn($user) {
  if (!$user || !$user.length) return;
  var $ai = $user.next('.message.ai-message');
  $ai.remove();
  $user.remove();
  reindexUserPairIndices();
  if (typeof updateLoadOlderBar === 'function') updateLoadOlderBar();
}

function paintFailedAiTurn($user, errorText) {
  if (!$user || !$user.length) return $();
  var $ai = $user.next('.message.ai-message');
  if (!$ai.length) {
    appendMessage(null, 'ai-message');
    $ai = $user.next('.message.ai-message');
  }
  if (!$ai.length) return $();
  replaceChildrenNative($ai[0], buildAiErrorChildren(errorText));
  markLocalOnlyTurn($user, $ai);
  // Terminal chrome: settle the bound stream source keeping its last
  // published text, or bind a finished empty source for a fresh shell.
  var failedHost = $ai[0];
  var failedSource = messagePlaybackRegistry.get(failedHost);
  if (failedSource) failedSource.finish();
  else bindMessagePlaybackSource(failedHost, { original: '', visible: '', boundSeq: null, finished: true });
  chatGeneration.dropLiveStreamSource(failedSource);
  return $ai;
}

function reindexUserPairIndices() {
  var nodes = document.querySelectorAll('#chat-content .message.user-message');
  for (var i = 0; i < nodes.length; i++) {
    var pairIndex = ChatConversationState.userPairIndexForDomIndex(historyWindow.getOffset(), i);
    nodes[i].setAttribute('data-pair-index', String(pairIndex));
    var img = nodes[i].querySelector('img.chat-image');
    if (img) img.setAttribute('data-pair-index', String(pairIndex));
  }
}

// Conversation mutations (reset, rename/delete set, delete/fork a turn,
// prompt/memory saves) live in static/conversation-mutations.js.
function currentLoadSets() {
  return typeof window.loadSets === 'function' ? window.loadSets : null;
}

var conversationMutations = ChatConversationMutations.createConversationMutations({
  $: $,
  querySelectorAll: function (selector) { return document.querySelectorAll(selector); },
  request: function (url, init) { return activitySync.request(url, init); },
  withCsrf: function (headers) { return withCsrf(headers); },
  setContext: setContext,
  conversationState: ChatConversationState,
  historyWindow: historyWindow,
  getAppData: function () { return window.APP_DATA; },
  getLoadSets: currentLoadSets,
  appendMessage: function (text, cls) { return appendMessage(text, cls); },
  refreshSession: function () { return refreshSession(); },
  redirectHomeOnAuthFailure: function () { return redirectHomeOnAuthFailure(); },
  liveUserPairIndex: function (el) { return liveUserPairIndex(el); },
  isLocalOnlyTurn: function (el) { return isLocalOnlyTurn(el); },
  removeLocalOnlyTurn: function ($user) { removeLocalOnlyTurn($user); },
  reindexUserPairIndices: function () { reindexUserPairIndices(); },
  updateLoadOlderBar: function () { updateLoadOlderBar(); },
  console: console
});

function parseJsonOrEmpty(response) {
  return response.text().then(function(t) {
    if (!t) return {};
    try { return JSON.parse(t); } catch (e) { return { error: t }; }
  });
}

function submitResetChat(isRetry, capturedTarget, capturedGen) {
  return conversationMutations.submitResetChat(isRetry, capturedTarget, capturedGen);
}

function submitRenameSet(setId, oldName, newName, isRetry, capturedTarget, capturedGen) {
  conversationMutations.submitRenameSet(setId, oldName, newName, isRetry, capturedTarget, capturedGen);
}

function submitDeleteSet(setId, setName, isRetry, capturedTarget, capturedGen) {
  conversationMutations.submitDeleteSet(setId, setName, isRetry, capturedTarget, capturedGen);
}

function showEncKeyGateLoading(message) {
  var $encGate = $('#enc-key-gate');
  if (!$encGate.length) {
    return;
  }
  $encGate.removeClass('d-none');
  $('#enc-key-gate-spinner').show();
  $('#enc-key-gate-actions').addClass('d-none');
  $encGate.find('.enc-key-gate-message').text(message || 'Loading your sets…');
}

function showEncKeyGateError(err) {
  var $encGate = $('#enc-key-gate');
  if (!$encGate.length) {
    return;
  }
  $('#enc-key-gate-spinner').hide();
  $('#enc-key-gate-actions').removeClass('d-none');
  var msg = err && err.message ? err.message : 'Encryption key unavailable.';
  if (/authentication cancelled/i.test(msg)) {
    msg = 'Unlock cancelled. Try again or sign out and log in.';
  } else if (window.EncKey && window.EncKey.isNativeSecureStorage && window.EncKey.isNativeSecureStorage()) {
    if (/not found|unavailable|failed to read/i.test(msg)) {
      msg = 'Encryption key not found on this device. Sign out and log in again.';
    }
  }
  $encGate.find('.enc-key-gate-message').text(msg);
}

function hideEncKeyGate() {
  $('#enc-key-gate').addClass('d-none');
}

var encKeyGate = ChatEncKeyGate.createEncKeyGate({
  getStorage: function () { return sessionStorage; },
  loadChatSets: function () {
    if (typeof window.loadChatSets !== 'function') {
      throw new Error('Chat is still starting. Try again.');
    }
    return window.loadChatSets();
  },
  showLoading: showEncKeyGateLoading,
  showError: showEncKeyGateError,
  hide: hideEncKeyGate,
  logError: function (err) { console.error('encryption key unavailable on chat load', err); }
});
function beginEncKeyUnlockFlow(fromUser) {
  return encKeyGate.begin(fromUser);
}

// 401 classification lives in the owned session client; chat keeps thin
// adapters so call sites stay unchanged.
async function response401Message(response) {
  return sessionClient.response401Message(response);
}

async function response401Kind(response) {
  return sessionClient.response401Kind(response);
}

async function handle401OrRetry(response, retryFn) {
  return sessionClient.handle401OrRetry(response, retryFn);
}

// Account actions live in static/chat-privacy.js.
var accountActions = ChatPrivacy.createAccountActions({
  getAppData: function () { return window.APP_DATA; },
  getCsrfToken: function () { return window.CSRF_TOKEN; },
  request: function (url, init) { return activitySync.request(url, init); },
  confirm: function (message) { return window.confirm(message); },
  alert: function (message) { alert(message); },
  navigate: function (href) { window.location.href = href; },
  getEncKey: function () { return window.EncKey || null; },
  console: console
});

function logoutThisComputer() {
  accountActions.logoutThisComputer();
}

// Settings panel behavior (collapse on small screens)
$(function() {
  $(document).on('click', '.logout-this-computer', function (e) {
    e.preventDefault();
    logoutThisComputer();
  });
  try {
    if (window.NativeBridge) {
      window.NativeBridge.revealServerSettingsEntry(document, 'native-server-card');
    }
  } catch (e) { /* ignore */ }
  if (window.APP_DATA && window.APP_DATA.loggedIn) {
    var $hint = $('#enc-key-storage-hint');
    if ($hint.length) {
      $hint.text('Your chat key is stored in a cookie this page cannot read.');
    }
  }
  try {
    var $collapseEl = $('#settingsCollapse');
    var collapseEl = $collapseEl[0];
    var $settingsCol = $('#settings-col');
    var $chatArea = $('#chat-area');
    if (!$collapseEl.length || !$settingsCol.length || !$chatArea.length) return;

    var bsCollapse = bootstrap.Collapse.getOrCreateInstance(collapseEl, { toggle: false });

    function applyState(open) {
      if (!open) { $settingsCol.addClass('d-none'); } else { $settingsCol.removeClass('d-none'); }
      if ($(window).width() >= 768) {
        if (!open) { $chatArea.removeClass('col-md-8').addClass('col-md-12'); }
        else { $chatArea.removeClass('col-md-12').addClass('col-md-8'); }
      } else {
        $chatArea.removeClass('col-md-12').addClass('col-md-8');
      }
    }

    if ($(window).width() >= 768) { bsCollapse.show(); } else { bsCollapse.hide(); }
    applyState(bsCollapse._isShown || $collapseEl.hasClass('show'));

    $collapseEl.on('shown.bs.collapse', function() { applyState(true); });
    $collapseEl.on('hidden.bs.collapse', function() { applyState(false); });
    $(window).on('resize', function() {
      if ($(window).width() >= 768) bsCollapse.show();
      applyState($collapseEl.hasClass('show'));
    });
  } catch (e) { console.debug('settings collapse init error', e); }
});

// Global helpers and state
// Pure string replace — do NOT use createTextNode + div.innerHTML here.
// That pattern is a CodeQL js/xss-through-dom source (DOM text) that later
// flows into .html() sinks across appendMessage / system errors.
// Owned by static/chat-renderer.js; thin adapters preserve call sites.
function escapeHTML(str) {
  return ChatRenderer.escapeHTML(str);
}

// Inverse of the common entities produced by escapeHTML.
// Used only to undo pre-escaping before highlight.js (which escapes again).
function decodeHTMLEntities(str) {
  return ChatRenderer.decodeHTMLEntities(str);
}

// Clipboard writes live in static/clipboard.js (insecure-context fallback).
function copyToClipboard(text) {
  return ChatClipboard.copyText(text, { navigator: navigator, document: document, isSecureContext: window.isSecureContext });
}

// Accept only data:image/*;base64,... URLs for <img src>.
// Owned by static/chat-renderer.js; thin adapter preserves call sites.
function sanitizeDataImageSrc(src) {
  return ChatRenderer.sanitizeDataImageSrc(src);
}

function isSupportedChatImageFile(file) {
  return ChatRenderer.isSupportedChatImageFile(file);
}

// Build the user-message display node without interpreting message text as HTML
// (CodeQL js/xss-through-dom). Text goes through createTextNode only; images use
// a reconstructed data:image URL from sanitizeDataImageSrc.
// Rendering builders live in static/chat-renderer.js; thin adapters keep
// call sites and CodeQL separation (exception text never shares a param
// with an innerHTML sink). Chat keeps DOM/event composition.
function buildUserMessageSpan(text, imageSrc, opts) {
  return chatRenderer.buildUserMessageSpan(text, imageSrc, opts);
}

// Append plain text (with optional newlines → <br>) without HTML interpretation.
function appendPlainTextWithBreaks(parent, text) {
  return chatRenderer.appendPlainTextWithBreaks(parent, text);
}

// System/error chrome: fixed label + plain text only (createTextNode).
// Accepts only a scalar string — never options objects (CodeQL js/xss-through-exception
// is field-insensitive and would join error text with sibling fields like href).
function buildStatusMessageContent(className, text) {
  return chatRenderer.buildStatusMessageContent(className, text);
}

// Dedicated sets-load failure UI. Exception text is textContent only; the logout
// href is a string literal so it cannot be joined with error.message by analysis.
function buildSetsLoadErrorContent(errorText) {
  return chatRenderer.buildSetsLoadErrorContent(errorText);
}

// AI chrome builders — kept as separate functions so exception strings never
// share a parameter/object with an innerHTML sink (CodeQL js/xss-through-exception).

function buildAiLabelFragment() {
  return chatRenderer.buildAiLabelFragment();
}

// History load only. `safeHtml` must already be produced by formatAiMessage /
// renderMarkdown (escapeHTML). Do not pass err.message here.
function buildAiHistoryChildren(safeHtml) {
  return chatRenderer.buildAiHistoryChildren(safeHtml);
}

// Failed regenerate/chat: exception text via textContent only (never innerHTML).
function buildAiErrorChildren(errorText) {
  return chatRenderer.buildAiErrorChildren(errorText);
}

// Streaming / regenerate placeholder shell (static chrome only).
function buildAiStreamChildren() {
  return chatRenderer.buildAiStreamChildren();
}

// History view (bubble mounting, history pages, load-older bar, older-page
// loads, full-pair pre-reads) lives in static/history-view.js.
var historyView = ChatHistoryView.createHistoryView({
  $: $,
  document: document,
  conversationState: ChatConversationState,
  historyWindow: historyWindow,
  setContext: setContext,
  withCsrfAsync: function (headers) { return withCsrfAsync(headers); },
  request: function (url, init) { return activitySync.request(url, init); },
  redirectHomeOnAuthFailure: function () { return redirectHomeOnAuthFailure(); },
  handle401OrRetry: function (response, retryFn) { return handle401OrRetry(response, retryFn); },
  appendMessage: function (text, cls, pairIndex, mountOpts) { return appendMessage(text, cls, pairIndex, mountOpts); },
  replaceChildrenNative: function (parent, node) { replaceChildrenNative(parent, node); },
  buildAiHistoryChildren: function (safeHtml) { return buildAiHistoryChildren(safeHtml); },
  formatAiMessage: function (text) { return formatAiMessage(text); },
  bindMessagePlaybackSource: function (hostEl, site) { return bindMessagePlaybackSource(hostEl, site); },
  finishLiveStreamSource: function () { chatGeneration.finishLiveStreamSource(); },
  shouldStickChatToBottom: function () { return shouldStickChatToBottom(); },
  scrollToBottom: function () { scrollToBottom(); },
  startDeferredThumbs: function (root, newestFirst) { startDeferredThumbs(root, newestFirst); },
  getAppData: function () { return window.APP_DATA; },
  setTimeout: function (fn, ms) { return setTimeout(fn, ms); },
  console: console
});

// Mount a pre-built message node into #chat-content (shared chrome, no content).
function mountChatMessage(hostEl, mountOpts) {
  historyView.mountChatMessage(hostEl, mountOpts);
}

// History AI bubble — separate entry point from appendMessage so exception text
// that flows into appendMessage(message, 'error-message') cannot reach innerHTML
// via field-insensitive joining of the shared `message` parameter.
function appendAiHistoryMessage(safeHtml, mountOpts) {
  return historyView.appendAiHistoryMessage(safeHtml, mountOpts);
}

// Sets-load failure with logout affordance — not routed through appendMessage.
function appendSetsLoadError(errorText) {
  const $messageElement = $('<div>').addClass('message error-message');
  replaceChildrenNative($messageElement[0], buildSetsLoadErrorContent(errorText));
  mountChatMessage($messageElement[0]);
  return $messageElement;
}

function buildAiRegenerateContainer(enabled) {
  return chatRenderer.buildAiRegenerateContainer(enabled);
}

// Marked/highlight.js wiring lives in the owned renderer; chat keeps the
// single configuration call so code fences highlight exactly as before.
chatRenderer.configureMarked();

function renderMarkdown(text) {
  return chatRenderer.renderMarkdown(text);
}

// Top-level on purpose: appendHistoryPair / applyHistoryPage run outside the
// logged-in document.ready closure (a nested helper is ReferenceError there).
// History adapter: whole-text projection, no console stripping.
function formatAiMessage(text) {
  return chatRenderer.formatAiMessage(text);
}

// Scroll helpers for the chat content container (static/chat-scroll.js)
var chatScroller = ChatScroll.createChatScroller({
  getContainer: function () { return document.getElementById('chat-content'); },
  isVoiceModeActive: function () { return !!window.voiceModeActive; },
  requestAnimationFrame: typeof requestAnimationFrame === 'function'
    ? function (fn) { return requestAnimationFrame(fn); }
    : null,
  setTimeout: function (fn, ms) { return setTimeout(fn, ms); }
});

function isAtBottom() {
  return chatScroller.isAtBottom();
}

function shouldStickChatToBottom() {
  return chatScroller.shouldStick();
}

function scrollToBottom() {
  chatScroller.scrollToBottom();
}

// Voice lifecycle lives in static/voice-lifecycle.js; rendering lives in
// static/chat-renderer.js; sentence queues live in static/tts-playback.js.
// Chat keeps DOM/event composition with explicit adapters here.
var voiceLifecycle = ChatVoiceLifecycle.createVoiceLifecycle({
  now: function () { return Date.now(); },
  createAudio: function () { return new Audio(); },
  createAbortController: function () { return new AbortController(); },
  revokeUrl: function (url) { try { URL.revokeObjectURL(url); } catch (e) { /* ignore */ } },
  resetPlayButton: function (button) { resetPlayButtonUi(button); },
  clearMessageUi: function () { clearMessageTtsPlayingUi(); },
  syncSendButton: function () {
    if (typeof syncSendButtonState === 'function') syncSendButtonState();
  },
  isVoiceModeActive: function () { return !!window.voiceModeActive; },
  stopNativePlayback: function () {
    if (window.NativeVoiceTts && window.nativeVoiceTtsAvailable) {
      window.NativeVoiceTts.stop().catch(function () {});
    }
  },
  pauseNativePlayback: function () {
    var tts = window.NativeVoiceTts;
    if (!tts || !window.nativeVoiceTtsAvailable || typeof tts.pause !== 'function') return null;
    return tts.pause();
  },
  resumeNativePlayback: function () {
    var tts = window.NativeVoiceTts;
    if (!tts || !window.nativeVoiceTtsAvailable || typeof tts.resume !== 'function') {
      return Promise.resolve({ resumed: false });
    }
    return tts.resume();
  }
});
// Thresholds are owned; chat keeps read-only aliases.
const TTS_LISTEN_COOLDOWN_MS = ChatVoiceLifecycle.TTS_LISTEN_COOLDOWN_MS;
/** In-flight desktop voice-mode STT upload; top-level so playTTS can abort it. */
let voiceSttAbortController = null;
/** Sentence/clip bounds live in the owned TTS playback unit; chat keeps read-only aliases. */
const MAX_TTS_SENTENCE_RETRIES = ChatTtsPlayback.MAX_TTS_SENTENCE_RETRIES;
/** Includes token requests, downloads, ready clips, and the clip being written to AudioTrack. */
const MAX_NATIVE_TTS_LOOKAHEAD = ChatTtsPlayback.MAX_NATIVE_TTS_LOOKAHEAD;
/** Total attempts to fetch one clip from /tts_stream (within the server's replay budget). */
const MAX_TTS_CLIP_ATTEMPTS = ChatTtsPlayback.MAX_TTS_CLIP_ATTEMPTS;
/** Backoff between clip GET retries; grows with the attempt number. */
const TTS_CLIP_RETRY_BACKOFF_MS = ChatTtsPlayback.TTS_CLIP_RETRY_BACKOFF_MS;

// Desktop clip pipeline (owned sentence/clip loops in static/tts-playback.js
// using the single voice lifecycle + voice-text; explicit HTTP/audio adapters).
var desktopTts = ChatTtsPlayback.createDesktopPlaybackController({
  voiceLifecycle: voiceLifecycle,
  setTimeout: function (fn, ms) { return setTimeout(fn, ms); },
  clearTimeout: function (id) { clearTimeout(id); },
  clip: {
    isLive: function (sessionId) { return desktopTtsIsLive(sessionId) && isLiveVoiceBinding(desktopTtsBinding); },
    getSetId: function () { return window.APP_DATA && window.APP_DATA.loggedIn && desktopTtsBinding && desktopTtsBinding.setId; },
    sanitize: function (text) { return sanitizeForTTS(text); },
    hasPreload: function (key) { return voiceLifecycle.hasPreload(key); },
    getPreload: function (key) { return voiceLifecycle.getPreload(key); },
    setPreload: function (key, promise) { voiceLifecycle.setPreload(key, promise); },
    deletePreload: function (key) { voiceLifecycle.deletePreload(key); },
    getAbortSignal: function () { return voiceLifecycle.getDesktopAbortSignal(); },
    fetchVoiceRetry: function (url, buildOptions, attempts) { return fetchVoiceRetry(url, buildOptions, attempts); },
    withCsrf: function (headers) { return withCsrf(headers); },
    getAudio: function () { return getDesktopTtsAudio(); },
    createObjectUrl: function (blob) { return URL.createObjectURL(blob); },
    revokeObjectUrl: function (url) { try { URL.revokeObjectURL(url); } catch (e) { /* ignore */ } },
    adoptBlobUrl: function (url) { voiceLifecycle.adoptBlobUrl(url); },
    releaseBlobUrl: function (url) { voiceLifecycle.releaseBlobUrlIfCurrent(url); },
    isVoiceModeActive: function () { return !!window.voiceModeActive; },
    noteClipStarted: function () { voiceLifecycle.noteDesktopClipStarted(); },
    noteClipFinished: function () { voiceLifecycle.noteDesktopClipFinished(); },
    notifyStarted: function () {
      if (typeof window.notifyVoiceModeTtsStarted === 'function') window.notifyVoiceModeTtsStarted();
    },
    notifyEnded: function () {
      if (typeof window.notifyVoiceModeTtsEnded === 'function') window.notifyVoiceModeTtsEnded();
    },
    logError: function () { console.error.apply(console, arguments); }
  }
});
var desktopTtsClip = desktopTts.clip;
var desktopTtsBinding = null;

function clearDesktopTtsPreloads() {
  voiceLifecycle.clearPreloads();
}


function armTtsListenCooldown() {
  voiceLifecycle.armListenCooldown();
}

function resetPlayButtonUi(button) {
  if (!button) return;
  $(button).removeClass('playing').prop('disabled', false).html('<i class="bi bi-play-fill"></i>');
}

function getDesktopTtsAudio() {
  return voiceLifecycle.getDesktopAudio();
}

/**
 * Reset the shared <audio> between utterances/sessions.
 * Important: do NOT call audio.load() after every stop — that re-arms autoplay
 * blocking so the 1st play works and the 2nd (after async /tts) silently fails.
 */
function resetDesktopTtsAudioElement() {
  voiceLifecycle.resetDesktopAudioElement();
}

/**
 * Must run synchronously inside a click/tap handler before any await/fetch.
 * Primes the shared Audio element so later play() after /tts is allowed.
 * Only clears the element if it still holds the silent unlock clip — never
 * pauses a real /tts_stream that may already have been assigned.
 */
function primeDesktopTtsAudioFromGesture() {
  const audio = getDesktopTtsAudio();
  if (audio.dataset && audio.dataset.ttsPrimed === '1') return;
  // Minimal valid silent WAV (very short).
  var silent =
    'data:audio/wav;base64,UklGRigAAABXQVZFZm10IBAAAAABAAEAESsAACJWAAACABAAZGF0YQQAAAAAAA==';
  try {
    audio.muted = true;
    audio.src = silent;
    var p = audio.play();
    if (p && typeof p.then === 'function') {
      p.then(function () {
        // If real TTS already replaced src, leave it alone.
        var src = audio.currentSrc || audio.src || '';
        if (src.indexOf('data:audio/wav') !== 0) {
          audio.muted = false;
          if (audio.dataset) audio.dataset.ttsPrimed = '1';
          return;
        }
        try { audio.pause(); } catch (e1) { /* ignore */ }
        audio.muted = false;
        try { audio.removeAttribute('src'); audio.src = ''; } catch (e2) { /* ignore */ }
        if (audio.dataset) audio.dataset.ttsPrimed = '1';
      }).catch(function () {
        audio.muted = false;
      });
    } else {
      audio.muted = false;
      if (audio.dataset) audio.dataset.ttsPrimed = '1';
    }
  } catch (e) {
    try { audio.muted = false; } catch (e3) { /* ignore */ }
  }
}

/**
 * Stop desktop TTS completely. Safe to call when idle.
 * Disposes the queue and settles the active clip, then bumps the session.
 */
function stopCurrentDesktopTts() {
  desktopTts.stop();
  desktopTtsBinding = null;
}

function desktopTtsIsLive(sessionId) {
  return voiceLifecycle.isLiveDesktop(sessionId);
}

// A saved chat is not authorized by the DOM's default selection. Only an
// explicitly loaded server policy can unlock its outbound controls
// (static/chat-privacy.js owns the loaded policy and the gates).
const PRIVACY_LEVELS = ChatPrivacy.PRIVACY_LEVELS;
var chatPrivacy = ChatPrivacy.createChatPrivacy({
  $: $,
  getAppData: function () { return window.APP_DATA; },
  isRemoteActive: function () {
    return !!(remoteSessions && remoteSessions.isRemoteActive());
  },
  remoteIndicatorText: function () { return remoteIndicatorText(); },
  currentSetId: function () { return currentSetId(); },
  isVoiceModeActive: function () { return !!window.voiceModeActive; },
  confirm: function (message) { return confirm(message); },
  captureBinding: function () { return captureVoiceBinding(); },
  isLiveBinding: function (binding) { return isLiveMemoryBinding(binding); },
  request: function (url, init) { return activitySync.request(url, init); },
  withCsrf: function (headers) { return withCsrf(headers); },
  noteSetVersionFromResponse: function (data) { noteSetVersionFromResponse(data); },
  stopVoiceAndTts: function () {
    if (typeof window.stopVoiceMode === 'function' && window.voiceModeActive) window.stopVoiceMode();
    if (typeof window.stopAllTtsPlayback === 'function') window.stopAllTtsPlayback();
  }
});
function privacyEligible(destination, chatLevel) {
  return ChatPrivacy.privacyEligible(destination, chatLevel);
}
function privacyLabel(level) {
  return ChatPrivacy.privacyLabel(level);
}
function chatPolicyReady() {
  return chatPrivacy.chatPolicyReady();
}
function voicePathReady(path) {
  return chatPrivacy.voicePathReady(path);
}
function selectedModelProblem() {
  return chatPrivacy.selectedModelProblem();
}
function refreshPrivacyControls() {
  chatPrivacy.refreshPrivacyControls();
}
function updateSearchToggleVisibility() {
    const $selected = $('#modelSelect option:checked');
    const $searchToggle = $('#web-search-toggle');
    if ($selected.data('search') === true || $selected.data('search') === 'true') {
        $searchToggle.show();
        // Reflect the per-account preference stored on the server.
        if (window.APP_DATA && window.APP_DATA.webSearch) {
            $searchToggle.removeClass('btn-outline-secondary').addClass('btn-primary');
            $searchToggle.attr('title', 'Web Search: ON');
        } else {
            $searchToggle.removeClass('btn-primary').addClass('btn-outline-secondary');
            $searchToggle.attr('title', 'Web Search: OFF');
        }
    } else {
        $searchToggle.hide();
        // Reset search to OFF if not supported
        $searchToggle.removeClass('btn-primary').addClass('btn-outline-secondary');
        $searchToggle.attr('title', 'Web Search: OFF');
    }
    refreshPrivacyControls();
}

// User message wire format ([IMAGE:...] tag) is owned by static/chat-renderer.js.
function parseUserMessageContent(originalText) {
  return ChatRenderer.parseUserMessageContent(originalText);
}

/** Join a late voice fragment onto the previous user utterance. */
function joinVoiceUtterances(previous, next) {
  return ChatVoiceText.joinVoiceUtterances(previous, next);
}

function composeUserMessageContent(text, imageSrc, hasImage) {
  return ChatRenderer.composeUserMessageContent(text, imageSrc, hasImage);
}

function fetchHistoryPair(pairIndex, extra) {
  return historyView.fetchHistoryPair(pairIndex, extra);
}

function updateLoadOlderBar() {
  historyView.updateLoadOlderBar();
}

// Image sinks live in static/history-images.js (blob object URLs only).
function loadHistoryImage(image, url) {
  historyImages.load(image, url);
}

function startDeferredThumbs(root, newestFirst) {
  historyImages.startDeferred(root || document, newestFirst);
}

function applyHistoryPage(data, mode) {
  historyView.applyHistoryPage(data, mode);
}

function loadOlderMessages() {
  // Remote transcripts are already complete (last 50); never page the
  // retained saved set's window from the remote view.
  if (remoteSessions && remoteSessions.isRemoteActive()) return;
  historyView.loadOlderMessages();
}

function sizeEditTextarea(textarea) {
  if (!textarea) return;
  // Grow with content (capped) so long multiline messages are usable while editing.
  textarea.style.height = 'auto';
  var minPx = 140;
  var maxPx = 420;
  var next = Math.max(minPx, Math.min(maxPx, textarea.scrollHeight));
  textarea.style.height = next + 'px';
}

function ensureImageLightbox() {
  let $overlay = $('#image-lightbox');
  if ($overlay.length) return $overlay;
  $overlay = $(
    '<div id="image-lightbox" class="image-lightbox" hidden role="dialog" aria-modal="true" aria-label="Expanded image">' +
      '<button type="button" class="image-lightbox-close" aria-label="Close">&times;</button>' +
      '<img class="image-lightbox-img" alt="Expanded attachment">' +
    '</div>'
  );
  $('body').append($overlay);
  $overlay.on('click', function(e) {
    // Close when clicking backdrop or the close control; ignore clicks on the image itself.
    if (e.target === this || $(e.target).closest('.image-lightbox-close').length) {
      closeImageLightbox();
    }
  });
  return $overlay;
}

function sanitizeLightboxSrc(src) {
  return chatRenderer.sanitizeLightboxSrc(src);
}

function openImageLightbox(src) {
  // src is the sanitized source recorded by loadHistoryImage, never DOM text.
  // Only a reconstructed data:image URL or same-origin /history_image/... path
  // reaches the image sink (CodeQL js/xss-through-dom).
  const safeSrc = sanitizeLightboxSrc(src);
  if (!safeSrc) return;
  const $overlay = ensureImageLightbox();
  loadHistoryImage($overlay.find('.image-lightbox-img')[0], safeSrc);
  $overlay.removeAttr('hidden').addClass('is-open');
  document.body.classList.add('image-lightbox-open');
}

function closeImageLightbox() {
  const $overlay = $('#image-lightbox');
  if (!$overlay.length) return;
  $overlay.removeClass('is-open').attr('hidden', true);
  $overlay.find('.image-lightbox-img').removeAttr('src');
  document.body.classList.remove('image-lightbox-open');
}

// Native-only attach: never jQuery .append(value) with a caller-controlled value.
// jQuery treats strings as HTML (CodeQL js/xss-through-dom); appendChild does not.
function replaceChildrenNative(parent, node) {
  if (!parent) return;
  while (parent.firstChild) parent.removeChild(parent.firstChild);
  if (node) parent.appendChild(node);
}

// Append a message to the chat content.
//
// Content rules (CodeQL — never feed DOM/exception text into HTML sinks):
// - user-message: plain wire text (optional [IMAGE:data:...] tag)
// - system-message / error-message: plain text scalar only (textContent)
// - ai-message: streaming shell only — history HTML uses appendAiHistoryMessage
function appendMessage(message, className, pairIndex, mountOpts) {
  const $messageElement = $('<div>').addClass('message ' + className);
  const host = $messageElement[0];
  const isUser = className && className.indexOf('user-message') !== -1;
  const isAi = className && className.indexOf('ai-message') !== -1;
  const asThumbnail = !!(mountOpts && mountOpts.thumbnail);

  if (isUser) {
    let originalText = message;
    // Wire format is plain text; some legacy callers may still pass display HTML
    // with a leading <strong>You:</strong> label. Strip only that known prefix
    // with string ops — never assign the message to innerHTML (CodeQL js/xss-through-dom).
    if (typeof message === 'string' && /^\s*<strong>\s*You:\s*<\/strong>/i.test(message)) {
      originalText = message
        .replace(/^\s*<strong>\s*You:\s*<\/strong>\s*/i, '')
        .replace(/^\s*You:\s*/, '')
        .trim();
    }

    // Handle image attachments [IMAGE:data:...] or deferred [IMAGE:] markers.
    const parsed = parseUserMessageContent(originalText);
    let displaySrc = parsed.imageSrc;
    if (!displaySrc && parsed.deferred && pairIndex != null
        && window.APP_DATA && window.APP_DATA.loggedIn) {
      displaySrc = asThumbnail
        ? historyThumbUrl(pairIndex, 0)
        : historyImageUrl(pairIndex, 0);
    }
    replaceChildrenNative(host, buildUserMessageSpan(parsed.text, displaySrc, {
      pairIndex: pairIndex,
      thumbnail: asThumbnail,
      deferSrc: !!(mountOpts && mountOpts.deferSrc && displaySrc)
    }));
    // Wire-format plain text only (not HTML); setAttribute does not parse markup.
    host.setAttribute('data-original', composeUserMessageContent(
      parsed.text, displaySrc, parsed.hasImage || parsed.deferred
    ));
    if (asThumbnail) host.setAttribute('data-thumb', '1');
  } else if (isAi) {
    // Stream shell only — never accept bodyHtml here (exception text also enters
    // appendMessage via error-message calls; keep that param off the HTML path).
    replaceChildrenNative(host, buildAiStreamChildren());
  } else {
    // system-message / error-message: textContent path only (scalar string)
    replaceChildrenNative(host, buildStatusMessageContent(className, message));
  }

  if (typeof pairIndex !== 'undefined' && pairIndex !== null) {
    host.setAttribute('data-pair-index', String(pairIndex));
  }

  if (isUser) {
    try {
      const deleteContainer = document.createElement('div');
      deleteContainer.className = 'regenerate-container';

      const editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.className = 'edit-button';
      editBtn.title = 'Edit message';
      const editIcon = document.createElement('i');
      editIcon.className = 'bi bi-pencil-fill';
      editBtn.appendChild(editIcon);

      const deleteBtn = document.createElement('button');
      deleteBtn.type = 'button';
      deleteBtn.className = 'delete-button';
      deleteBtn.title = 'Delete message';
      const delWrap = document.createElement('span');
      delWrap.className = 'delete-icon';
      const delIcon = document.createElement('i');
      delIcon.className = 'bi bi-trash-fill';
      delWrap.appendChild(delIcon);
      deleteBtn.appendChild(delWrap);

      const branchBtn = document.createElement('button');
      branchBtn.type = 'button';
      branchBtn.className = 'branch-button';
      branchBtn.title = 'Branch from here';
      branchBtn.setAttribute('aria-label', 'Branch conversation from here');
      const branchIcon = document.createElement('i');
      branchIcon.className = 'bi bi-diagram-2';
      branchBtn.appendChild(branchIcon);

      deleteContainer.appendChild(editBtn);
      deleteContainer.appendChild(branchBtn);
      deleteContainer.appendChild(deleteBtn);
      host.appendChild(deleteContainer);
    } catch (e) { console.debug('Failed to add buttons:', e); }
  }

  mountChatMessage(host, mountOpts);
  return $messageElement;
}

// Request fencing and aborts (static/conversation-state.js): single owner
// of the sequence and the live AbortController.
var chatRequests = ChatConversationState.createChatRequestTracker();

function isLiveMemoryBinding(binding) {
  return setContext.isLiveTargetBinding(binding);
}

function captureVoiceBinding() {
  return setContext.captureVoiceBinding();
}

function isLiveVoiceBinding(binding) {
  // In the remote view the voice binding is the retained saved set purely
  // for generation fencing (see the remote-view note above); the voice
  // payload itself never carries a set_id while remote is active.
  if (remoteSessions && remoteSessions.isRemoteActive()) {
    return isLiveMemoryBinding(binding) && !!binding.setId;
  }
  return isLiveMemoryBinding(binding)
    && (!(window.APP_DATA && window.APP_DATA.loggedIn) || !!binding.setId);
}

function appendVoiceSetId(form, binding) {
  // Remote view: STT form posts carry no set_id (remote conversations are
  // not saved sets and nothing may write to the retained set); they bind the
  // live remote session instead, which the server checks for ownership.
  if (remoteSessions && remoteSessions.isRemoteActive()) {
    form.append('remote_session_id', remoteSessions.getActiveRemoteId());
    return;
  }
  if (window.APP_DATA && window.APP_DATA.loggedIn && binding.setId) form.append('set_id', binding.setId);
}

function isVoiceTtsActive() {
  return voiceLifecycle.isTtsActive();
}

function syncSendButtonState() {
  const generating = chatRequests.isGenerating();
  const voiceTts = !!window.voiceModeActive && isVoiceTtsActive();
  setGeneratingState(generating || voiceTts);
}

function abortChatRequestQuietly() {
  chatRequests.abortQuietly();
}

// A set switch abandons the outgoing generation (static/chat-generation.js).
function settleChatRequestForSetSwitch() {
  chatGeneration.settleForSetSwitch();
}

function setGeneratingState(isGenerating) {
  const $btn = $('#send-button');
  if (isGenerating) {
    $btn.removeClass('btn-outline-primary').addClass('btn-danger').text('Stop').addClass('is-generating');
  } else {
    $btn.removeClass('btn-danger').addClass('btn-outline-primary').text('Send').removeClass('is-generating');
  }
  refreshPrivacyControls();
}

function handleStopClick() {
  if (typeof window.stopAllTtsPlayback === 'function') {
    window.stopAllTtsPlayback();
  }
  if (typeof chatGeneration.stopRemote === 'function') chatGeneration.stopRemote().catch(function () {});
  activitySync.stop().catch(function () {});
  chatRequests.stopForUser();
  syncSendButtonState();
}

// Sanitize raw markdown text for TTS: strip URLs, citations, code blocks, and formatting
function sanitizeForTTS(text) {
  return ChatVoiceText.sanitizeForTTS(text);
}

// Per-message TTS playback sources, keyed by AI message host. Stream sites
// publish the strings they render; begin/finish/cancel/failure sites bind
// or settle against the request-tracker sequence. No progress is inferred
// from buttons or rendered text; the adapter observer stays a text-change
// wakeup backstop only.
var messagePlaybackRegistry = ChatPlaybackSource.createMessageSourceRegistry({
  sourceDeps: function (boundSeq) {
    return {
      sanitize: function (text) { return sanitizeForTTS(text); },
      isTrackerGenerating: function () { return chatRequests.isGenerating(); },
      isTrackerLive: function (s) { return chatRequests.isLive(s); },
      boundSeq: boundSeq
    };
  },
  captureVoiceBinding: function () { return captureVoiceBinding(); }
});
function bindMessagePlaybackSource(hostEl, site) {
  return messagePlaybackRegistry.bind(hostEl, site);
}

function retargetMessagePlaybackSource(hostEl, seq) {
  return messagePlaybackRegistry.retarget(hostEl, seq);
}

function lookupMessagePlaybackSource(hostEl) {
  return messagePlaybackRegistry.lookup(hostEl);
}

function publishMessagePlaybackText($messageElement, original, visible) {
  messagePlaybackRegistry.publish($messageElement && $messageElement[0], original, visible);
}

// Terminal progress event; text is kept so queued sentences drain.
function finishMessagePlayback($messageElement) {
  var source = messagePlaybackRegistry.finish($messageElement && $messageElement[0]);
  chatGeneration.dropLiveStreamSource(source);
}

// OpenCode replies are drawn as blocks; only their prose is published for
// speech, and only when it changed.
var remoteParts = RemoteParts.createRemoteParts({
  document: document,
  setMarkdown: function (el, text) { $(el).html(renderMarkdown(text)); }
});
function renderRemoteReply($message, parts) {
  remoteParts.render($message[0], parts);
  var text = RemoteParts.speakable(parts);
  if ($message.attr('data-original') === text) return;
  $message.attr('data-original', text);
  publishMessagePlaybackText($message, text, '');
}

// Send, regenerate, durable admission, streamed rendering and recovered
// activity live in static/chat-generation.js; chat supplies DOM/render and
// playback sinks.
var chatGeneration = ChatGeneration.createChatGeneration({
  $: $,
  querySelectorAll: function (selector) { return document.querySelectorAll(selector); },
  isDocumentHidden: function () { return document.hidden; },
  conversationState: ChatConversationState,
  streamDecoder: ChatStreamDecoder,
  setContext: setContext,
  historyWindow: historyWindow,
  chatRequests: chatRequests,
  activitySync: activitySync,
  privacy: chatPrivacy,
  voiceLifecycle: voiceLifecycle,
  getAppData: function () { return window.APP_DATA; },
  getDefaultSystemPrompt: function () { return window.DEFAULT_SYSTEM_PROMPT; },
  isVoiceModeActive: function () { return !!window.voiceModeActive; },
  withCsrf: function (headers) { return withCsrf(headers); },
  sessionExpiredSendMessage: SESSION_EXPIRED_SEND_MSG,
  redirectHomeOnAuthFailure: function () { return redirectHomeOnAuthFailure(); },
  appendMessage: function (text, cls, pairIndex) { return appendMessage(text, cls, pairIndex); },
  paintFailedAiTurn: function ($user, text) { return paintFailedAiTurn($user, text); },
  replaceChildrenNative: function (parent, node) { replaceChildrenNative(parent, node); },
  buildAiStreamChildren: function () { return buildAiStreamChildren(); },
  buildAiErrorChildren: function (text) { return buildAiErrorChildren(text); },
  renderMarkdown: function (text) { return renderMarkdown(text); },
  bindMessagePlaybackSource: function (hostEl, site) { return bindMessagePlaybackSource(hostEl, site); },
  retargetMessagePlaybackSource: function (hostEl, seq) { return retargetMessagePlaybackSource(hostEl, seq); },
  publishMessagePlaybackText: function ($el, original, visible) { publishMessagePlaybackText($el, original, visible); },
  finishMessagePlayback: function ($el) { finishMessagePlayback($el); },
  clearLocalOnlyTurn: function ($user, $ai) { clearLocalOnlyTurn($user, $ai); },
  isRemoteSelected: function () {
    return !!(remoteSessions && remoteSessions.isRemoteActive());
  },
  getRemoteSessionId: function () {
    return remoteSessions ? remoteSessions.getActiveRemoteId() : '';
  },
  onRemotePromptStart: function (id) {
    if (remoteSessions) remoteSessions.notifyPromptStart(id);
  },
  onRemotePromptProgress: function (id) {
    if (remoteSessions) remoteSessions.notifyPromptProgress(id);
  },
  onRemotePromptEnd: function (id, outcome) {
    if (remoteSessions) remoteSessions.notifyPromptEnd(id, outcome);
  },
  remoteParts: RemoteParts,
  renderRemoteReply: function ($el, parts) { renderRemoteReply($el, parts); },
  remotePromptRequest: function (url, init) { return activitySync.request(url, init); },
  markRemoteLocalOnly: function ($user, $ai) { markLocalOnlyTurn($user, $ai); },
  removeLocalOnlyTurn: function ($user) { removeLocalOnlyTurn($user); },
  liveUserPairIndex: function ($user) { return liveUserPairIndex($user); },
  fetchHistoryPair: function (pairIndex) { return fetchHistoryPair(pairIndex); },
  playMessageTts: function (button) { playMessageTts(button); },
  primeDesktopTtsAudioFromGesture: function () { primeDesktopTtsAudioFromGesture(); },
  scrollToBottom: function () { scrollToBottom(); },
  shouldStickChatToBottom: function () { return shouldStickChatToBottom(); },
  setGeneratingState: function (on) { setGeneratingState(on); },
  syncSendButtonState: function () { syncSendButtonState(); },
  getLoadSets: currentLoadSets,
  setTimeout: function (fn, ms) { return setTimeout(fn, ms); },
  requestAnimationFrame: typeof requestAnimationFrame === 'function'
    ? function (fn) { return requestAnimationFrame(fn); }
    : undefined,
  cancelAnimationFrame: typeof cancelAnimationFrame === 'function'
    ? function (id) { cancelAnimationFrame(id); }
    : undefined,
  console: console
});

// Remote OpenCode sessions (static/remote-sessions.js): a sidebar
// conversation in #set-selector, not a model. This block owns the remote
// view lifecycle. The retained saved set is never mutated by a remote
// view: currentSetId() keeps returning it (so in-flight liveness and
// bindings stay stable), but nothing loads, versions, saves, or sends to
// it while remote is active — the set-selector handler is gated below,
// savePreferences keeps the retained set/name, and generation keys off
// getRemoteSessionId() instead of any set.
function remoteSessionTitle(session) {
  if (!session) return 'OpenCode';
  return session.title || session.device_name || 'OpenCode session';
}
function setChatTitle(title) {
  var $title = $('#chat-title');
  if ($title.length) $title.text(title);
}
function remoteIndicatorText() {
  var session = remoteSessions && remoteSessions.getActiveSession();
  var text = 'OpenCode · ' + remoteSessionTitle(session);
  if (session && session.device_name) text += ' · ' + session.device_name;
  if (remoteSessions && remoteSessions.isRemoteClosed()) text += ' (disconnected)';
  return text;
}
function syncRemoteChrome(session) {
  var active = !!(remoteSessions && remoteSessions.isRemoteActive());
  $('body').toggleClass('remote-view', active);
  var $saved = $('#saved-set-controls');
  if ($saved.length) {
    if (active) $saved.hide(); else $saved.show();
  }
  if (active) {
    setChatTitle(remoteSessionTitle(session));
    $('#chat-privacy-indicator').text(remoteIndicatorText());
  } else {
    setChatTitle(currentSetIdentity().setName || 'Chat');
  }
}
function clearChatContentRemote() {
  $('#chat-content').empty();
  chatGeneration.finishLiveStreamSource();
}
var remoteSessions = typeof RemoteSessions !== 'undefined' ? RemoteSessions.createRemoteSessions({
  $: $,
  request: function (url, init) { return activitySync.request(url, init); },
  withCsrf: function (headers) { return withCsrf(headers); },
  isLoggedIn: function () { return !!(window.APP_DATA && window.APP_DATA.loggedIn); },
  appendMessage: function (text, cls) { return appendMessage(text, cls); },
  appendAssistantMessage: function (parts) {
    var stick = shouldStickChatToBottom();
    var $ai = appendAiHistoryMessage('');
    bindMessagePlaybackSource($ai[0], { original: '', visible: '', boundSeq: null, finished: true });
    renderRemoteReply($ai, parts);
    if (stick) scrollToBottom();
    return $ai;
  },
  updateAssistantMessage: function ($ai, parts, first) {
    var stick = shouldStickChatToBottom();
    renderRemoteReply($ai, first ? remoteParts.withEarlier($ai[0], parts) : parts);
    if (stick) scrollToBottom();
  },
  assistantPartIds: function ($ai) { return remoteParts.partIds($ai[0]); },
  onWorkingChange: function (on) { $('body').toggleClass('remote-working', on); },
  markRemoteLocalOnly: function ($user, $ai) { markLocalOnlyTurn($user, $ai); },
  clearChatContent: clearChatContentRemote,
  createEventSource: function (url) { return new EventSource(url); },
  onEnterRemote: function (id, session) {
    // Settle any in-flight generation quietly (signal abort, no durable
    // persist), then the unit clears the view and loads the transcript.
    settleChatRequestForSetSwitch();
    $('#user-input').prop('disabled', false);
    syncRemoteChrome(session);
    refreshPrivacyControls();
  },
  abandonPrompt: settleChatRequestForSetSwitch,
  getStorage: function () { return sessionStorage; },
  onRemoteLeft: function () {
    syncRemoteChrome(null);
    refreshPrivacyControls();
  },
  onRemoteTitleChange: function (session) {
    setChatTitle(remoteSessionTitle(session));
    $('#chat-privacy-indicator').text(remoteIndicatorText());
  },
  onRemoteClosed: function (session) {
    setChatTitle(remoteSessionTitle(session) + ' (disconnected)');
    $('#chat-privacy-indicator').text(remoteIndicatorText());
    appendMessage('Disconnected from OpenCode. Reconnect it in OpenCode, then pick it here again.', 'system-message');
    $('#user-input').prop('disabled', true);
    $('#send-button').prop('disabled', true);
  },
  getOrigin: function () { return window.location.origin; },
  getBasePath: function () {
    var path = window.location.pathname || '';
    // The app is served at the root; keep a non-root base only when the
    // page itself is nested (no nested mount today, so this stays '').
    return '';
  },
  setTimeout: function (fn, ms) { return setTimeout(fn, ms); },
  clearTimeout: function (id) { clearTimeout(id); },
  isDocumentHidden: function () { return document.hidden; }
}) : null;

if (remoteSessions) {
  $('#remote-pair-btn').on('click', function () {
    remoteSessions.requestPairing().then(function () { remoteSessions.loadDevices(); }).catch(function () {
      $('#remote-pair-expiry').text('Could not create a pairing code.');
    });
  });
  $('#remote-pair-copy').on('click', function () { remoteSessions.copyPairingString(); });
  $('#modelSelect').on('focus', function () { remoteSessions.refreshSessions(); });
  ['focus', 'online', 'resume'].forEach(function (name) {
    window.addEventListener(name, function () { remoteSessions.resume(); });
  });
  document.addEventListener('visibilitychange', function () { remoteSessions.onVisibilityChange(); });
  if (window.APP_DATA && window.APP_DATA.loggedIn) {
    remoteSessions.loadDevices();
    remoteSessions.refreshSessions();
    remoteSessions.startPolling();
  }
}

/**
 * Plain text for an element matching TreeWalker / Range offset math.
 * Must use textContent (NOT innerText): innerText inserts layout newlines
 * that do not exist in text nodes, which desyncs highlight ranges and TTS.
 */
function getDomPlainText(element) {
  return element ? (element.textContent || '') : '';
}

/**
 * Speakable-complete trailing fragment while generation continues.
 * Owned by static/voice-text.js; desktop/native discover share it here.
 */
function sentenceEndsWithTerminator(sentenceText) {
  return ChatVoiceText.sentenceEndsWithTerminator(sentenceText);
}



/**
 * Split plain text into sentences ({start, end, text}[]).
 * Owned by static/voice-text.js; hover, click-to-play and voice-mode
 * discover share it through this adapter. Do NOT sanitize before
 * splitting (sanitize changes boundaries).
 */
function splitSentences(text) {
  return ChatVoiceText.splitSentences(text);
}


/** Index of the sentence containing caret offset, or -1. */
function sentenceIndexAtOffset(sentences, offset) {
  return ChatVoiceText.sentenceIndexAtOffset(sentences, offset);
}

/**
 * Character offset within element's textContent at a client point.
 * Uses the same text-node walk as createRangeFromTextOffsets.
 */
function getCaretOffsetInElement(element, clientX, clientY) {
  if (!element) return null;
  let caretNode = null;
  let caretOffset = 0;

  if (document.caretRangeFromPoint) {
    const range = document.caretRangeFromPoint(clientX, clientY);
    if (range && element.contains(range.startContainer)) {
      caretNode = range.startContainer;
      caretOffset = range.startOffset;
    }
  } else if (document.caretPositionFromPoint) {
    const pos = document.caretPositionFromPoint(clientX, clientY);
    if (pos && pos.offsetNode && element.contains(pos.offsetNode)) {
      caretNode = pos.offsetNode;
      caretOffset = pos.offset;
    }
  }
  if (!caretNode) return null;

  // If caret is on an element node, map to a nearby text node.
  if (caretNode.nodeType !== Node.TEXT_NODE) {
    const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT, null);
    let best = null;
    let bestDist = Infinity;
    let t;
    while ((t = walker.nextNode())) {
      const r = document.createRange();
      r.selectNodeContents(t);
      const rects = r.getClientRects();
      for (let i = 0; i < rects.length; i++) {
        const rect = rects[i];
        const cx = Math.max(rect.left, Math.min(clientX, rect.right));
        const cy = Math.max(rect.top, Math.min(clientY, rect.bottom));
        const dist = (cx - clientX) * (cx - clientX) + (cy - clientY) * (cy - clientY);
        if (dist < bestDist) {
          bestDist = dist;
          best = t;
        }
      }
    }
    if (!best) return null;
    caretNode = best;
    // Binary search offset within that text node by geometry.
    const len = best.nodeValue ? best.nodeValue.length : 0;
    let lo = 0;
    let hi = len;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      const pr = document.createRange();
      pr.setStart(best, 0);
      pr.setEnd(best, mid);
      const br = pr.getBoundingClientRect();
      if (br.right < clientX) lo = mid + 1;
      else hi = mid;
    }
    caretOffset = lo;
  }

  // Sum lengths of all text nodes before caretNode, plus caretOffset.
  // This matches textContent / TreeWalker offsets exactly.
  const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT, null);
  let total = 0;
  let node;
  while ((node = walker.nextNode())) {
    if (node === caretNode) {
      return total + Math.min(Math.max(0, caretOffset), (node.nodeValue || '').length);
    }
    total += node.nodeValue ? node.nodeValue.length : 0;
  }
  return null;
}

/** Build a DOM Range covering [start, end) textContent offsets inside element. */
function createRangeFromTextOffsets(element, start, end) {
  if (!element || start == null || end == null || end <= start) return null;
  const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT, null);
  let pos = 0;
  let startNode = null;
  let startOff = 0;
  let endNode = null;
  let endOff = 0;
  let lastNode = null;
  let node;
  while ((node = walker.nextNode())) {
    const len = node.nodeValue ? node.nodeValue.length : 0;
    lastNode = node;
    if (len === 0) continue;
    if (startNode === null && pos + len >= start) {
      startNode = node;
      startOff = start - pos;
    }
    if (startNode !== null && pos + len >= end) {
      endNode = node;
      endOff = end - pos;
      break;
    }
    pos += len;
  }
  if (!startNode) return null;
  if (!endNode) {
    if (!lastNode) return null;
    endNode = lastNode;
    endOff = (lastNode.nodeValue || '').length;
  }
  const range = document.createRange();
  try {
    range.setStart(startNode, Math.min(Math.max(0, startOff), (startNode.nodeValue || '').length));
    range.setEnd(endNode, Math.min(Math.max(0, endOff), (endNode.nodeValue || '').length));
  } catch (e) {
    return null;
  }
  return range;
}

function clearTtsHoverHighlight() {
  document.querySelectorAll('.tts-sentence-highlight, .tts-hover-play-icon').forEach(function (el) {
    el.remove();
  });
}

function clearMessageTtsPlayingUi() {
  document.querySelectorAll('.ai-message-text.tts-is-playing').forEach(function (el) {
    el.classList.remove('tts-is-playing');
  });
  document.querySelectorAll('.message.tts-is-playing').forEach(function (el) {
    el.classList.remove('tts-is-playing');
  });
}

/** Highlight the sentence under the caret. Returns the sentence record or null. */
function highlightSentenceInElement(element, text, caretOffset, isPlaying) {
  clearTtsHoverHighlight();
  if (!element || !text) return null;
  const sentences = splitSentences(text);
  const idx = sentenceIndexAtOffset(sentences, caretOffset);
  if (idx < 0) return null;
  const sentence = sentences[idx];
  if (!sentence || sentence.end <= sentence.start) return null;

  const range = createRangeFromTextOffsets(element, sentence.start, sentence.end);
  if (!range) return null;

  const rects = range.getClientRects();
  let firstRect = null;
  for (let i = 0; i < rects.length; i++) {
    const rect = rects[i];
    if (rect.width < 1 || rect.height < 1) continue;
    if (!firstRect) firstRect = rect;
    const div = document.createElement('div');
    div.className = 'tts-sentence-highlight' + (isPlaying ? ' tts-sentence-highlight-playing' : '');
    div.setAttribute('aria-hidden', 'true');
    div.style.left = rect.left + 'px';
    div.style.top = rect.top + 'px';
    div.style.width = rect.width + 'px';
    div.style.height = rect.height + 'px';
    document.body.appendChild(div);
  }
  if (firstRect) {
    const badge = document.createElement('div');
    badge.className = 'tts-hover-play-icon' + (isPlaying ? ' is-stop' : '');
    badge.setAttribute('aria-hidden', 'true');
    badge.innerHTML = ttHtml(isPlaying
      ? '<i class="bi bi-stop-fill"></i>'
      : '<i class="bi bi-play-fill"></i>');
    const badgeSize = 22;
    badge.style.left = Math.max(0, firstRect.left - badgeSize - 4) + 'px';
    badge.style.top = (firstRect.top + (firstRect.height - badgeSize) / 2) + 'px';
    document.body.appendChild(badge);
  }
  return sentence;
}

// Desktop clip fetch/preload live in the owned TTS playback unit using the
// single voice lifecycle + voice-text; explicit HTTP/audio adapters above.
function fetchDesktopTtsClip(sessionId, text) {
  return desktopTtsClip.fetchClip(sessionId, text);
}

function preloadDesktopTtsSentence(sessionId, text) {
  return desktopTtsClip.preloadSentence(sessionId, text);
}

/**
 * Fetch one TTS token and play it on the shared HTMLAudioElement.
 * Owned by static/tts-playback.js via the shared desktop clip pipeline;
 * thin adapter preserves the call site.
 */
function playOneTtsUtterance(sessionId, text) {
  if (!voicePathReady('tts')) return Promise.reject(new Error('Speech is unavailable for this chat privacy setting.'));
  return desktopTtsClip.playOne(sessionId, text);
}

/**
 * Play a fixed list of sentences (click-a-sentence path).
 * Sentences are already split from DOM text; we only sanitize per item for the API.
 */
/**
 * Play a fixed list of sentences (click-a-sentence path).
 * Owned by static/tts-playback.js; DOM/event composition stays here via
 * explicit progress callbacks (visible text is already split; queue owns
 * retries/backoff/termination exactly).
 */
function playFixedSentenceList(sessionId, button, sentences) {
  return desktopTts.playFixedSentenceList({
    isLive: function (id) { return desktopTtsIsLive(id) && isLiveVoiceBinding(desktopTtsBinding); },
    preload: function (id, text) { preloadDesktopTtsSentence(id, text); },
    playOne: function (id, text) { return playOneTtsUtterance(id, text); },
    reportVoice: function (kind, msg) { reportVoice(kind, msg); },
    appendMessage: function (text, cls) { appendMessage(text, cls); },
    logError: function () { console.error.apply(console, arguments); },
    isVoiceModeActive: function () { return !!window.voiceModeActive; }
  }, sessionId, button, sentences);
}


/**
 * Play from message body (play button). Supports streaming generation.
 */
function playMessageBodyTts(sessionId, button, $messageElement) {
  // Streaming desktop queue lives in static/tts-playback.js using the single
  // voice lifecycle + voice-text. Answer text/progress arrive via the shared
  // per-message source bound at this message's creation/update/settle sites;
  // this adapter only looks the source up by message host. The
  // MutationObserver below stays solely as a text-change wakeup backstop for
  // the queue (existing latency behavior) and never supplies progress.
  var textEl = $messageElement.find('.ai-message-text')[0];
  var source = lookupMessagePlaybackSource($messageElement[0]);
  desktopTtsBinding = source.voiceBinding || captureVoiceBinding();
  if (!isLiveVoiceBinding(desktopTtsBinding)) { stopCurrentDesktopTts(); return; }
  return desktopTts.playMessageBodyTts({
    isLive: function (id) { return desktopTtsIsLive(id) && isLiveVoiceBinding(desktopTtsBinding); },
    source: source,
    split: function (text) { return splitSentences(text); },
    terminator: function (text) { return sentenceEndsWithTerminator(text); },
    preload: function (id, text) { preloadDesktopTtsSentence(id, text); },
    playOne: function (id, text) { return playOneTtsUtterance(id, text); },
    reportVoice: function (kind, msg) { reportVoice(kind, msg); },
    appendMessage: function (text, cls) { appendMessage(text, cls); },
    logError: function () { console.error.apply(console, arguments); },
    isVoiceModeActive: function () { return !!window.voiceModeActive; },
    observeChanges: function (onChange) {
      if (textEl && typeof MutationObserver === 'function') {
        var obs = new MutationObserver(function () { onChange(); });
        obs.observe(textEl, { childList: true, subtree: true, characterData: true });
        return function () { try { obs.disconnect(); } catch (e) { /* ignore */ } };
      }
      return null;
    }
  }, sessionId, button);
}

/**
 * Play TTS for an AI message.
 * options.sentences — string[] already split from the clicked DOM sentence onward.
 *   When provided, those exact strings are spoken in order (highlight === audio).
 * Without options: speak full message from data-original / DOM (play button).
 */
window.playTTS = function playTTS(button, options) {
  if (window.nativeVoiceTtsAvailable && window.NativeVoiceTts
      && typeof window.playNativeVoiceModeTts === 'function') {
    window.playNativeVoiceModeTts(button, options);
    return;
  }
  options = options || {};

  // Toggle stop when this control is already the active speaker.
  if (voiceLifecycle.isCurrentButton(button)) {
    if (typeof window.stopAllTtsPlayback === 'function') {
      window.stopAllTtsPlayback();
    } else {
      stopCurrentDesktopTts();
    }
    return;
  }

  // Always fully reset before starting so 2nd/3rd play cannot inherit dead state.
  stopCurrentDesktopTts();

  // Prime HTMLAudio inside this call stack (user click) before any fetch.
  // Without this, only the first play after reload tends to work.
  primeDesktopTtsAudioFromGesture();

  const $messageElement = $(button).closest('.message');
  // stopCurrentDesktopTts bumped the session; this play owns the new value.
  const sessionId = voiceLifecycle.beginDesktopPlayback(button, function () {
    if (voiceSttAbortController) {
      try { voiceSttAbortController.abort(); } catch (e) { /* ignore */ }
      voiceSttAbortController = null;
    }
  });
  desktopTtsBinding = lookupMessagePlaybackSource($messageElement[0]).voiceBinding || captureVoiceBinding();
  if (!isLiveVoiceBinding(desktopTtsBinding)) { stopCurrentDesktopTts(); return; }

  $(button).prop('disabled', false).addClass('playing').html('<i class="bi bi-stop-fill"></i>');
  $messageElement.addClass('tts-is-playing');
  $messageElement.find('.ai-message-text').addClass('tts-is-playing');

  if (options.sentences && options.sentences.length) {
    playFixedSentenceList(sessionId, button, options.sentences);
    return;
  }
  playMessageBodyTts(sessionId, button, $messageElement);
}

window.playTTSVoiceMode = function playTTSVoiceMode(button, options) {
  if (window.nativeVoiceTtsAvailable && window.NativeVoiceTts
      && typeof window.playNativeVoiceModeTts === 'function') {
    window.playNativeVoiceModeTts(button, options);
    return;
  }
  window.playTTS(button, options);
};

/** Voice mode uses the same playTTS / HTML Audio path as the play button. */
function playMessageTts(button, options) {
  if (!voicePathReady('tts')) { $('#privacy-status').text('Speech is unavailable for this chat privacy setting.'); return; }
  if (window.nativeVoiceTtsAvailable && window.NativeVoiceTts
      && typeof window.playNativeVoiceModeTts === 'function') {
    window.playNativeVoiceModeTts(button, options);
    return;
  }
  if (window.voiceModeActive && typeof window.playTTSVoiceMode === 'function') {
    window.playTTSVoiceMode(button, options);
    return;
  }
  window.playTTS(button, options);
}
window.playMessageTts = playMessageTts;

window.regenerateMessage = function regenerateMessage(button) {
  chatGeneration.regenerateMessage(button);
};

window.performRegeneration = function performRegeneration(aiMessageElement, userText, pairIndex, opts) {
  chatGeneration.performRegeneration(aiMessageElement, userText, pairIndex, opts);
};

function handleDeleteMessage(buttonElement, isRetry, capturedTarget, capturedGen) {
  conversationMutations.handleDeleteMessage(buttonElement, isRetry, capturedTarget, capturedGen);
}

function handleForkMessage(buttonElement, isRetry, capturedTarget, capturedGen) {
  conversationMutations.handleForkMessage(buttonElement, isRetry, capturedTarget, capturedGen);
}

// Long press logic for delete button
let deleteTimer = null;
const LONG_PRESS_DURATION = 800;

$(document).on('mousedown touchstart', '.delete-button', function(e) {
  // Only left click or touch
  if (e.type === 'mousedown' && e.which !== 1) return;
  
  const $btn = $(this);
  clearTimeout(deleteTimer);
  $btn.removeClass('long-pressing');
  
  // Force a reflow if needed, or just add class
  // Using setTimeout(0) helps with some transition quirks but direct add is usually fine
  $btn.addClass('long-pressing');
  
  deleteTimer = setTimeout(() => {
    $btn.removeClass('long-pressing');
    // Vibrate if supported
    if (navigator.vibrate) navigator.vibrate(50);
    handleDeleteMessage($btn[0]);
  }, LONG_PRESS_DURATION);
});

$(document).on('mouseup touchend mouseleave touchcancel touchmove', '.delete-button', function(e) {
  const $btn = $(this);
  clearTimeout(deleteTimer);
  if ($btn.hasClass('long-pressing')) {
    $btn.removeClass('long-pressing');
  }
});

$(document).on('click', '.delete-button', function(e) {
  e.preventDefault();
  e.stopPropagation();
});

// Main ready block
$(document).ready(function() {
  window.activityUiReady = true;
  $('#reload-ui').on('click', function() {
    if (window._recoverNativeVoice) {
      window._recoverNativeVoice().finally(function () {
        window.location.reload();
      });
      return;
    }
    window.location.reload();
  });

  // Visibility sync ends with a full privacy-control refresh, so no
  // separate initial refresh is needed here.
  updateSearchToggleVisibility();

  // Initialize checkboxes
  if (window.APP_DATA) {
    $('#check-save-thoughts').prop('checked', window.APP_DATA.saveThoughts);
    $('#check-send-thoughts').prop('checked', window.APP_DATA.sendThoughts);
    $('#check-render-markdown').prop('checked', window.APP_DATA.renderMarkdown);
    $('#check-autoplay-tts').prop('checked', window.APP_DATA.autoplayTTS);
  }

  // Image attachment handling (the pending attachment is owned by chatGeneration)
  $('#attach-button').on('click', function() {
    $('#image-input').trigger('click');
  });

  $('#image-input').on('change', function(e) {
    const file = e.target.files[0];
    if (!file) return;

    if (!isSupportedChatImageFile(file)) {
      appendMessage('Please select an image file.', 'error-message');
      $('#image-input').val('');
      return;
    }

    const reader = new FileReader();
    reader.onload = function(event) {
      const imgData = sanitizeDataImageSrc(event.target.result);
      if (!imgData) {
        appendMessage('Could not read image file.', 'error-message');
        $('#image-input').val('');
        return;
      }
      // Show preview in the UI
      const $preview = $('<div class="image-preview-container" style="position: relative; display: inline-block; margin: 5px 0;"></div>');
      const $img = $('<img>').css({'max-width': '200px', 'max-height': '150px', 'border-radius': '8px', 'border': '1px solid #444'});
      loadHistoryImage($img[0], imgData);
      const $removeBtn = $('<button class="btn btn-sm btn-danger" style="position: absolute; top: -8px; right: -8px; border-radius: 50%; width: 24px; height: 24px; padding: 0; line-height: 24px;">&times;</button>');
      $preview.append($img).append($removeBtn);

      // Replace the existing preview if any
      $('#chat-area .image-preview-container').remove();
      chatGeneration.setPendingImage(imgData, $preview);

      // Insert preview before the input group
      $('#chat-area .input-group').before($preview);

      $removeBtn.on('click', function() {
        chatGeneration.setPendingImage(null, null);
        $preview.remove();
        $('#image-input').val('');
      });
    };
    reader.readAsDataURL(file);
  });

  // Sync search-toggle visibility on selection change (replacing inline onchange)
  $('#modelSelect').on('change', function() {
      updateSearchToggleVisibility();
      savePreferences();
  });

  $('#check-autoplay-tts').on('change', function() {
    window.APP_DATA.autoplayTTS = $(this).is(':checked');
    savePreferences();
  });

  $('#check-render-markdown').on('change', function() {
    window.APP_DATA.renderMarkdown = $(this).is(':checked');
    savePreferences();
    $('#set-selector').trigger('change');
  });

  // Restore last model if available
  if (window.APP_DATA.lastModel) {
      const $modelSelect = $('#modelSelect');
      if (!$modelSelect.find('option').filter(function() { return this.value === window.APP_DATA.lastModel; }).length) {
          $modelSelect.append($('<option>').val(window.APP_DATA.lastModel).text(window.APP_DATA.lastModel + ' — Unavailable'));
      }
      $modelSelect.val(window.APP_DATA.lastModel);
      updateSearchToggleVisibility();
  }

  function savePreferences() {
      if (!window.APP_DATA.loggedIn) return;

      const rawModel = $('#modelSelect').val();
      const currentModel = rawModel;
      // While the remote view is open the retained saved set stays the
      // saved preference: never persist a remote:<id> as the last set.
      const remoteActive = !!(remoteSessions && remoteSessions.isRemoteActive());
      const currentSet = remoteActive
        ? (window.APP_DATA.lastSetId || currentSetId())
        : $('#set-selector').val();
      const renderMarkdown = $('#check-render-markdown').is(':checked');
      const autoplayTTS = $('#check-autoplay-tts').is(':checked');

      window.APP_DATA.lastModel = currentModel;
      window.APP_DATA.lastSet = currentSet;
      window.APP_DATA.renderMarkdown = renderMarkdown;
      window.APP_DATA.autoplayTTS = autoplayTTS;

      const preferences = {
          last_model: currentModel,
          last_set: currentSet,
          render_markdown: renderMarkdown,
          autoplay_tts: autoplayTTS,
          web_search: window.APP_DATA.webSearch,
          voice_mode: window.APP_DATA.voiceMode
      };

      withCsrfAsync({ 'Content-Type': 'application/json' }).then(function(headers) {
          return activitySync.request('/update_preferences', {
              method: 'POST',
              headers: headers,
              body: JSON.stringify(preferences)
          });
      }).catch(err => console.debug('Failed to save preferences:', err));
  }

  // Scroll to bottom button logic
  const $chatContent = $('#chat-content');
  const $scrollToBottomBtn = $('#scroll-to-bottom');

  $chatContent.on('scroll', function() {
    chatScroller.noteScroll(this.scrollTop);
    if (isAtBottom()) {
      $scrollToBottomBtn.fadeOut(200);
    } else if ($scrollToBottomBtn.is(':hidden')) {
      $scrollToBottomBtn.css('display', 'flex').hide().fadeIn(200);
    }
    if (this.scrollTop < 80) {
      loadOlderMessages();
    }
  });

  $scrollToBottomBtn.on('click', function() {
    scrollToBottom();
  });

  // Expand chat image attachments to full size. Thumbs use a GET /history_image
  // URL so the browser/WebView HTTP cache handles repeat views.
  $(document).on('click', 'img.chat-image', function(e) {
    e.preventDefault();
    e.stopPropagation();
    const img = this;
    const thumb = img.getAttribute('data-thumb') === '1';
    const pairIndex = img.getAttribute('data-pair-index');
    if (thumb && pairIndex != null && window.APP_DATA && window.APP_DATA.loggedIn) {
      openImageLightbox(historyImageUrl(Number(pairIndex), 0));
      return;
    }
    const recordedSrc = historyImages.sourceOf(img);
    if (recordedSrc == null) return;
    openImageLightbox(recordedSrc);
  });
  $(document).on('keydown', function(e) {
    if (e.key === 'Escape' && $('#image-lightbox').hasClass('is-open')) {
      closeImageLightbox();
    }
  });

  // Speak-from-sentence:
  // - hover: highlight sentence under pointer (same splitSentences as play)
  // - click: recompute sentence from click coords ONLY (never stale hover text)
  // - while playing this message: click stops
  let ttsTextMouseDown = null;
  let ttsHoverRaf = null;

  function refreshTtsHoverAtPoint(el, clientX, clientY) {
    if (!el || !el.classList.contains('ai-message-text')) {
      clearTtsHoverHighlight();
      return;
    }
    if (ttsTextMouseDown && ttsTextMouseDown.el === el) {
      const dx = Math.abs(clientX - ttsTextMouseDown.x);
      const dy = Math.abs(clientY - ttsTextMouseDown.y);
      if (dx > 4 || dy > 4) {
        clearTtsHoverHighlight();
        el.classList.remove('tts-can-play');
        return;
      }
    }
    const offset = getCaretOffsetInElement(el, clientX, clientY);
    if (offset == null) {
      clearTtsHoverHighlight();
      el.classList.remove('tts-can-play');
      return;
    }
    const domText = getDomPlainText(el);
    if (!domText.trim() || domText.trim() === 'Thinking...') {
      clearTtsHoverHighlight();
      el.classList.remove('tts-can-play');
      return;
    }
    const isPlaying = voiceLifecycle.isCurrentButton($(el).closest('.message').find('.play-button')[0]);
    el.classList.add('tts-can-play');
    el.setAttribute(
      'title',
      isPlaying ? 'Click to stop speech' : 'Click to speak from this sentence'
    );
    highlightSentenceInElement(el, domText, offset, isPlaying);
  }

  $(document).on('mousedown', '.ai-message-text', function (e) {
    if (e.button !== 0) return;
    ttsTextMouseDown = { x: e.clientX, y: e.clientY, el: this };
  });
  $(document).on('mouseup', function () {
    setTimeout(function () { ttsTextMouseDown = null; }, 0);
  });

  $(document).on('mousemove', '.ai-message-text', function (e) {
    const el = this;
    const clientX = e.clientX;
    const clientY = e.clientY;
    if (ttsHoverRaf) cancelAnimationFrame(ttsHoverRaf);
    ttsHoverRaf = requestAnimationFrame(function () {
      ttsHoverRaf = null;
      refreshTtsHoverAtPoint(el, clientX, clientY);
    });
  });

  $(document).on('mouseleave', '.ai-message-text', function () {
    if (ttsHoverRaf) {
      cancelAnimationFrame(ttsHoverRaf);
      ttsHoverRaf = null;
    }
    this.classList.remove('tts-can-play');
    if (voiceLifecycle.isCurrentButton($(this).closest('.message').find('.play-button')[0])) {
      this.setAttribute('title', 'Click to stop speech');
    } else {
      this.removeAttribute('title');
    }
    clearTtsHoverHighlight();
  });

  $('#chat-content').on('scroll', function () {
    clearTtsHoverHighlight();
  });

  $(document).on('click', '.ai-message-text', function (e) {
    // Ignore 2nd/3rd events of a double/triple click (word/paragraph select).
    if (e.detail !== 1) return;
    if (e.target.closest && e.target.closest('a, button, .copy-code-button, input, textarea, pre code')) {
      return;
    }
    // Ignore drag-selects (moved pointer between mousedown and click).
    if (ttsTextMouseDown) {
      const dx = Math.abs(e.clientX - ttsTextMouseDown.x);
      const dy = Math.abs(e.clientY - ttsTextMouseDown.y);
      if (dx > 5 || dy > 5) return;
    }

    const textEl = this;
    const $message = $(textEl).closest('.message.ai-message');
    if (!$message.length) return;
    const playBtn = $message.find('.play-button')[0];
    if (!playBtn) return;

    // While this message is speaking: click always stops (do not start another).
    if (voiceLifecycle.isCurrentButton(playBtn)) {
      clearTtsHoverHighlight();
      if (typeof window.stopAllTtsPlayback === 'function') {
        window.stopAllTtsPlayback();
      } else {
        stopCurrentDesktopTts();
      }
      return;
    }

    // Resolve the sentence from the click coordinates only — never from hover cache.
    const offset = getCaretOffsetInElement(textEl, e.clientX, e.clientY);
    if (offset == null) return;
    const domText = getDomPlainText(textEl);
    if (!domText.trim() || domText.trim() === 'Thinking...') return;

    const sentences = splitSentences(domText);
    const idx = sentenceIndexAtOffset(sentences, offset);
    if (idx < 0) return;

    // Exact DOM sentence strings from the click point through the end.
    // Sanitize happens later per utterance inside playOneTtsUtterance.
    const toPlay = [];
    for (let i = idx; i < sentences.length; i++) {
      const t = sentences[i].text;
      if (t && t.trim()) toPlay.push(t);
    }
    // An OpenCode reply continues in the prose blocks after this one.
    const texts = $message.find('.ai-message-text').toArray();
    texts.slice(texts.indexOf(textEl) + 1).forEach(function (el) {
      splitSentences(getDomPlainText(el)).forEach(function (s) {
        if (s.text && s.text.trim()) toPlay.push(s.text);
      });
    });
    if (!toPlay.length) return;

    clearTtsHoverHighlight();
    playMessageTts(playBtn, { sentences: toPlay });
  });

  // Delegation for play, delete, and edit
  $(document).on('click', function(event) {
    const target = event.target;
    const playBtn = target.closest && target.closest('.play-button');
    if (playBtn) {
      playMessageTts(playBtn);
      return;
    }

    const removeEditImageBtn = target.closest && target.closest('.remove-edit-image');
    if (removeEditImageBtn) {
      const $messageElement = $(removeEditImageBtn).closest('.message.user-message');
      $messageElement.data('editImageSrc', null);
      $(removeEditImageBtn).closest('.edit-image-preview').remove();
      return;
    }

    const editBtn = target.closest && target.closest('.edit-button');
    if (editBtn) {
      const $messageElement = $(editBtn).closest('.message.user-message');
      const $textSpan = $messageElement.find('.user-message-text');
      const originalText = $messageElement.attr('data-original') || $textSpan.text().replace(/^You:\s*/, '').trim();

      if ($messageElement.find('.edit-message-container').length > 0) return;

      // Text only in the textarea; keep base64 image out of the input for performance.
      const parsed = parseUserMessageContent(originalText);
      let editSafeSrc = sanitizeDataImageSrc(parsed.imageSrc);
      if (!editSafeSrc && parsed.deferred && window.APP_DATA && window.APP_DATA.loggedIn) {
        const idx = liveUserPairIndex($messageElement);
        if (idx >= 0) editSafeSrc = historyThumbUrl(idx, 0);
      }
      $messageElement.data('editImageSrc', editSafeSrc);

      const $editContainer = $('<div>').addClass('edit-message-container');
      if (editSafeSrc) {
        const $imgPreview = $('<div>').addClass('edit-image-preview');
        const $img = $('<img>')
          .addClass('edit-image-thumb')
          .attr('alt', 'Attached image')
          .attr('title', 'Attached image (kept when you save)');
        const $removeImg = $('<button type="button" class="btn btn-sm btn-danger remove-edit-image" title="Remove image">&times;</button>');
        $imgPreview.append($img).append($removeImg);
        $editContainer.append($imgPreview);
        loadHistoryImage($img[0], editSafeSrc);
      }

      const $textarea = $('<textarea>')
        .addClass('edit-textarea form-control')
        .attr('rows', 8)
        .attr('placeholder', 'Edit message…')
        .val(parsed.text);
      const $actions = $('<div>').addClass('edit-actions mt-2');
      const $saveBtn = $('<button type="button">').addClass('btn btn-sm btn-primary save-edit').text('Save');
      const $cancelBtn = $('<button type="button">').addClass('btn btn-sm btn-secondary cancel-edit ms-2').text('Cancel');

      $actions.append($saveBtn).append($cancelBtn);
      $editContainer.append($textarea).append($actions);
      $textSpan.hide();
      $messageElement.find('.regenerate-container').hide();
      $messageElement.prepend($editContainer);
      sizeEditTextarea($textarea[0]);
      $textarea.on('input', function() { sizeEditTextarea(this); });
      $textarea.focus();
      return;
    }

    const saveEditBtn = target.closest && target.closest('.save-edit');
    if (saveEditBtn) {
      if (chatRequests.isGenerating()) return;
      const $messageElement = $(saveEditBtn).closest('.message.user-message');
      const textOnly = $messageElement.find('.edit-textarea').val();
      // jQuery .data() returns undefined if never set; null means user removed the image.
      const rawEditSrc = $messageElement.data('editImageSrc');
      const imageSrc = sanitizeDataImageSrc(rawEditSrc)
        || sanitizeLightboxSrc(rawEditSrc)
        || null;
      const newText = composeUserMessageContent(textOnly, imageSrc);
      if (!newText) return;

      const pairIndex = liveUserPairIndex($messageElement);
      if (pairIndex < 0) return;

      const finishEdit = function(finalText) {
        const saved = parseUserMessageContent(finalText);
        $messageElement.attr('data-original', finalText);
        $messageElement.find('.user-message-text').replaceWith(buildUserMessageSpan(saved.text, saved.imageSrc, {
          pairIndex: pairIndex,
          thumbnail: $messageElement.attr('data-thumb') === '1'
        }));
        $messageElement.find('.edit-message-container').remove();
        $messageElement.removeData('editImageSrc');
        $messageElement.find('.regenerate-container').show();

        const $aiMessageElement = $messageElement.next('.message.ai-message');
        if ($aiMessageElement.length > 0) {
          window.performRegeneration($aiMessageElement[0], finalText, pairIndex);
        }
      };

      if (imageSrc && window.APP_DATA && window.APP_DATA.loggedIn && $messageElement.attr('data-thumb') === '1') {
        fetchHistoryPair(pairIndex).then(function(full) {
          const storedImg = full && parseUserMessageContent(full.user).imageSrc;
          finishEdit(composeUserMessageContent(textOnly, storedImg || imageSrc));
        }).catch(function() {
          finishEdit(newText);
        });
        return;
      }

      finishEdit(newText);
      return;
    }

    const cancelEditBtn = target.closest && target.closest('.cancel-edit');
    if (cancelEditBtn) {
      const $messageElement = $(cancelEditBtn).closest('.message.user-message');
      $messageElement.find('.edit-message-container').remove();
      $messageElement.removeData('editImageSrc');
      $messageElement.find('.user-message-text').show();
      $messageElement.find('.regenerate-container').show();
      return;
    }
  });

  // Delegated handlers replacing inline onclicks
  $(document).on('click', '.regenerate-button', function() { window.regenerateMessage(this); });
  $(document).on('click', '.branch-button', function() {
    if (remoteSessions && remoteSessions.isRemoteActive()) return;
    handleForkMessage(this, false);
  });
  $(document).on('click', '.toggle-thinking', function() { window.toggleThinking(this); });

  // Copy code block logic
  $(document).on('click', '.copy-code-button', function() {
    const $btn = $(this);
    const $container = $btn.closest('.code-block-container');
    const code = $container.find('pre code').text();
    const originalHtml = '<i class="bi bi-clipboard"></i>';

    copyToClipboard(code).then(function() {
      $btn.addClass('copied').html('<i class="bi bi-check2"></i>');
      setTimeout(function() {
        if ($btn.is(':visible')) {
          $btn.removeClass('copied').html(originalHtml);
        }
      }, 2000);
    }).catch(function(err) {
      console.error('Failed to copy code:', err);
      $btn.addClass('copy-failed').html('<i class="bi bi-x-lg"></i>').attr('title', 'Copy failed — select and copy manually');
      setTimeout(function() {
        if ($btn.is(':visible')) {
          $btn.removeClass('copy-failed').html(originalHtml).attr('title', 'Copy to clipboard');
        }
      }, 2000);
    });
  });

  // Debug log dialog: recent client log lines, rendered as plain text only.
  var debugLogText = '';
  function renderDebugLog() {
    var pre = document.getElementById('debug-log-text');
    if (!pre) return Promise.resolve();
    return window.NativeBridge.recentClientLog().then(function(lines) {
      debugLogText = window.NativeBridge.formatClientLog(lines);
      pre.textContent = debugLogText || 'No log lines yet.';
      pre.scrollTop = pre.scrollHeight;
    });
  }
  $('#debug-log-open').on('click', function() {
    var modalEl = document.getElementById('debug-log-modal');
    if (!modalEl) return;
    bootstrap.Modal.getOrCreateInstance(modalEl).show();
    renderDebugLog();
  });
  $('#debug-log-modal').on('shown.bs.modal', function() {
    var pre = document.getElementById('debug-log-text');
    if (pre) pre.scrollTop = pre.scrollHeight;
  });
  $('#debug-log-refresh').on('click', function() { renderDebugLog(); });
  $('#debug-log-clear').on('click', function() {
    window.NativeBridge.clearClientLog().then(renderDebugLog);
  });
  $('#debug-log-copy').on('click', function() {
    var $btn = $(this);
    copyToClipboard(debugLogText).then(function() {
      $btn.addClass('copied').text('Copied');
      setTimeout(function() { $btn.removeClass('copied').text('Copy'); }, 2000);
    }).catch(function(err) {
      console.error('Failed to copy debug log:', err);
      $btn.addClass('copy-failed').text('Copy failed').attr('title', 'Copy failed — select and copy manually');
      setTimeout(function() {
        $btn.removeClass('copy-failed').text('Copy').attr('title', 'Copy to clipboard');
      }, 2000);
    });
  });

  // Load sets for logged-in users (HttpOnly enc_key cookie is sent automatically)
  if (window.APP_DATA.loggedIn) {
    // A mode write is never replayed after a switch, including across 401s.
    $('#privacy-select').on('change', function() {
      // A remote session is not a saved set: put the shown level back.
      if (remoteSessions && remoteSessions.isRemoteActive()) { refreshPrivacyControls(); return; }
      return chatPrivacy.changePrivacy(this);
    });
    function loadSets(shouldTriggerChange = true) {
      async function fetchSets() {
        return activitySync.request('/get_sets', { headers: await withCsrfAsync() });
      }
      return fetchSets()
        .then(function(r) {
          if (r.status === 401) {
            return handle401OrRetry(r, fetchSets);
          }
          return r;
        })
        .then(async function(r) {
          if (r.status === 401) {
            var msg = await response401Message(r);
            throw new Error(msg || 'Unauthorized');
          }
          if (!r.ok) {
            throw new Error('Failed to load sets');
          }
          return r.json();
        })
        .then(data => {
          if (!Array.isArray(data)) {
            throw new Error('Unexpected sets response');
          }
          const $selector = $('#set-selector');
          $selector.empty();
          let setExists = false;
          let preferredId = window.APP_DATA.lastSetId || null;
          let preferredName = window.APP_DATA.lastSet || null;
          $.each(data, function(_, setInfo) {
            const setName = setInfo.name;
            const setId = setInfo.set_id || setName;
            const $opt = $('<option>')
              .val(setId)
              .text(setName)
              .attr('data-name', setName)
              .attr('data-version', setInfo.version != null ? setInfo.version : '');
            $opt.appendTo($selector);
            if (preferredId && setId === preferredId) setExists = true;
            else if (!preferredId && preferredName && setName === preferredName) {
              setExists = true;
              preferredId = setId;
            }
          });
          
          if (setExists && preferredId) {
              $selector.val(preferredId);
          } else if (preferredName || preferredId) {
              console.debug('Last set not found, falling back to default');
          }

          // Restore the OpenCode optgroup (wiped by empty() above) on top,
          // and keep a selected remote session selected across the reload.
          if (remoteSessions) remoteSessions.restoreSelection();

          // Sync setVersion from the selected option, but never rewind a version
          // we already observed (in-flight get_sets after delete/chat persist).
          // Never sync a set version from a remote selection.
          const $selectedOpt = $selector.find('option:selected');
          const selectedIsRemote = !!(remoteSessions && remoteSessions.isRemoteActive()
            && typeof $selector.val() === 'string' && $selector.val().indexOf('remote:') === 0);
          if ($selectedOpt.length && !selectedIsRemote) {
            applySetVersion($selectedOpt.attr('data-version'), $selectedOpt.val());
          }

          if (shouldTriggerChange && !(remoteSessions && remoteSessions.isRemoteActive())) {
            if (!remoteSessions || !remoteSessions.hasSaved()) {
              $selector.trigger('change');
              return;
            }
            // A refresh inside an OpenCode session reopens that session. The
            // saved set stays the one to go back to.
            if (!selectedIsRemote && $selectedOpt.length) {
              window.APP_DATA.lastSetId = $selectedOpt.val();
              window.APP_DATA.lastSet = $selectedOpt.attr('data-name') || $selectedOpt.val();
            }
            return remoteSessions.restoreSaved().then(function (restored) {
              if (!restored) $selector.trigger('change');
            });
          }
        })
        .catch(function(error) {
          console.error('Failed to load sets:', error);
          appendSetsLoadError(error && error.message ? error.message : String(error));
          throw error;
        });
    }

    window.loadChatSets = loadSets;
    // Top-level helpers (rename, delete, fork, regenerate, 409 recovery) call
    // loadSets by name; only logged-in pages define it.
    window.loadSets = loadSets;

    $('#set-selector').on('change', function() {
      const $opt = $(this).find('option:selected');
      const setId = $(this).val();
      // A remote:<id> value is an OpenCode conversation, not a saved set:
      // enter/leave the remote view only — no set load, version sync,
      // history window advance, or lastSet mutation with it.
      if (typeof setId === 'string' && setId.indexOf('remote:') === 0) {
        if (remoteSessions) {
          $('#user-input').prop('disabled', false);
          remoteSessions.onSetSelectorChange(setId);
        }
        return;
      }
      if (remoteSessions) {
        const wasRemote = remoteSessions.isRemoteActive();
        remoteSessions.onSetSelectorChange(setId);
        if (wasRemote) {
          $('#user-input').prop('disabled', false);
          syncRemoteChrome(null);
        }
      }
      const setName = $opt.attr('data-name') || setId;
      // Rewind-safe sync: a genuine set switch adopts the new set's version;
      // same-set refreshes never rewind below a version we already observed.
      const rawVersion = $opt.attr('data-version');
      if (rawVersion != null && rawVersion !== '') {
        applySetVersion(rawVersion, setId);
      } else {
        window.APP_DATA.setVersion = null;
      }
      window.APP_DATA.lastSetId = setId;
      window.APP_DATA.lastSet = setName;
      activitySync.navigate(setId);
      var loadGen = historyWindow.beginSetLoad();
      chatPrivacy.setLoaded(null);
      $('#privacy-status').text('');
      refreshPrivacyControls();
      if (typeof window.stopVoiceMode === 'function' && window.voiceModeActive) window.stopVoiceMode();
      if (typeof window.stopAllTtsPlayback === 'function') window.stopAllTtsPlayback();
      settleChatRequestForSetSwitch();
      savePreferences();
      function fetchSet() {
        return withCsrfAsync({ 'Content-Type': 'application/json' }).then(function(headers) {
          return activitySync.request('/load_set', {
            method: 'POST',
            headers: headers,
            body: JSON.stringify({
              set_id: setId,
              set_name: setName,
              limit: historyWindow.getPageSize(),
              thumbnails: true
            })
          });
        });
      }
      fetchSet()
        .then(async r => {
          if (r.status === 401) {
            r = await handle401OrRetry(r, fetchSet);
          }
          if (r.status === 401) {
            var msg = await response401Message(r);
            throw new Error(msg || 'Unauthorized');
          }
          if (!r.ok) {
            try { const err = await r.json(); throw new Error(err && (err.error || err.message) || 'Failed to load set'); }
            catch (_) { throw new Error('Failed to load set'); }
          }
          return r;
        })
        .then(r => r.json())
        .then(data => {
          if (!historyWindow.isLiveGen(loadGen)) return;
          if (data.name) window.APP_DATA.lastSet = data.name;
          const knownVersion = Number(window.APP_DATA.setVersion);
          if (data.version != null && Number(data.version) < knownVersion) {
            $('#privacy-status').text('Chat privacy may have changed elsewhere. Reload this chat before sending.');
            refreshPrivacyControls();
            return;
          }
          noteSetVersionFromRead(data);
          if (PRIVACY_LEVELS.includes(data.privacy_level)) {
            chatPrivacy.setLoaded({ setId: setId, level: data.privacy_level });
          } else {
            $('#privacy-status').text('Chat privacy is unavailable. Refresh before sending.');
          }
          refreshPrivacyControls();
          if (data.name) $opt.attr('data-name', data.name).text(data.name);
          $('#user-system-prompt').val(data.system_prompt || '');
          $('#user-memory').val(data.memory || '');
          applyHistoryPage(data, 'replace');
          appendMessage('Loaded set: ' + setName, 'system-message');
          discoverActivity(setId, loadGen);
        })
        .catch(error => { if (!historyWindow.isLiveGen(loadGen)) return; refreshPrivacyControls(); appendMessage('Failed to load set: ' + (error && error.message ? error.message : String(error)), 'error-message'); });
      });

    beginEncKeyUnlockFlow();
    $('#enc-key-retry').on('click', function() {
      encKeyGate.retryFromUser();
    });

    $('#new-set').on('click', function() {
      // Inside a remote view "New" starts a new OpenCode session (the
      // session event then reloads the empty transcript), not a saved set.
      if (remoteSessions && remoteSessions.isRemoteActive()) {
        remoteSessions.requestNewSession();
        return;
      }
      // One click: server assigns `New Chat` / `New Chat 2` and renames it
      // from the first message. Rename button still covers manual names.
      activitySync.request('/create_set', { method: 'POST', headers: withCsrf({ 'Content-Type': 'application/json' }), body: JSON.stringify({}) })
        .then(r => r.json())
        .then(data => {
          if (data.status === 'success') {
            const newId = data.set_id;
            window.APP_DATA.lastSetId = newId;
            window.APP_DATA.lastSet = data.name || 'New Chat';
            loadSets(false).then(() => {
              if (newId) $('#set-selector').val(newId);
              $('#set-selector').trigger('change');
            });
            appendMessage('Created new set: ' + (data.name || 'New Chat'), 'system-message');
          } else {
            appendMessage(data.error || 'Failed to create set', 'error-message');
          }
        });
    });

    $('#rename-set').on('click', function() {
      // Remote view: the selector value is a remote:<id>, not a set.
      if (remoteSessions && remoteSessions.isRemoteActive()) return;
      const $opt = $('#set-selector option:selected');
      const setId = $('#set-selector').val();
      const oldName = $opt.attr('data-name') || setId;
      if (oldName === 'default' || $opt.attr('data-name') === 'default') {
        appendMessage('Cannot rename default set', 'error-message');
        return;
      }
      const newName = prompt('Enter new name for set:', oldName);
      if (newName && newName !== oldName) {
        submitRenameSet(setId, oldName, newName, false,
          ChatConversationState.snapshotSetIdentity(currentSetIdentity()), historyWindow.snapshot().setGen);
      }
    });

    $('#delete-set').on('click', function() {
      if (remoteSessions && remoteSessions.isRemoteActive()) return;
      const $opt = $('#set-selector option:selected');
      const setId = $('#set-selector').val();
      const setName = $opt.attr('data-name') || setId;
      if (setName === 'default') { appendMessage('Cannot delete default set', 'error-message'); return; }
      if (confirm('Are you sure you want to delete set: ' + setName + '?')) {
        submitDeleteSet(setId, setName, false,
          ChatConversationState.snapshotSetIdentity(currentSetIdentity()), historyWindow.snapshot().setGen);
      }
    });

  }

  function activeSetName() {
    const $opt = $('#set-selector option:selected');
    return $opt.attr('data-name') || $opt.text() || 'default';
  }

  $('#save-system-prompt').on('click', function() {
    if (remoteSessions && remoteSessions.isRemoteActive()) return;
    conversationMutations.saveSystemPromptNow($('#user-system-prompt').val(), false);
  });

  $('#save-memory').on('click', function() {
    if (remoteSessions && remoteSessions.isRemoteActive()) return;
    conversationMutations.saveMemoryNow($('#user-memory').val(), false);
  });

  function sendMessage(opts) {
    chatGeneration.sendMessage(opts);
  }
  window.sendMessage = sendMessage;

  $('#user-input').on('keypress', function(e) { if (e.key === 'Enter') { e.preventDefault(); if (!$('#send-button').hasClass('is-generating')) sendMessage(); } });
  $('#send-button').on('click', function() {
    if ($(this).hasClass('is-generating')) {
      handleStopClick();
    } else {
      sendMessage();
    }
  });

  $('#reset-chat').on('click', function() {
    // Reset targets the retained set via currentSetId(); never fire it
    // from the remote view.
    if (remoteSessions && remoteSessions.isRemoteActive()) return;
    const setName = typeof activeSetName === 'function' ? activeSetName() : 'default';
    if (confirm(`Are you sure you want to reset the chat history for set: ${setName}?`)) {
      submitResetChat(false);
    }
  });

  // Web Search Toggle
  const $searchToggle = $('#web-search-toggle');
  $searchToggle.on('click', function() {
      if (!chatPolicyReady() || selectedModelProblem()) return;
      const model = (window.APP_DATA.availableModels || []).find(m => m.provider_name === $('#modelSelect').val());
      if (!$(this).hasClass('btn-primary') && window.APP_DATA.loggedIn
          && (!model || !privacyEligible(model.search_privacy_level, chatPrivacy.loaded().level))) {
          $('#model-availability').text('Search is unavailable for this ' + privacyLabel(chatPrivacy.loaded().level) + ' chat.');
          return;
      }
      const isActive = $(this).hasClass('btn-primary');
      if (isActive) {
          $(this).removeClass('btn-primary').addClass('btn-outline-secondary');
          $(this).attr('title', 'Web Search: OFF');
          window.APP_DATA.webSearch = false;
      } else {
          $(this).removeClass('btn-outline-secondary').addClass('btn-primary');
          $(this).attr('title', 'Web Search: ON');
          window.APP_DATA.webSearch = true;
      }
      persistWebSearchPref();
      refreshPrivacyControls();
  });

  // Persist the web-search preference to the server (per-account) so it
  // survives refreshes and follows the user across devices.
  function persistWebSearchPref() {
      if (!window.APP_DATA || !window.APP_DATA.loggedIn) return;
      withCsrfAsync({ 'Content-Type': 'application/json' }).then(function (headers) {
          return activitySync.request('/update_preferences', {
              method: 'POST',
              headers: headers,
              body: JSON.stringify({ web_search: window.APP_DATA.webSearch }),
          });
      }).catch(function (err) {
          console.debug('Failed to save web search preference:', err);
      });
  }

  // Microphone / STT
  const $micBtn = $('#mic-button');
  const useNativeMic = !!(window.NativeMic && window.NativeMic.isAvailable());
  const useBrowserMic = !useNativeMic && navigator.mediaDevices && navigator.mediaDevices.getUserMedia;

  if (useNativeMic || useBrowserMic) {
    $micBtn.show();
  }

  // Live recognition (static/voice-stream.js). The mic button and voice mode
  // each own their streams, so stopping one leaves the other alone.
  function createSpeechStreams() {
    return ChatVoiceStream.createSpeechStreams({
      isEnabled: function () {
        const stt = window.APP_DATA.voiceCapabilities.stt;
        return !!(stt && stt.streaming) && voicePathReady('stt');
      },
      createSocket: function () {
        return new WebSocket(window.location.origin.replace(/^http/, 'ws') + '/stt/stream');
      },
      startMessage: function (binding) {
        if (!isLiveVoiceBinding(binding)) throw new Error('Conversation changed');
        const start = { csrf_token: withCsrf({})['X-CSRF-Token'] };
        appendVoiceSetId({ append: function (name, value) { start[name] = value; } }, binding);
        return start;
      },
      setTimeout: function (fn, ms) { return window.setTimeout(fn, ms); },
      clearTimeout: function (id) { window.clearTimeout(id); },
      log: function (msg) { nativeLog('VAD', msg); }
    });
  }
  const micSpeechStreams = createSpeechStreams();
  const voiceModeSpeechStreams = createSpeechStreams();

  function startDictation(binding) {
    const dictation = ChatVoiceStream.createDictation({
      get: function () { return $('#user-input').val(); },
      set: function (text) { $('#user-input').val(text); }
    });
    const speech = micSpeechStreams.open(binding, function (text) {
      if (isLiveVoiceBinding(binding)) dictation.append(text);
    });
    return { dictation: dictation, speech: speech };
  }

  // Uses the streamed transcript, or uploads the recording without one.
  async function finishDictation(binding, dictation, speech, encodeRecording) {
    if (speech) {
      let text = null;
      try { text = await speech.finish(); } catch (err) { /* upload below */ }
      if (!isLiveVoiceBinding(binding)) return;
      if (text !== null) {
        dictation.settle(text);
        $('#user-input').focus();
        return;
      }
    }
    const { blob, filename } = await encodeRecording();
    if (!isLiveVoiceBinding(binding)) return;
    return fetchVoiceRetry('/stt', function () {
      if (!isLiveVoiceBinding(binding)) throw new Error('Conversation changed');
      const retryForm = new FormData();
      appendVoiceSetId(retryForm, binding);
      retryForm.append('audio', blob, filename);
      return { method: 'POST', headers: withCsrf({}), body: retryForm };
    })
      .then(function (res) {
        return res.json();
      })
      .then(function (data) {
        if (!isLiveVoiceBinding(binding)) return;
        dictation.settle(data.text || '');
        $('#user-input').focus();
      })
      .catch(function (err) {
        if (!isLiveVoiceBinding(binding)) return;
        appendMessage(err && err.message ? err.message : String(err), 'error-message');
      });
  }

  let _nativeMicPcmChunks = []; // Int16Array chunks from NativeMic
  let _nativeMicBinding = null;
  let _nativeMicDictation = null;
  let _mediaRecorder = null;
  let _audioChunks = [];

  // Native mic push-to-talk
  if (useNativeMic) {
    let _nativeMicListener = null;

    $micBtn.on('click', function () {
      if (!$micBtn.hasClass('recording') && !voicePathReady('stt')) return;
      if ($micBtn.hasClass('recording')) {
        // Stop recording
        const binding = _nativeMicBinding;
        _nativeMicBinding = null;
        const chunks = _nativeMicPcmChunks;
        const { dictation, speech } = _nativeMicDictation;
        _nativeMicDictation = null;
        _nativeMicPcmChunks = [];
        $micBtn.removeClass('recording').text('\u{1F399}').attr('title', 'Voice Input');

        if (_nativeMicListener) {
          _nativeMicListener.remove();
          _nativeMicListener = null;
        }

        window.NativeMic.stop().then(async function () {
          if (!isLiveVoiceBinding(binding) || chunks.length === 0) {
            if (speech) speech.abort();
            return;
          }
          await finishDictation(binding, dictation, speech, async function () {
            const pcm16 = NativeAudio.mergePcm16Chunks(chunks);
            const audioPayload = await NativeAudio.encodeAudioForStt(pcm16, NativeAudio.NATIVE_MIC_SAMPLE_RATE);
            nativeLog('VAD', 'STT push-to-talk encoded format=' + audioPayload.filename + ' bytes=' + audioPayload.blob.size);
            return audioPayload;
          });
        }).catch(function (err) {
          if (speech) speech.abort();
          appendMessage(err && err.message ? err.message : String(err), 'error-message');
        });
        return;
      }

      // Start recording
      _nativeMicPcmChunks = [];
      const recordingChunks = _nativeMicPcmChunks;
      _nativeMicBinding = captureVoiceBinding();
      const startBinding = _nativeMicBinding;

      window.NativeMic.requestPermission().then(function (result) {
        if (!result.granted) throw new Error('Microphone permission denied');
        if (!isLiveVoiceBinding(startBinding)) return;
        const recording = startDictation(startBinding);
        _nativeMicDictation = recording;
        _nativeMicListener = window.NativeMic.addListener('nativeMicData', function (data) {
          if (data && data.data) {
            const pcm16 = NativeAudio.decodeNativePcmBase64(data.data);
            recordingChunks.push(pcm16);
            if (recording.speech) recording.speech.push(pcm16);
          }
        });
        return window.NativeMic.start();
      }).then(function () {
        if (!isLiveVoiceBinding(startBinding)) {
          if (_nativeMicListener) { _nativeMicListener.remove(); _nativeMicListener = null; }
          micSpeechStreams.abortAll();
          window.NativeMic.stop().catch(function () {});
          return;
        }
        $micBtn.addClass('recording').html('&#x23F9;').attr('title', 'Stop Recording');
      }).catch(function (err) {
        micSpeechStreams.abortAll();
        appendMessage('Microphone access denied: ' + (err && err.message ? err.message : String(err)), 'error-message');
      });
    });
  }

  // Browser mic push-to-talk (fallback)
  if (useBrowserMic) {
    // Recording starts once the tap delivers audio, so that the stream hears
    // the first word too; a browser without one uploads the recording.
    async function tapForSpeech(stream, speech) {
      const opening = ChatVoiceStream.tapMicrophone({
        AudioContext: window.AudioContext,
        AudioWorkletNode: window.AudioWorkletNode,
        stream: stream,
        onSamples: function (samples) { speech.push(samples); }
      });
      let timer;
      const late = new Promise(function (resolve, reject) {
        timer = window.setTimeout(function () { reject(new Error('microphone tap timed out')); }, 1000);
      });
      try {
        return await Promise.race([opening, late]);
      } catch (err) {
        speech.abort();
        opening.then(function (tap) { tap.stop(); }, function () {});
        return null;
      } finally {
        window.clearTimeout(timer);
      }
    }

    $micBtn.on('click', function () {
      if (_mediaRecorder && _mediaRecorder.state === 'recording') {
        _mediaRecorder.stop();
        return;
      }
      if (!voicePathReady('stt')) return;

      const binding = captureVoiceBinding();
      navigator.mediaDevices.getUserMedia({ audio: true }).then(async function (stream) {
        const { dictation, speech } = startDictation(binding);
        const tap = speech && await tapForSpeech(stream, speech);
        if (!isLiveVoiceBinding(binding)) {
          if (tap) tap.stop();
          if (speech) speech.abort();
          stream.getTracks().forEach(function (t) { t.stop(); });
          return;
        }
        _audioChunks = [];
        _mediaRecorder = new MediaRecorder(stream);
        const recorder = _mediaRecorder;
        const chunks = _audioChunks;

        _mediaRecorder.ondataavailable = function (e) {
          if (e.data.size > 0) chunks.push(e.data);
        };

        _mediaRecorder.onstop = function () {
          if (tap) tap.stop();
          stream.getTracks().forEach(function (t) { t.stop(); });
          if (_mediaRecorder === recorder) {
            $micBtn.removeClass('recording').text('\u{1F399}').attr('title', 'Voice Input');
          }
          if (!isLiveVoiceBinding(binding)) {
            if (speech) speech.abort();
            return;
          }
          finishDictation(binding, dictation, speech, async function () {
            return { blob: new Blob(chunks, { type: recorder.mimeType || 'audio/webm' }), filename: 'recording.webm' };
          });
        };

        _mediaRecorder.start();
        $micBtn.addClass('recording').html('&#x23F9;').attr('title', 'Stop Recording');
      }).catch(function (err) {
        appendMessage('Microphone access denied: ' + (err && err.message ? err.message : String(err)), 'error-message');
      });
    });
  }

  // ── Voice Mode ─────────────────────────────────────────────────────────────
  const $voiceModeBtn = $('#voice-mode-btn');
  window.voiceModeActive = false;
  // Central gate for native pause/resume/stop: each logical event arrives
  // twice (owned Capacitor listener plus the evalJs fallback) sharing one
  // monotonic coordinator transition ID. Only strictly newer IDs apply, so
  // duplicates collapse and a reordered stale event cannot invalidate a
  // newer session. One gate per page lifetime; never reset per session.
  var voiceTransitionGate = ChatVoiceEvents.createTransitionGate();
  // Barge-in thresholds live in the owned voice lifecycle (top-level aliases
  // above); the VAD frame gate delegates via voiceLifecycle.noteFrameProcessed.
  const isMobile = /Mobi|Android/i.test(navigator.userAgent);
  // Voice-mode session (start/stop/retry, route, wake lock, STT upload,
  // turn routing) lives in static/voice-mode.js; chat supplies DOM adapters.
  const voiceMode = ChatVoiceMode.createVoiceMode({
    voicePathReady: function (path) { return voicePathReady(path); },
    useNativeMic: function () { return window.nativeMicAvailable && isMobile; },
    nativeMic: function () { return window.NativeMic || null; },
    abortSpeechStreams: function () { voiceModeSpeechStreams.abortAll(); },
    getRecoverNativeVoice: function () { return window._recoverNativeVoice || null; },
    createNativeBridge: function (registry, onError) {
      return new ChatVoiceCapture.NativeMicUtteranceVAD(createNativeVadHost(registry), onError);
    },
    getUserMedia: function (constraints) { return navigator.mediaDevices.getUserMedia(constraints); },
    createDesktopVAD: function (stream) { return createVAD(stream); },
    isActive: function () { return !!window.voiceModeActive; },
    setActive: function (on) { window.voiceModeActive = on; },
    getAppData: function () { return window.APP_DATA; },
    withCsrfAsync: function (headers) { return withCsrfAsync(headers); },
    withCsrf: function (headers) { return withCsrf(headers); },
    request: function (url, init) { return activitySync.request(url, init); },
    getWakeLock: function () { return navigator.wakeLock || null; },
    isDocumentHidden: function () { return document.hidden; },
    setVoiceUi: function (active) {
      if (active) $voiceModeBtn.addClass('active');
      else $voiceModeBtn.removeClass('active');
      $micBtn.prop('disabled', active);
    },
    appendMessage: function (text, cls) { appendMessage(text, cls); },
    reportVoice: function (kind, msg) { reportVoice(kind, msg); },
    reportVoiceThrottled: function (key, windowMs, kind, msg) { reportVoiceThrottled(key, windowMs, kind, msg); },
    log: function (tag, msg) { nativeLog(tag, msg); },
    stopAllTtsPlayback: function (opts) { stopAllTtsPlayback(opts); },
    voiceLifecycle: voiceLifecycle,
    transitionGate: voiceTransitionGate,
    syncSendButtonState: function () { syncSendButtonState(); },
    getSttAbort: function () { return voiceSttAbortController; },
    setSttAbort: function (controller) { voiceSttAbortController = controller; },
    createAbortController: function () { return new AbortController(); },
    setTimeout: function (fn, ms) { return setTimeout(fn, ms); },
    clearTimeout: function (id) { clearTimeout(id); },
    now: function () { return Date.now(); },
    nativeAudio: NativeAudio,
    postVoiceSttXhr: function (url, buildOptions) { return postVoiceSttXhr(url, buildOptions); },
    createFormData: function () { return new FormData(); },
    appendVoiceSetId: function (form, binding) { appendVoiceSetId(form, binding); },
    isLiveVoiceBinding: function (binding) { return isLiveVoiceBinding(binding); },
    voiceText: ChatVoiceText,
    chatRequests: chatRequests,
    isSendButtonGenerating: function () { return $('#send-button').hasClass('is-generating'); },
    lastUserMessage: function () {
      const $lastUser = $('#chat-content .message.user-message').last();
      return $lastUser.length ? $lastUser : null;
    },
    nextAiMessage: function ($user) {
      const $ai = $user.next('.message.ai-message');
      return $ai.length ? $ai[0] : null;
    },
    applyVoiceAmend: function ($user, extraText) { return applyVoiceAmendToUserMessage($user, extraText); },
    liveUserPairIndex: function ($user) { return liveUserPairIndex($user); },
    appendAiPlaceholder: function () { appendMessage(null, 'ai-message'); },
    performRegeneration: function (ai, text, pairIndex) {
      if (remoteSessions && remoteSessions.isRemoteActive()) {
        // Amend-by-regenerate cannot rewrite an OpenCode turn: send the
        // amended text as a fresh prompt to the remote session.
        chatGeneration.sendMessage({ reuseLastUser: true, message: text });
        return;
      }
      window.performRegeneration(ai, text, pairIndex);
    },
    setUserInput: function (text) { $('#user-input').val(text); },
    sendMessage: function (opts) { sendMessage(opts); },
    scrollToBottom: function () { scrollToBottom(); },
    abortChatRequestQuietly: function () { abortChatRequestQuietly(); },
    finalizeInterruptedReply: function () { finalizeInterruptedVoiceReply(); },
    stopActivity: function () {
      if (typeof chatGeneration.stopRemote === 'function') chatGeneration.stopRemote().catch(function () {});
      activitySync.stop().catch(function () {});
    }
  });

  const hasNativeMicVoice = window.nativeMicAvailable && isMobile && typeof vad !== 'undefined';
  if ((navigator.mediaDevices && navigator.mediaDevices.getUserMedia && typeof vad !== 'undefined') || hasNativeMicVoice) {
    $voiceModeBtn.show();
  }

  $voiceModeBtn.on('click', function () {
    if (!window.voiceModeActive && (!voicePathReady('stt') || !voicePathReady('tts'))) return;
    if (window.voiceModeActive) {
      stopVoiceMode();
    } else {
      if (!isMobile) primeDesktopTtsAudioFromGesture();
      startVoiceMode();
    }
  });

  // Capacitor voice mode uses Silero on the native PCM stream. Start recording
  // after speech evidence; the separate barge-in gate pauses TTS and the
  // utterance outcome stops or resumes it.
  function ensureNativeMicPermission() {
    return ChatVoiceMode.ensureNativeMicPermission(window.NativeMic);
  }

  // Native capture lives in static/voice-capture.js (single owner of the
  // utterance state machine and the desktop Silero factory). Chat keeps
  // platform composition — the bridge pointer, the stop rendezvous, the
  // permission helper — and wires explicit adapters here. Every capture need
  // (audio thresholds, lifecycle gates, clock, log/report, recorder, bridge
  // registry) arrives as a named hook; thresholds and phase gates are
  // unchanged from shipped behavior.
  function createNativeVadHost(registry) {
    return {
      nativeAudio: NativeAudio,
      voiceLifecycle: voiceLifecycle,
      now: function () { return Date.now(); },
      log: function (tag, msg) { nativeLog(tag, msg); },
      report: function (kind, msg) { reportVoice(kind, msg); },
      reportThrottled: function (key, windowMs, kind, msg) { reportVoiceThrottled(key, windowMs, kind, msg); },
      isVoiceModeActive: function () { return !!window.voiceModeActive; },
      onBargeIn: function () { handleBargeIn(); },
      openSpeechStream: function (binding) { return voiceModeSpeechStreams.open(binding); },
      onUtteranceEnd: function (binding) { handleSpeechEnd(undefined, binding); },
      onUtteranceRejected: function () { voiceMode.noteUtteranceRejected(); },
      captureBinding: function () { return captureVoiceBinding(); },
      onUtteranceStartedAt: function (ts) { voiceMode.noteUtteranceStartedAt(ts); },
      recorder: {
        ensurePermission: function () { return ensureNativeMicPermission(); },
        start: function (options) { return window.NativeMic.start(options); },
        stop: function () { return window.NativeMic.stop(); },
        addListener: function (eventName, callback) { return window.NativeMic.addListener(eventName, callback); }
      },
      registry: registry
    };
  }

  function createDesktopVadHost() {
    return {
      vadLib: vad,
      nativeAudio: NativeAudio,
      voiceLifecycle: voiceLifecycle,
      now: function () { return Date.now(); },
      log: function (tag, msg) { nativeLog(tag, msg); },
      report: function (kind, msg) { reportVoice(kind, msg); },
      onBargeIn: function () { handleBargeIn(); },
      openSpeechStream: function (binding) { return voiceModeSpeechStreams.open(binding); },
      onSpeechEnd: function (audio, binding, stream) { handleSpeechEnd(audio, binding, stream); },
      onUtteranceRejected: function () { voiceMode.noteUtteranceRejected(); },
      captureBinding: function () { return captureVoiceBinding(); },
      onUtteranceStartedAt: function (ts) { voiceMode.noteUtteranceStartedAt(ts); }
    };
  }

  function onVoiceModeTtsStarted() {
    voiceLifecycle.notePlaybackStarted();
    const nativeMicBridge = voiceMode.nativeBridge();
    // A session that starts while paused for barge-in is silent: the user's
    // utterance in progress is kept.
    if (nativeMicBridge && nativeMicBridge.onTtsPlaybackStarted && !voiceLifecycle.isPausedForBargeIn()) {
      nativeMicBridge.onTtsPlaybackStarted();
    }
    nativeLog('VAD', 'TTS playback started');
  }

  function onVoiceModeTtsEnded() {
    voiceLifecycle.notePlaybackEnded();
    nativeLog('VAD', 'TTS playback ended');
  }

  window.notifyVoiceModeTtsStarted = onVoiceModeTtsStarted;
  window.notifyVoiceModeTtsEnded = onVoiceModeTtsEnded;

  let nativeVoiceTtsSessionListener = null;
  let nativeVoiceTtsSessionPromise = null;

  function nativeVoiceTtsStreamUrl(token) {
    return window.location.origin + '/tts_stream/' + encodeURIComponent(token);
  }

  function cancelNativeTtsToken(token) {
    if (!token) return Promise.resolve();
    return fetch('/tts_stream/' + encodeURIComponent(token), {
      method: 'DELETE',
      headers: withCsrf({}),
      keepalive: true
    }).catch(function () {});
  }

  function clearNativeVoiceTtsSession() {
    const listener = nativeVoiceTtsSessionListener;
    nativeVoiceTtsSessionListener = null;
    nativeVoiceTtsSessionPromise = null;
    return Promise.resolve(listener).then(function (handle) {
      if (handle && typeof handle.remove === 'function') return handle.remove();
    }).catch(function () {});
  }

  function invalidateNativeVoiceTts() {
    voiceLifecycle.invalidateNativeSession();
    return clearNativeVoiceTtsSession();
  }

  function finishNativeVoiceTts(generation, button) {
    voiceLifecycle.finishNativePlayback(generation, button, {
      onEnded: onVoiceModeTtsEnded,
      cleanup: function () {
        if (nativeVoiceTtsSessionListener) {
          const listener = nativeVoiceTtsSessionListener;
          nativeVoiceTtsSessionListener = null;
          Promise.resolve(listener).then(function (handle) {
            if (handle && typeof handle.remove === 'function') {
              handle.remove();
            }
          }).catch(function () {});
        }
        nativeVoiceTtsSessionPromise = null;
      }
    });
  }

  // Native sentence queue lives in static/tts-playback.js using the single
  // voice lifecycle + voice-text. DOM/event composition (message identity,
  // text-change wakeup, button UI, STT abort, VAD reset) stays here via
  // explicit source callbacks; protocols/retries are not rewritten.
  function playNativeVoiceModeTts(button, options) {
    options = options || {};
    // The message host is associated inside the owned queue at the exact
    // original point (after teardown/stop/reset, before queue fields), so
    // the bridge-availability/toggle early paths touch no DOM. The lookup
    // below resolves the source bound at this message's creation/update
    // sites; every text/progress read goes through that source.
    var messageContext = null;
    var queueDeps = {
      voiceLifecycle: voiceLifecycle,
      split: function (text) { return splitSentences(text); },
      terminator: function (text) { return sentenceEndsWithTerminator(text); },
      sanitize: function (text) { return sanitizeForTTS(text); },
      // Published by initMessageContext at the original association point.
      source: null,
      initMessageContext: function () {
        var $messageElement = $(button).closest('.message');
        messageContext = {
          element: $messageElement,
          textEl: $messageElement.find('.ai-message-text')[0]
        };
        queueDeps.source = lookupMessagePlaybackSource($messageElement[0]);
        queueDeps.binding = queueDeps.source.voiceBinding || captureVoiceBinding();
      },
      fetchVoiceRetry: function (url, buildOptions, attempts) { return fetchVoiceRetry(url, buildOptions, attempts); },
      // Wake-only backstop for text changes; progress comes from the source.
      observeChanges: function (onChange) {
        var textEl = messageContext.textEl;
        if (textEl && typeof MutationObserver === 'function') {
          var obs = new MutationObserver(function () {
            onChange();
          });
          obs.observe(textEl, { childList: true, subtree: true, characterData: true });
          return function () { try { obs.disconnect(); } catch (e) { /* ignore */ } };
        }
        return null;
      },
      withCsrf: function (headers) { return withCsrf(headers); },
      sleepMs: function (ms) { return sleepMs(ms); },
      isRetryableVoiceStatus: function (status) { return isRetryableVoiceStatus(status); },
      getNativeBridge: function () {
        return (window.NativeVoiceTts && window.nativeVoiceTtsAvailable) ? window.NativeVoiceTts : null;
      },
      streamUrl: function (token) { return nativeVoiceTtsStreamUrl(token); },
      cancelToken: function (token) { return cancelNativeTtsToken(token); },
      stopDesktop: function () { stopCurrentDesktopTts(); },
      stopAll: function (opts) { stopAllTtsPlayback(opts); },
      abortStt: function () {
        if (voiceSttAbortController) {
          try { voiceSttAbortController.abort(); } catch (e) { /* ignore */ }
          voiceSttAbortController = null;
        }
      },
      vadReset: function () {
        const nativeMicBridge = voiceMode.nativeBridge();
        if (nativeMicBridge && typeof nativeMicBridge.onTtsPlaybackStarted === 'function') {
          nativeMicBridge.onTtsPlaybackStarted();
        }
      },
      resetPlayButton: function (btn) { resetPlayButtonUi(btn); },
      clearMessageUi: function () { clearMessageTtsPlayingUi(); },
      syncSendButton: function () { syncSendButtonState(); },
      setButtonPlaying: function (btn) {
        $(btn).prop('disabled', false).addClass('playing').html('<i class="bi bi-stop-fill"></i>');
        messageContext.element.addClass('tts-is-playing');
        messageContext.element.find('.ai-message-text').addClass('tts-is-playing');
      },
      notifyStarted: function () { onVoiceModeTtsStarted(); },
      notifyEnded: function () { onVoiceModeTtsEnded(); },
      reportVoice: function (kind, msg) { reportVoice(kind, msg); },
      appendMessage: function (text, cls) { appendMessage(text, cls); },
      logError: function () { console.error.apply(console, arguments); },
      setTimeout: function (fn, ms) { return setTimeout(fn, ms); },
      clearTimeout: function (id) { clearTimeout(id); },
      isVoiceModeActive: function () { return !!window.voiceModeActive; },
      isBindingLive: function (binding) { return isLiveVoiceBinding(binding); },
      isAuthenticated: function () { return !!(window.APP_DATA && window.APP_DATA.loggedIn); },
      getSessionPromise: function () { return nativeVoiceTtsSessionPromise; },
      setSessionPromise: function (pr) { nativeVoiceTtsSessionPromise = pr; },
      setSessionListener: function (l) { nativeVoiceTtsSessionListener = l; },
      resetNativeSession: function () { return clearNativeVoiceTtsSession(); },
      nativeStop: function () { return window.NativeVoiceTts.stop().catch(function () {}); },
      invalidateNative: function () { invalidateNativeVoiceTts(); },
      finishNative: function (gen, btn) { finishNativeVoiceTts(gen, btn); },
      fallbackPlay: function (btn, opts) { window.playTTS(btn, opts); },
      createAbortController: function () { return new AbortController(); }
    };
    return ChatTtsPlayback.playNativeVoiceModeTts(queueDeps, button, options);
  }
  window.playNativeVoiceModeTts = playNativeVoiceModeTts;

  function startVoiceMode(attempt) {
    return voiceMode.start(attempt);
  }

  voiceMode.recoverAndMaybeResume();

  // Desktop Silero factory lives in static/voice-capture.js; this adapter
  // supplies the message-specific callbacks (utterance timestamps, TTS-active
  // gate, STT handoff) and the frame gate. Thresholds/paths/model unchanged.
  function createVAD(stream) {
    return ChatVoiceCapture.createVAD(createDesktopVadHost(), stream);
  }

  function stopAllTtsPlayback(opts) {
    desktopTts.stopAll(opts);
    desktopTtsBinding = null;
  }
  window.stopAllTtsPlayback = stopAllTtsPlayback;

  function stopVoiceMode(transitionId) {
    voiceMode.stop(transitionId);
  }
  window.stopVoiceMode = stopVoiceMode;

  function pauseVoiceModeForPhoneCall(transitionId) {
    voiceMode.pauseForPhoneCall(transitionId);
  }
  window.pauseVoiceModeForPhoneCall = pauseVoiceModeForPhoneCall;

  function resumeVoiceModeAfterPhoneCall(transitionId) {
    voiceMode.resumeAfterPhoneCall(transitionId);
  }
  window.resumeVoiceModeAfterPhoneCall = resumeVoiceModeAfterPhoneCall;

  if (window.NativeMic && window.NativeMic.addListener) {
    window.NativeMic.addListener('voiceModeStopRequested', function (data) {
      // Always invalidate a start already waiting on permission/native setup.
      stopVoiceMode(data && data.transitionId);
    });
    window.NativeMic.addListener('voiceModePhoneCall', function (data) {
      if (data && data.active) pauseVoiceModeForPhoneCall(data.transitionId);
      else resumeVoiceModeAfterPhoneCall(data && data.transitionId);
    });
  }

  function finalizeInterruptedVoiceReply() {
    const $lastAI = $('#chat-content .message.ai-message').last();
    if ($lastAI.length) {
      const $text = $lastAI.find('.ai-message-text');
      const raw = ($text.text() || '');
      if (raw.indexOf('[Stopped]') === -1) {
        $text.last().append(' [Stopped]');
      }
      $lastAI.find('.regenerate-button').prop('disabled', false);
      $lastAI.find('.play-button').prop('disabled', false);
      // Interrupted turn settles here; its source ends with the last
      // published text while the replacement request binds fresh.
      finishMessagePlayback($lastAI);
    }
  }

  function handleBargeIn() {
    voiceMode.handleBargeIn();
  }

  function applyVoiceAmendToUserMessage($el, extraText) {
    const original = $el.attr('data-original') || '';
    const parsed = parseUserMessageContent(original);
    const combinedPlain = joinVoiceUtterances(parsed.text, extraText);
    const finalText = composeUserMessageContent(
      combinedPlain, parsed.imageSrc, parsed.hasImage || parsed.deferred
    );
    const pairIndex = liveUserPairIndex($el);
    $el.attr('data-original', finalText);
    const $span = $el.find('.user-message-text');
    if ($span.length) {
      $span.replaceWith(buildUserMessageSpan(combinedPlain, parsed.imageSrc, {
        pairIndex: pairIndex,
        thumbnail: $el.attr('data-thumb') === '1'
      }));
    }
    return finalText;
  }

  function handleSpeechEnd(vadAudio, binding, stream) {
    return voiceMode.handleSpeechEnd(vadAudio, binding, stream);
  }

  document.addEventListener('visibilitychange', function () {
    voiceMode.onVisibilityChange(document.hidden);
  });

  // Initialize prompt/memory for guests
  if (!window.APP_DATA.loggedIn) {
    $('#user-system-prompt').val(window.DEFAULT_SYSTEM_PROMPT);
    $('#user-memory').val('');
  }

  $('#user-input').focus();

  $(window).trigger('resize');
});

// Toggle thinking content visibility (used by inline handler in generated HTML)
window.toggleThinking = function toggleThinking(button) {
  const $button = $(button);
  const $message = $button.closest('.message');
  const isFinished = !$message.find('.regenerate-button').prop('disabled');

  const $contentDiv = $button.next();
  const text = $contentDiv.text();
  const isSearch = text.includes('Searching') || text.includes('web search') || text.includes('Found source');
  const isRateLimited = text.toLowerCase().includes('rate limited');

  if ($contentDiv.css('display') === 'none') {
    $contentDiv.css('display', 'block');
    const label = isSearch ? 'Hide Search Details' : 'Hide Thinking';
    $button.html(`<i class="bi bi-caret-down-fill"></i> ${label}`);
  } else {
    $contentDiv.css('display', 'none');
    let label;
    if (isSearch) {
        label = isFinished ? 'Search completed.' : 'Searching the web...';
    } else if (isRateLimited && !isFinished) {
        label = 'Rate limited — retrying...';
    } else {
        label = 'Show Thinking';
    }
    $button.html(`<i class="bi bi-caret-right-fill"></i> ${label}`);
  }
};
// Initialize config from inline template if globals are not set
; (function initConfig() {
  if (!window.APP_DATA || !window.DEFAULT_SYSTEM_PROMPT) {
    const tpl = document.getElementById('app-data');
    if (tpl) {
      try {
        const cfg = JSON.parse(tpl.textContent || '{}');
        window.APP_DATA = window.APP_DATA || {
          userTier: cfg.userTier || 'free',
          availableModels: cfg.availableModels || [],
          loggedIn: !!cfg.loggedIn,
          saveThoughts: cfg.saveThoughts !== undefined ? cfg.saveThoughts : true,
          sendThoughts: cfg.sendThoughts !== undefined ? cfg.sendThoughts : false,
          renderMarkdown: cfg.renderMarkdown !== undefined ? cfg.renderMarkdown : true,
        };
        window.DEFAULT_SYSTEM_PROMPT = window.DEFAULT_SYSTEM_PROMPT || cfg.defaultSystemPrompt || '';
      } catch (e) {
        console.debug('APP_DATA parse error', e);
      }
    }
  }
})();
