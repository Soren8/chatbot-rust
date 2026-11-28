(function (global) {
  'use strict';

  const pluginCache = {};

  function isNativePlatform() {
    return !!(
      global.Capacitor &&
      typeof global.Capacitor.isNativePlatform === 'function' &&
      global.Capacitor.isNativePlatform()
    );
  }

  function getPlugin(pluginName) {
    if (pluginCache[pluginName]) {
      return pluginCache[pluginName];
    }
    const cap = global.Capacitor;
    if (!cap) {
      return null;
    }
    if (typeof cap.registerPlugin === 'function') {
      pluginCache[pluginName] = cap.registerPlugin(pluginName);
      return pluginCache[pluginName];
    }
    if (cap.Plugins && cap.Plugins[pluginName]) {
      pluginCache[pluginName] = cap.Plugins[pluginName];
      return pluginCache[pluginName];
    }
    return null;
  }

  function callNativePlugin(pluginName, methodName, options) {
    if (!isNativePlatform()) {
      return Promise.reject(new Error('Not a native platform'));
    }
    const plugin = getPlugin(pluginName);
    if (plugin && typeof plugin[methodName] === 'function') {
      return plugin[methodName](options || {});
    }
    const cap = global.Capacitor;
    if (cap && typeof cap.nativePromise === 'function') {
      return cap.nativePromise(pluginName, methodName, options || {});
    }
    return Promise.reject(new Error('Native bridge unavailable for ' + pluginName + '.' + methodName));
  }

  function openServerSettings() {
    return callNativePlugin('ServerSettings', 'open', {});
  }

  // The Server entry ships hidden in the page; only the native app shows it.
  function revealServerSettingsEntry(doc, containerId) {
    if (!isNativePlatform()) {
      return false;
    }
    const container = doc.getElementById(containerId);
    const button = doc.getElementById('native-server-settings');
    if (container) {
      container.style.display = '';
    } else if (button) {
      button.style.display = '';
    }
    if (button) {
      button.addEventListener('click', function () {
        openServerSettings().catch(function () {});
      });
    }
    return true;
  }

  // Ships uncaught JS errors to the Android app (ClientLogReporter -> server
  // /client_logs). Web browsers have no Capacitor bridge and stay silent.
  function reportClientError(kind, message) {
    try {
      if (!global.Capacitor || !global.Capacitor.nativePromise) return;
      global.Capacitor.nativePromise('Logger', 'report', {
        level: kind,
        message: String(message || '').slice(0, 4000)
      }).catch(function () {});
    } catch (e) { /* ignore */ }
  }

  function installErrorReporting(target) {
    target.addEventListener('error', function (event) {
      const where = event && event.filename ? ' @' + event.filename + ':' + (event.lineno || 0) : '';
      reportClientError('ERROR', 'window.onerror: '
        + (event && event.message ? event.message : 'unknown') + where);
    });
    target.addEventListener('unhandledrejection', function (event) {
      const reason = event && event.reason
        ? (event.reason && event.reason.message ? event.reason.message : String(event.reason))
        : 'unknown';
      reportClientError('ERROR', 'unhandledrejection: ' + reason);
    });
  }

  global.NativeBridge = {
    isNativePlatform,
    getPlugin,
    callNativePlugin,
    openServerSettings,
    revealServerSettingsEntry,
    reportClientError,
    installErrorReporting,
  };
})(window);
