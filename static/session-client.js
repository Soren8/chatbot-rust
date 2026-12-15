(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.ChatSessionClient = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // HTTP/session client boundary: fetch bootstrap, CSRF refresh and 401
  // classification. One instance owns the single
  // bootstrap promise; chat.js keeps DOM callbacks (location, CSRF meta,
  // login state) and all rendering. No data-key handling here: browsers send
  // the HttpOnly cookie automatically, tests use the header path elsewhere.

  var SESSION_EXPIRED_SEND_MSG =
    'Session expired or unauthorized. Your message was not sent — it is still in the input box.';

  function isAuthAllowlistedUrl(url) {
    if (typeof url !== 'string') return false;
    return url.includes('/chat') ||
      url.includes('/regenerate') ||
      url.includes('/get_sets') ||
      url.includes('/load_set') ||
      url.includes('/create_set') ||
      url.includes('/fork_set') ||
      url.includes('/delete_set') ||
      url.includes('/rename_set') ||
      url.includes('/update_memory') ||
      url.includes('/update_system_prompt') ||
      url.includes('/update_preferences') ||
      url.includes('/delete_message') ||
      url.includes('/reset_chat') ||
      url.includes('/history_pair') ||
      url.includes('/history_image');
  }

  function isRetryableVoiceStatus(status) {
    return status === 408 || status === 429 || status === 502 || status === 503 || status === 504
      || status >= 500;
  }

  function defaultSleep(ms) {
    return new Promise(function (resolve) {
      setTimeout(resolve, ms);
    });
  }

  // Cohesive owned client. DOM callbacks are explicit and required (no
  // window/document access in this unit; chat.js owns location, CSRF meta,
  // and login state):
  // - fetchImpl: normal requests (defaults to current global fetch at call
  //   time, i.e. the intercepted fetch after installFetchInterceptor).
  // - bootstrapFetch: /login bootstrap (defaults to the captured original
  //   fetch after install, else the normal fetch).
  // - getLoggedIn/getCsrfToken/setCsrfToken/redirectHome: required chat
  //   callbacks; exceptions propagate exactly as the inline code threw.
  // - sleep: backoff waits (tests inject an immediate spy).
  // State: one shared bootstrap promise per instance (concurrent callers on
  // the same instance share one attempt; separate instances are independent).
  function createSessionClient(deps) {
    deps = deps || {};
    if (typeof deps.getLoggedIn !== 'function') {
      throw new Error('createSessionClient requires getLoggedIn');
    }
    if (typeof deps.getCsrfToken !== 'function') {
      throw new Error('createSessionClient requires getCsrfToken');
    }
    if (typeof deps.setCsrfToken !== 'function') {
      throw new Error('createSessionClient requires setCsrfToken');
    }
    if (typeof deps.redirectHome !== 'function') {
      throw new Error('createSessionClient requires redirectHome');
    }
    var getLoggedIn = deps.getLoggedIn;
    var getCsrfToken = deps.getCsrfToken;
    var setCsrfToken = deps.setCsrfToken;
    var redirectHome = deps.redirectHome;
    var fetchImpl = (typeof deps.fetchImpl === 'function') ? deps.fetchImpl : null;
    var bootstrapOverride = (typeof deps.bootstrapFetch === 'function') ? deps.bootstrapFetch : null;
    var sleepFn = (typeof deps.sleep === 'function') ? deps.sleep : defaultSleep;

    var sessionRefreshPromise = null;
    var installedOriginalFetch = null;

    function getFetch() {
      if (fetchImpl) return fetchImpl;
      return globalThis.fetch;
    }

    function getBootstrapFetch() {
      if (bootstrapOverride) return bootstrapOverride;
      if (installedOriginalFetch) return installedOriginalFetch;
      return getFetch();
    }

    function redirectHomeOnAuthFailure() {
      if (getLoggedIn()) {
        return false;
      }
      redirectHome();
      return true;
    }

    function installFetchInterceptor(target) {
      var globalObj = target || globalThis;
      var originalFetch = globalObj.fetch;
      installedOriginalFetch = originalFetch;
      globalObj.fetch = function (input, init) {
        return originalFetch.apply(this, arguments).then(function (response) {
          if (response.status === 401) {
            var url = input;
            if (typeof Request !== 'undefined' && input instanceof Request) {
              url = input.url;
            }
            if (isAuthAllowlistedUrl(url)) {
              return response;
            }
            if (!redirectHomeOnAuthFailure()) {
              return response;
            }
            throw new Error('Session expired');
          }
          return response;
        });
      };
    }

    // Silent session restore after a server restart: bootstrap a fresh guest
    // session (GET /login) for a CSRF token the dead page cannot produce,
    // exchange the HttpOnly remember cookie (POST /login/remember), then adopt
    // the restored session's CSRF token so same-page requests keep validating.
    // Concurrent callers share one attempt. Resolves to a boolean.
    function refreshSession() {
      if (!getLoggedIn()) {
        return Promise.resolve(false);
      }
      if (sessionRefreshPromise) {
        return sessionRefreshPromise;
      }
      var bootstrap = getBootstrapFetch();
      sessionRefreshPromise = bootstrap('/login')
        .then(function (resp) {
          if (!resp.ok) {
            throw new Error('session bootstrap failed');
          }
          return resp.text();
        })
        .then(function (html) {
          var match = html.match(/name="csrf_token" value="([^"]+)"/);
          if (!match) {
            throw new Error('csrf token not found');
          }
          return bootstrap('/login/remember', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: 'csrf_token=' + encodeURIComponent(match[1]),
          });
        })
        .then(function (resp) {
          if (!resp.ok) {
            return false;
          }
          return resp.json().then(function (data) {
            if (data && data.csrf_token) {
              setCsrfToken(data.csrf_token);
              return true;
            }
            return false;
          });
        })
        .catch(function () {
          return false;
        });
      sessionRefreshPromise.finally(function () { sessionRefreshPromise = null; });
      return sessionRefreshPromise;
    }

    // Rebuild a cached fetch init's X-CSRF-Token header after a session
    // refresh (headers were snapshotted by withCsrf at call time).
    function refreshCsrfInit(init) {
      var token = getCsrfToken();
      if (!init || !init.headers || !token) {
        return init;
      }
      var fresh = Object.assign({}, init);
      var copy;
      if (typeof Headers !== 'undefined' && init.headers instanceof Headers) {
        copy = {};
        init.headers.forEach(function (value, key) { copy[key] = value; });
      } else {
        copy = Object.assign({}, init.headers);
      }
      Object.keys(copy).forEach(function (key) {
        if (key.toLowerCase() === 'x-csrf-token') {
          copy[key] = token;
        }
      });
      fresh.headers = copy;
      return fresh;
    }

    function sleepMs(ms) {
      return sleepFn(ms);
    }

    function withCsrf(headers) {
      var result = headers ? Object.assign({}, headers) : {};
      var token = getCsrfToken();
      if (token) {
        result['X-CSRF-Token'] = token;
      }
      return result;
    }

    async function withCsrfAsync(headers) {
      return withCsrf(headers);
    }

    async function response401Message(response) {
      try {
        var body = await response.clone().json();
        return (body.error || body.message || '').toString();
      } catch (_) {
        return '';
      }
    }

    async function response401Kind(response) {
      if (response.status !== 401) {
        return null;
      }
      var msg = await response401Message(response);
      if (/encryption key|unlock|invalid encryption key/i.test(msg)) {
        return 'enc_key';
      }
      return 'session';
    }

    async function handle401OrRetry(response, retryFn) {
      var kind = await response401Kind(response);
      if (kind === 'enc_key') {
        throw new Error(
          (await response401Message(response)) ||
            'Could not unlock chats. Sign out and log in with your password.'
        );
      }
      if (response.status === 401) {
        var restored = await refreshSession();
        if (restored && retryFn) {
          return retryFn();
        }
        throw new Error('Session expired. Sign out and log in again.');
      }
      return response;
    }

    return {
      redirectHomeOnAuthFailure: redirectHomeOnAuthFailure,
      installFetchInterceptor: installFetchInterceptor,
      refreshSession: refreshSession,
      refreshCsrfInit: refreshCsrfInit,
      sleepMs: sleepMs,
      isRetryableVoiceStatus: isRetryableVoiceStatus,
      withCsrf: withCsrf,
      withCsrfAsync: withCsrfAsync,
      response401Message: response401Message,
      response401Kind: response401Kind,
      handle401OrRetry: handle401OrRetry
    };
  }

  return {
    SESSION_EXPIRED_SEND_MSG: SESSION_EXPIRED_SEND_MSG,
    createSessionClient: createSessionClient
  };
}));
