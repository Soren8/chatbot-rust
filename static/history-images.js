(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.ChatHistoryImages = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Chat image sinks. The DOM `src` only ever receives a blob object URL, so
  // message or attribute text never becomes a script URL (CodeQL
  // js/xss-through-dom); the sanitized source per image is kept here and read
  // back by the lightbox instead of the DOM `src`.
  function createHistoryImageLoader(deps) {
    var sources = new WeakMap();

    function attachObjectUrl(image, objectUrl) {
      image.onload = image.onerror = function () { deps.revokeObjectURL(objectUrl); };
      image.setAttribute('src', objectUrl);
    }

    function load(image, url) {
      sources.set(image, url);
      if (url.indexOf('/history_image/') !== 0) {
        var dataUrl = deps.dataImageObjectUrl(url);
        if (!dataUrl) return;
        attachObjectUrl(image, dataUrl);
        return;
      }
      var binding = deps.currentGen();
      deps.request(url).then(function (response) {
        if (!response.ok) throw new Error('History image unavailable');
        return response.blob();
      }).then(function (blob) {
        if (!deps.isLiveGen(binding) || !image.isConnected) return;
        attachObjectUrl(image, deps.createObjectURL(blob));
      }).catch(function () {});
    }

    // Deferred thumbnails carry their source in data-pending-src. That
    // attribute is DOM text, so only a reconstructed data:image URL or
    // same-origin /history_image/... path may reach the loader.
    function startDeferred(scope, newestFirst) {
      var imgs = scope.querySelectorAll
        ? scope.querySelectorAll('img.chat-image[data-pending-src]')
        : [];
      var list = Array.prototype.slice.call(imgs);
      if (newestFirst) list.reverse();
      for (var i = 0; i < list.length; i++) {
        var url = list[i].getAttribute('data-pending-src');
        list[i].removeAttribute('data-pending-src');
        var safeUrl = deps.sanitizeSrc(url);
        if (newestFirst && i === 0) {
          list[i].setAttribute('fetchpriority', 'high');
        }
        if (safeUrl) load(list[i], safeUrl);
      }
    }

    function sourceOf(image) {
      return sources.get(image);
    }

    return { load: load, startDeferred: startDeferred, sourceOf: sourceOf };
  }

  return { createHistoryImageLoader: createHistoryImageLoader };
}));
