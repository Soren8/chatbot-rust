(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.ChatClipboard = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Copy text to the clipboard in any context. The async Clipboard API is only
  // available on secure origins (HTTPS / localhost / file:// in some browsers);
  // on plain HTTP the property is undefined and the call throws synchronously,
  // which a Promise .catch() does not catch. Fall back to a hidden textarea
  // + document.execCommand('copy'), which still works in insecure contexts.
  function copyText(text, env) {
    var nav = env.navigator;
    var doc = env.document;
    if (nav && nav.clipboard && typeof nav.clipboard.writeText === 'function' && env.isSecureContext) {
      try {
        return nav.clipboard.writeText(text);
      } catch (e) {
        return fallbackCopy(doc, text, e);
      }
    }
    return fallbackCopy(doc, text, null);
  }

  function fallbackCopy(doc, value, asyncErr) {
    return new Promise(function (resolve, reject) {
      var ta = doc.createElement('textarea');
      ta.value = value;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '0';
      ta.style.left = '0';
      ta.style.opacity = '0';
      ta.style.pointerEvents = 'none';
      doc.body.appendChild(ta);
      var sel = doc.getSelection();
      var previousRange = sel && sel.rangeCount > 0 ? sel.getRangeAt(0) : null;
      ta.focus();
      ta.select();
      var ok = false;
      try {
        ok = doc.execCommand('copy');
      } catch (e) {
        if (asyncErr) reject(asyncErr);
        else reject(e);
        if (ta.parentNode) ta.parentNode.removeChild(ta);
        if (previousRange && sel) { sel.removeAllRanges(); sel.addRange(previousRange); }
        return;
      }
      if (ta.parentNode) ta.parentNode.removeChild(ta);
      if (previousRange && sel) { sel.removeAllRanges(); sel.addRange(previousRange); }
      if (ok) resolve();
      else if (asyncErr) reject(asyncErr);
      else reject(new Error('execCommand("copy") returned false'));
    });
  }

  return { copyText: copyText };
}));
