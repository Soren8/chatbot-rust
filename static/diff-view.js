(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) module.exports = factory();
  else root.ChatDiffView = factory();
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';
  function parse(text) {
    var files = [], file = null, hunk = null, oldNo = 0, newNo = 0;
    String(text || '').split(/\r?\n/).forEach(function (line) {
      if (line.indexOf('diff --git ') === 0) {
        file = { old_path: '', new_path: '', binary: false, hunks: [], added: 0, removed: 0 };
        var names = line.slice(11).match(/(?:"(?:[^"\\]|\\.)*"|\S+)/g) || [];
        function unquote(s) { return s && s.charAt(0) === '"' ? s.slice(1, -1).replace(/\\(.)/g, '$1') : s; }
        file.old_path = unquote(names[0] || '').replace(/^a\//, '');
        file.new_path = unquote(names[1] || '').replace(/^b\//, '');
        files.push(file); hunk = null; return;
      }
      if (!file) return;
      if (line.indexOf('Binary files ') === 0 || line.indexOf('GIT binary patch') === 0) { file.binary = true; hunk = null; return; }
      if (line.indexOf('--- ') === 0) { file.old_path = line.slice(4) === '/dev/null' ? null : line.slice(4).replace(/^a\//, ''); return; }
      if (line.indexOf('+++ ') === 0) { file.new_path = line.slice(4) === '/dev/null' ? null : line.slice(4).replace(/^b\//, ''); return; }
      var hm = /^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@(.*)$/.exec(line);
      if (hm) {
        oldNo = Number(hm[1]); newNo = Number(hm[3]);
        hunk = { header: line, lines: [] }; file.hunks.push(hunk);
        hunk.lines.push({ kind: 'meta', text: line }); return;
      }
      if (!hunk) return;
      if (line === '\\ No newline at end of file') { hunk.lines.push({ kind: 'meta', text: line }); return; }
      var kind = line.charAt(0) === '+' ? 'add' : line.charAt(0) === '-' ? 'del' : line.charAt(0) === ' ' ? 'ctx' : 'meta';
      var entry = { kind: kind, text: kind === 'meta' ? line : line.slice(1) };
      if (kind === 'add') { entry.new_no = newNo++; file.added++; }
      else if (kind === 'del') { entry.old_no = oldNo++; file.removed++; }
      else if (kind === 'ctx') { entry.old_no = oldNo++; entry.new_no = newNo++; }
      hunk.lines.push(entry);
    });
    return files;
  }
  function el(doc, tag, cls, text) {
    var node = doc.createElement(tag); if (cls) node.className = cls;
    if (text != null) node.appendChild(doc.createTextNode(String(text))); return node;
  }
  function render(doc, files, opts) {
    opts = opts || {}; var rootNode = el(doc, 'div', 'diff-view' + (opts.split ? ' diff-split' : ' diff-unified'));
    (files || []).forEach(function (file) {
      var section = el(doc, 'section', 'diff-file');
      var name = file.new_path || file.old_path || '(unknown file)';
      section.appendChild(el(doc, 'h3', 'diff-file-header', name + '  +' + (file.added || 0) + ' −' + (file.removed || 0)));
      var changed = (file.added || 0) + (file.removed || 0);
      var body = el(doc, 'div', 'diff-file-body');
      var bodyWrapper = body;
      if (file.binary || changed > 2000) {
        var button = el(doc, 'button', 'diff-show', file.binary ? 'show binary diff' : 'show diff');
        button.type = 'button'; button.setAttribute('aria-expanded', 'false');
        var hidden = el(doc, 'div', 'diff-hidden'); hidden.setAttribute('hidden', '');
        button.addEventListener && button.addEventListener('click', function () {
          var open = button.getAttribute('aria-expanded') === 'true';
          button.setAttribute('aria-expanded', open ? 'false' : 'true');
          if (open) hidden.setAttribute('hidden', '');
          else hidden.removeAttribute && hidden.removeAttribute('hidden');
        });
        body.appendChild(button); body.appendChild(hidden); body = hidden;
      }
      if (file.binary) body.appendChild(el(doc, 'pre', 'diff-binary', 'Binary file'));
      else (file.hunks || []).forEach(function (hunk) {
        var pre = el(doc, 'pre', 'diff-hunk');
        (hunk.lines || []).forEach(function (line) {
          var row = el(doc, 'div', 'diff-line' + (line.kind === 'add' ? ' diff-add' : line.kind === 'del' ? ' diff-del' : line.kind === 'ctx' ? ' diff-ctx' : ' diff-meta'));
          var oldCell = el(doc, 'span', 'diff-line-number', line.old_no == null ? '' : line.old_no);
          var newCell = el(doc, 'span', 'diff-line-number', line.new_no == null ? '' : line.new_no);
          row.appendChild(oldCell); row.appendChild(newCell);
          if (opts.split && (line.kind === 'add' || line.kind === 'del')) {
            var left = el(doc, 'span', 'diff-split-old' + (line.kind === 'del' ? ' diff-del' : ''), line.kind === 'del' ? line.text : '');
            var right = el(doc, 'span', 'diff-split-new' + (line.kind === 'add' ? ' diff-add' : ''), line.kind === 'add' ? line.text : '');
            row.appendChild(left); row.appendChild(right);
          } else row.appendChild(doc.createTextNode(line.text));
          pre.appendChild(row);
        });
        body.appendChild(pre);
      });
      section.appendChild(bodyWrapper); rootNode.appendChild(section);
    });
    return rootNode;
  }
  return { parse: parse, render: render };
}));
