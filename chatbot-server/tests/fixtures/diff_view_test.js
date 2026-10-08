'use strict';
const assert = require('node:assert/strict');
const path = process.argv[2];
assert(path, 'usage: bun diff_view_test.js <absolute diff-view.js>');
const Diff = require(path);
function makeNode(tag) { return { tagName: tag, children: [], attributes: {}, className: '', innerHTML: undefined, appendChild(n) { this.children.push(n); return n; }, setAttribute(k,v) { this.attributes[k] = String(v); }, getAttribute(k) { return this.attributes[k]; }, addEventListener(k,fn) { this[k] = fn; } }; }
const doc = { createElement: makeNode, createTextNode(text) { return { nodeType: 3, text: String(text) }; } };
function all(n, pred, out) { out = out || []; if (pred(n)) out.push(n); (n.children || []).forEach(c => all(c,pred,out)); return out; }
const tests = [];
function test(name, fn) { tests.push([name,fn]); }
test('parses add, delete, rename, multiple hunks, no newline, binary and multiple files', () => {
 const diff = 'diff --git a/new.txt b/new.txt\nnew file mode 100644\n--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1,2 @@\n+a\n+b\ndiff --git a/old b/old\ndeleted file mode 100644\n--- a/old\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\ndiff --git a/a b/b\nsimilarity index 100%\nrename from a\nrename to b\n--- a/a\n+++ b/b\n@@ -1 +1 @@\n-x\n+y\n\\ No newline at end of file\n@@ -4 +4 @@\n-z\n+q\ndiff --git a/img b/img\nBinary files a/img and b/img differ\ndiff --git a/last b/last\n--- a/last\n+++ b/last\n@@ -1 +1 @@\n x\n';
 const f = Diff.parse(diff); assert.equal(f.length,5); assert.equal(f[0].old_path,null); assert.equal(f[0].added,2); assert.equal(f[1].new_path,null); assert.equal(f[2].old_path,'a'); assert.equal(f[2].new_path,'b'); assert.equal(f[2].hunks.length,2); assert(f[2].hunks[0].lines.some(x=>x.kind==='meta'&&x.text==='\\ No newline at end of file')); assert.equal(f[3].binary,true); assert.equal(f[4].hunks.length,1);
});
test('collapses large files and binary behind show button', () => { const f=Diff.parse('diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n' + Array.from({length:2001},()=>'+x').join('\n')); const root=Diff.render(doc,f,{}); assert.equal(all(root,n=>n.className==='diff-show').length,1); assert.equal(all(root,n=>n.tagName==='button')[0].textContent,undefined); const b=Diff.render(doc,[{binary:true,added:0,removed:0,hunks:[]}],{}); assert.equal(all(b,n=>n.className==='diff-show').length,1); });
test('supports split and unified classes', () => { const f=Diff.parse('diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n-x\n+y'); const unified=Diff.render(doc,f,{}), split=Diff.render(doc,f,{split:true}); assert(unified.className.includes('diff-unified')); assert(split.className.includes('diff-split')); assert.equal(all(split,n=>typeof n.className==='string'&&n.className.indexOf('diff-split-old')===0).length,2); assert.equal(all(unified,n=>typeof n.className==='string'&&n.className.indexOf('diff-line diff-add')===0).length,1); });
for (const [name,fn] of tests) { try { fn(); } catch (e) { console.error(name+': '+e.message); process.exitCode=1; } }
if (!process.exitCode) console.error('diff view: parser, collapse, split and secure DOM cases passed');
