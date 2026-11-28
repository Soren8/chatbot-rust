'use strict';
// Sticky chat scrolling on the REAL static/chat-scroll.js over a fake
// scroll container and animation-frame queue.
// usage: node voice_mode_scroll_test.js <static dir>
const assert = require('node:assert/strict');
const path = require('node:path');

const dir = path.resolve(process.argv[2] || '');
const ChatScroll = require(path.join(dir, 'chat-scroll.js'));
assert.equal(typeof ChatScroll.createChatScroller, 'function', 'chat-scroll.js must export createChatScroller');

function rig(opts) {
  opts = opts || {};
  const frames = [];
  const container = { scrollTop: 0, clientHeight: 500, scrollHeight: 2000 };
  const state = { voiceMode: !!opts.voiceMode };
  const scroller = ChatScroll.createChatScroller({
    getContainer: () => container,
    isVoiceModeActive: () => state.voiceMode,
    requestAnimationFrame: fn => { frames.push(fn); return frames.length; },
    setTimeout: () => { throw new Error('animation frames are available'); },
  });
  function userScrollTo(top) {
    container.scrollTop = top;
    scroller.noteScroll(top);
  }
  function runFrames() {
    while (frames.length) frames.shift()();
  }
  return { scroller, container, state, userScrollTo, runFrames };
}

const cases = [
  ['scrollToBottom pins the container and re-pins after layout settles', () => {
    const r = rig();
    r.scroller.scrollToBottom();
    assert.equal(r.container.scrollTop, 2000);
    r.container.scrollHeight = 2600;
    r.runFrames();
    assert.equal(r.container.scrollTop, 2600, 'late markdown/image growth stays pinned');
  }],
  ['an upward user scroll cancels pins deferred to later frames', () => {
    const r = rig();
    r.userScrollTo(1500);
    r.scroller.scrollToBottom();
    r.userScrollTo(900);
    r.container.scrollHeight = 2600;
    r.runFrames();
    assert.equal(r.container.scrollTop, 900, 'the reader keeps their scrollback position');
  }],
  ['a downward scroll does not cancel the pending pin', () => {
    const r = rig();
    r.scroller.scrollToBottom();
    r.userScrollTo(2000);
    r.container.scrollHeight = 2400;
    r.runFrames();
    assert.equal(r.container.scrollTop, 2400);
  }],
  ['follow state is sampled from the bottom slop; voice mode allows a wider slop', () => {
    const r = rig();
    r.container.scrollTop = 1475;
    assert.equal(r.scroller.shouldStick(), true, 'within 30 px of the bottom follows');
    r.container.scrollTop = 1400;
    assert.equal(r.scroller.shouldStick(), false, 'scrolled back does not follow');
    r.state.voiceMode = true;
    assert.equal(r.scroller.shouldStick(), true, 'voice-mode WebView layout lands short; within 120 px follows');
    r.container.scrollTop = 1300;
    assert.equal(r.scroller.shouldStick(), false, 'voice mode still respects real scrollback');
  }],
  ['an upward scroll in voice mode also cancels deferred pins', () => {
    const r = rig({ voiceMode: true });
    r.userScrollTo(1500);
    r.scroller.scrollToBottom();
    r.userScrollTo(400);
    r.runFrames();
    assert.equal(r.container.scrollTop, 400);
    assert.equal(r.scroller.shouldStick(), false);
  }],
];

const failures = [];
for (const [name, fn] of cases) {
  try {
    fn();
  } catch (error) {
    failures.push(name + ': ' + (error && error.stack ? error.stack : String(error)));
  }
}
if (failures.length) {
  console.error('voice mode scroll FAILED:\n' + failures.join('\n'));
  process.exitCode = 1;
} else {
  console.error('voice mode scroll: ' + cases.length + ' cases passed');
}
