'use strict';
// Unit behavior for the shared explicit per-message playback source
// (static/playback-source.js): exact text projection and the per-message
// progress matrix, on the real unit with the real voice-text sanitizer and
// the real conversation request tracker. No DOM, no chat.
const assert = require('node:assert/strict');

const sourcePath = process.argv[2];
const voiceTextPath = process.argv[3];
const conversationStatePath = process.argv[4];
assert(
  sourcePath && voiceTextPath && conversationStatePath,
  'usage: node playback_source_unit_test.js <static/playback-source.js> <static/voice-text.js> <static/conversation-state.js>'
);
const playbackSource = require(sourcePath);
const voiceText = require(voiceTextPath);
const conversationState = require(conversationStatePath);

function project(original, fallback) {
  return playbackSource.projectSpeakableText(original, fallback, voiceText.sanitizeForTTS);
}

function checkProjection() {
  assert.equal(
    project('<think>reasoning here</think>Visible answer here.', ''),
    'Visible answer here.',
    'think block strips from the preferred original'
  );
  assert.equal(
    project('', 'Fallback visible here.'),
    'Fallback visible here.',
    'empty original falls back to visible text'
  );
  assert.equal(project('Thinking...', ''), '', 'Thinking... placeholder stays silent');
  assert.equal(project('', 'Thinking...'), '', 'visible placeholder stays silent');
  assert.equal(project('[Error] boom', ''), '', '[Error] text stays silent');
  assert.equal(project('Error: boom', ''), '', 'Error: text stays silent');
  assert.equal(
    project('Answer here.', 'Ignored fallback.'),
    'Answer here.',
    'preferred original wins over the fallback'
  );
  assert.equal(
    project('Answer here.', ''),
    'Answer here.',
    'stop suffix is not filtered by projection (the original simply never carries it)'
  );
  assert.equal(
    project('It costs approx. 50 bucks.', ''),
    'It costs approximately 50 bucks.',
    'projection sanitizes through the shared voice-text normalizer'
  );
}

function liveSource() {
  const chatRequests = conversationState.createChatRequestTracker();
  const seq = chatRequests.begin();
  const source = playbackSource.createMessageSource({
    sanitize: voiceText.sanitizeForTTS,
    isTrackerGenerating: () => chatRequests.isGenerating(),
    isTrackerLive: (s) => chatRequests.isLive(s),
    boundSeq: seq,
  });
  return { chatRequests, seq, source };
}

function checkProgress() {
  // Live-bound source reports generating while its request runs.
  {
    const { source } = liveSource();
    source.publish({ original: 'Hello world.', fallbackVisible: '' });
    assert.equal(source.isGenerating(), true, 'streaming message reports generating');
    assert.equal(source.getText(), 'Hello world.', 'live text projects');
  }
  // Explicit finish ends progress even while the tracker still runs.
  {
    const { source } = liveSource();
    source.publish({ original: 'Hello world.', fallbackVisible: '' });
    source.finish();
    assert.equal(source.isGenerating(), false, 'finished source stops progress');
    assert.equal(source.getText(), 'Hello world.', 'finished text still projects for draining');
  }
  // Settled tracker ends progress without an explicit finish.
  {
    const { chatRequests, seq, source } = liveSource();
    source.publish({ original: 'Hello world.', fallbackVisible: '' });
    chatRequests.finish(seq);
    assert.equal(source.isGenerating(), false, 'settled tracker stops progress');
  }
  // Historical message (never bound) never stalls on generation elsewhere.
  {
    const { source } = liveSource();
    const historical = playbackSource.createMessageSource({
      sanitize: voiceText.sanitizeForTTS,
      isTrackerGenerating: () => true,
      isTrackerLive: () => true,
      boundSeq: null,
    });
    historical.publish({ original: 'Older answer here.', fallbackVisible: '' });
    historical.finish();
    assert.equal(historical.isGenerating(), false, 'settled history stays idle while the tracker runs');
    assert.equal(historical.getText(), 'Older answer here.', 'historical text still projects');
    assert.equal(source.isGenerating(), true, 'live source unaffected by the settled one');
  }
  // Superseded sequence never reports generating.
  {
    const { chatRequests, source } = liveSource();
    source.publish({ original: 'Hello world.', fallbackVisible: '' });
    chatRequests.abortQuietly();
    assert.equal(source.isGenerating(), false, 'stale sequence stops progress');
  }
  // Regeneration restarts atomically: one notify carries the new sequence,
  // cleared text, and cleared finished flag.
  {
    const { chatRequests, seq, source } = liveSource();
    source.publish({ original: 'Old partial.', fallbackVisible: '' });
    const next = chatRequests.begin();
    assert.equal(next !== seq, true, 'precondition: replacement bumps the sequence');
    const seen = [];
    const disconnect = source.subscribe(() => { seen.push([source.getText(), source.isGenerating()]); });
    source.retarget(next, { original: '', fallbackVisible: '' });
    disconnect();
    assert.deepEqual(seen, [['', true]], 'retarget notifies exactly once, after text and sequence are replaced');
    assert.equal(source.isGenerating(), true, 'migrated source follows the replacement request');
    assert.equal(source.getText(), '', 'reset text projects empty while streaming');
  }
  // Retarget also clears a previous terminal flag: regenerating settled
  // history restarts progress on the replacement sequence.
  {
    const { chatRequests, source } = liveSource();
    source.publish({ original: 'Old answer.', fallbackVisible: '' });
    source.finish();
    const next = chatRequests.begin();
    source.retarget(next, { original: '', fallbackVisible: '' });
    assert.equal(source.isGenerating(), true, 'retarget reopens progress after finish');
    assert.equal(source.getText(), '', 'retarget clears stale text');
  }
}

function checkSubscribe() {
  const { source } = liveSource();
  let calls = 0;
  const disconnect = source.subscribe(() => { calls++; });
  assert(disconnect, 'subscribe returns a disconnect function');
  source.publish({ original: 'One.' });
  assert.equal(calls, 1, 'text publishes notify subscribers');
  source.finish();
  assert.equal(calls, 2, 'finish notifies subscribers');
  disconnect();
  source.publish({ original: 'Two.' });
  assert.equal(calls, 2, 'disconnect stops notifications');
  assert.equal(source.getText(), 'Two.', 'text still updates after disconnect');
}

function makeRegistry() {
  const chatRequests = conversationState.createChatRequestTracker();
  let bindings = 0;
  const registry = playbackSource.createMessageSourceRegistry({
    sourceDeps: (boundSeq) => ({
      sanitize: voiceText.sanitizeForTTS,
      isTrackerGenerating: () => chatRequests.isGenerating(),
      isTrackerLive: (s) => chatRequests.isLive(s),
      boundSeq,
    }),
    captureVoiceBinding: () => ({ id: ++bindings }),
  });
  return { chatRequests, registry };
}

function checkRegistry() {
  // History seed: a finished source with known text, bound to its host.
  {
    const { registry } = makeRegistry();
    const host = {};
    const source = registry.bind(host, { original: 'Older answer.', visible: '', boundSeq: null, finished: true });
    assert.equal(registry.lookup(host), source, 'lookup returns the bound source');
    assert.equal(registry.get(host), source, 'get returns the bound source');
    assert.equal(source.getText(), 'Older answer.', 'seeded text projects');
    assert.equal(source.isGenerating(), false, 'seeded history is settled');
    assert.deepEqual(source.voiceBinding, { id: 1 }, 'bind captures the voice binding');
  }
  // Streaming: publish/finish reach the source bound to that host only.
  {
    const { chatRequests, registry } = makeRegistry();
    const host = {};
    const other = {};
    const seq = chatRequests.begin();
    const source = registry.bind(host, { original: '', visible: '', boundSeq: seq });
    const otherSource = registry.bind(other, { original: 'Other.', visible: '', boundSeq: null, finished: true });
    assert.equal(source.isGenerating(), true, 'live stream source follows its request');
    registry.publish(host, 'Hello there.', 'ignored');
    assert.equal(source.getText(), 'Hello there.', 'publish reaches the bound source');
    assert.equal(otherSource.getText(), 'Other.', 'publish leaves other hosts alone');
    assert.equal(registry.finish(host), source, 'finish returns the settled source');
    assert.equal(source.isGenerating(), false, 'finish settles progress while the request still runs');
    assert.equal(chatRequests.isGenerating(), true, 'precondition: request still running');
  }
  // Rebinding a host finishes the replaced source so its queue can drain.
  {
    const { chatRequests, registry } = makeRegistry();
    const host = {};
    const first = registry.bind(host, { original: 'First.', visible: '', boundSeq: chatRequests.begin() });
    let notified = 0;
    first.subscribe(() => { notified++; });
    const second = registry.bind(host, { original: '', visible: '', boundSeq: chatRequests.begin() });
    assert.notEqual(first, second, 'rebinding creates a new source');
    assert.equal(first.isGenerating(), false, 'the replaced source is finished');
    assert.equal(notified, 1, 'the replaced source notifies its queue');
    assert.equal(registry.lookup(host), second, 'the host now resolves to the new source');
  }
  // Regeneration retargets the bound source in place and refreshes the binding.
  {
    const { chatRequests, registry } = makeRegistry();
    const host = {};
    const source = registry.bind(host, { original: 'Old answer.', visible: '', boundSeq: null, finished: true });
    const seq = chatRequests.begin();
    assert.equal(registry.retarget(host, seq), source, 'retarget keeps the source the queue subscribed to');
    assert.equal(source.getText(), '', 'retarget clears the old answer');
    assert.equal(source.isGenerating(), true, 'retarget follows the replacement request');
    assert.deepEqual(source.voiceBinding, { id: 2 }, 'retarget captures a fresh voice binding');
  }
  // Retargeting an unbound host binds a fresh live source.
  {
    const { chatRequests, registry } = makeRegistry();
    const host = {};
    const seq = chatRequests.begin();
    const source = registry.retarget(host, seq);
    assert.equal(registry.lookup(host), source, 'retarget binds an unbound host');
    assert.equal(source.isGenerating(), true, 'the new source follows the request');
  }
  // Unbound hosts: lookup is silent and settled; publish/finish do nothing.
  {
    const { chatRequests, registry } = makeRegistry();
    chatRequests.begin();
    const host = {};
    registry.publish(host, 'Dropped text.', '');
    assert.equal(registry.finish(host), null, 'finish on an unbound host returns nothing');
    assert.equal(registry.get(host), null, 'publish/finish never bind a host');
    const silent = registry.lookup(host);
    assert.equal(silent.getText(), '', 'unbound lookup is silent');
    assert.equal(silent.isGenerating(), false, 'unbound lookup never waits on generation elsewhere');
    assert.notEqual(registry.lookup(host), silent, 'unbound lookups are not cached');
    assert.equal(registry.lookup(null).isGenerating(), false, 'a missing host resolves silent');
  }
}

const groups = { projection: checkProjection, progress: checkProgress, subscribe: checkSubscribe, registry: checkRegistry };
const group = groups[process.argv[5]];
assert(group, 'usage: ... <projection|progress|subscribe|registry>');
try {
  group();
  console.log('playback source unit: ' + process.argv[5] + ' ok');
} catch (error) {
  console.error(error);
  process.exitCode = 1;
}
