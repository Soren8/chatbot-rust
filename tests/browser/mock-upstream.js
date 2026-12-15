'use strict';

// Deterministic OpenAI-compatible upstream for the browser suite. The chatbot
// server reaches it through .config.yml base URLs (llms, tts, stt); tests
// inspect what reached it through GET /__requests.
//
// Replies are chosen from the last user message:
//   "[slow]"       streams one chunk every 250 ms for ~30 s (Stop tests)
//   "[fail-once:K]" answers HTTP 500 the first time K is seen, then normally
//   "[code]"       replies with a fenced code block
//   otherwise      "Echo: <message>. Second sentence here."

const http = require('http');

const SAMPLE_RATE = 24000;
const CLIP_SECONDS = 3;

function lastUserText(body) {
  const messages = Array.isArray(body && body.messages) ? body.messages : [];
  for (let i = messages.length - 1; i >= 0; i--) {
    const m = messages[i];
    if (m && m.role === 'user') {
      if (typeof m.content === 'string') return m.content;
      if (Array.isArray(m.content)) {
        return m.content.filter((p) => p && p.type === 'text').map((p) => p.text).join(' ');
      }
    }
  }
  return '';
}

function sseChunk(res, content) {
  res.write('data: ' + JSON.stringify({ choices: [{ delta: { content } }] }) + '\n\n');
}

function readBody(req) {
  return new Promise((resolve) => {
    const parts = [];
    req.on('data', (c) => parts.push(c));
    req.on('end', () => resolve(Buffer.concat(parts)));
  });
}

function startMockUpstream(port = 0) {
  const requests = [];
  const failedOnce = new Set();

  const server = http.createServer(async (req, res) => {
    const raw = await readBody(req);
    const url = req.url.split('?')[0];

    if (url === '/__requests') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(requests));
      return;
    }
    if (url === '/__reset' && req.method === 'POST') {
      requests.length = 0;
      failedOnce.clear();
      res.writeHead(204);
      res.end();
      return;
    }

    let json = null;
    if ((req.headers['content-type'] || '').includes('application/json')) {
      try { json = JSON.parse(raw.toString('utf8')); } catch (e) { json = null; }
    }
    requests.push({ method: req.method, path: url, body: json, bytes: raw.length, at: Date.now() });

    if (req.method === 'POST' && url.endsWith('/chat/completions')) {
      const text = lastUserText(json);
      const failKey = /\[fail-once:([^\]]+)\]/.exec(text);
      if (failKey && !failedOnce.has(failKey[1])) {
        failedOnce.add(failKey[1]);
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'mock upstream failure' } }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
      if (text.includes('[slow]')) {
        let n = 0;
        const timer = setInterval(() => {
          if (res.destroyed || n >= 120) {
            clearInterval(timer);
            if (!res.destroyed) { res.write('data: [DONE]\n\n'); res.end(); }
            return;
          }
          sseChunk(res, 'tick' + n + ' ');
          n++;
        }, 250);
        res.on('close', () => clearInterval(timer));
        return;
      }
      const reply = text.includes('[code]')
        ? 'Here is code.\n\n```js\nconst answer = 42;\n```\n'
        : 'Echo: ' + text.replace(/\s+/g, ' ').trim() + '. Second sentence here.';
      for (const piece of reply.match(/[\s\S]{1,12}/g) || []) sseChunk(res, piece);
      res.write('data: [DONE]\n\n');
      res.end();
      return;
    }

    if (req.method === 'POST' && url.endsWith('/audio/speech')) {
      // Raw mono s16le PCM: a quiet 440 Hz tone so playback has real duration.
      const samples = SAMPLE_RATE * CLIP_SECONDS;
      const pcm = Buffer.alloc(samples * 2);
      for (let i = 0; i < samples; i++) {
        pcm.writeInt16LE(Math.round(Math.sin((2 * Math.PI * 440 * i) / SAMPLE_RATE) * 800), i * 2);
      }
      res.writeHead(200, { 'Content-Type': 'audio/pcm', 'X-Sample-Rate': String(SAMPLE_RATE) });
      res.end(pcm);
      return;
    }

    if (req.method === 'POST' && url.endsWith('/audio/transcriptions')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ text: 'mock transcript' }));
      return;
    }

    if (url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"status":"ok"}');
      return;
    }

    res.writeHead(404);
    res.end();
  });

  return new Promise((resolve) => {
    server.listen(port, '127.0.0.1', () => {
      resolve({ server, port: server.address().port, close: () => new Promise((r) => server.close(r)) });
    });
  });
}

module.exports = { startMockUpstream };

if (require.main === module) {
  startMockUpstream(Number(process.env.MOCK_UPSTREAM_PORT || 0)).then(({ port }) => {
    console.log('mock upstream listening on http://127.0.0.1:' + port);
  });
}
