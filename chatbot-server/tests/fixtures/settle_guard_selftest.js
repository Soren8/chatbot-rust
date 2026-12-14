'use strict';
const mode = process.argv[2];
const done = require('./lib/settle_guard.js')('settle_guard_selftest ' + mode);

const modes = {
  complete: async () => { await new Promise(resolve => setImmediate(resolve)); },
  hang: () => new Promise(() => {}),
  'unhandled-rejection': async () => { Promise.reject(new Error('selftest rejection')); },
  'uncaught-exception': async () => { setImmediate(() => { throw new Error('selftest exception'); }); },
};
modes[mode]().then(done);
