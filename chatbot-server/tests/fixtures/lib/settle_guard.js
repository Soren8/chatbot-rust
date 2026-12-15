'use strict';
// Fails a fixture process that exits without calling the returned `done()`
// (a never-settling await drains the event loop with exit code 0) or that
// hits an unhandled rejection or uncaught exception.
module.exports = function guard(name) {
  let completed = false;
  process.on('unhandledRejection', (reason) => {
    console.error('settle_guard: ' + name + ' unhandled rejection: ' + (reason && reason.stack ? reason.stack : String(reason)));
    process.exitCode = 1;
  });
  process.on('uncaughtException', (error) => {
    console.error('settle_guard: ' + name + ' uncaught exception: ' + (error && error.stack ? error.stack : String(error)));
    process.exit(1);
  });
  process.on('exit', () => {
    if (!completed) {
      console.error('settle_guard: ' + name + ' did not run to completion');
      process.exitCode = 1;
    }
  });
  return function done() { completed = true; };
};
