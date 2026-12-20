'use strict';
// A worker thread that makes blocking native calls for the main thread (lib/threads.js):
// tamamo_upload_write, tamamo_ws_connect/write (the shared pool), tamamo_ws_read (a
// WebSocket's own thread) and tamamo_stream_close (the quick lane). tamamo_close and
// tamamo_ws_close return at once and run on the main thread (lib/native.js).
// One call at a time; each message is { id, op, name, args } and gets { id, value } or
// { id, error } back.

const { parentPort, workerData } = require('node:worker_threads');
const { bind, decodeString } = require('./native');

const fns = bind(workerData.file);
let readBuffer = null; // reused by every tamamo_ws_read of this thread

function run(op, name, args) {
  switch (op) {
    case 'json': return decodeString(fns, fns[name](...args));
    case 'int': return fns[name](...args);
    case 'void': fns[name](...args); return null;
    case 'wsRead': {
      const [wsId, size, timeoutMs] = args;
      if (!readBuffer || readBuffer.length < size) readBuffer = Buffer.alloc(size);
      const result = decodeString(fns, fns.tamamo_ws_read(wsId, readBuffer, size, timeoutMs));
      const n = typeof result.n === 'number' ? result.n : 0;
      return { result, data: n ? Uint8Array.prototype.slice.call(readBuffer, 0, n) : null };
    }
    default: throw new Error(`unknown operation ${op}`);
  }
}

parentPort.on('message', ({ id, op, name, args }) => {
  let reply;
  try {
    reply = { id, value: run(op, name, args) };
  } catch (error) {
    reply = { id, error: String((error && error.message) || error) };
  }
  const transfer = reply.value && reply.value.data ? [reply.value.data.buffer] : [];
  parentPort.postMessage(reply, transfer);
});
