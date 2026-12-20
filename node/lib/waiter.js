'use strict';
// The completion thread (see lib/native.js): waits in tamamo_call_wait for the results of
// tamamo_call_start / tamamo_stream_read_start, decodes and frees them, and posts them to
// the main thread in batches. While no call is outstanding it sleeps on the shared counter
// instead of in the native wait, so the process can exit without waiting for a timeout.

const { parentPort, workerData } = require('node:worker_threads');
const { bind, decodeFramed } = require('./native');

const CAPACITY = 64;
const fns = bind(workerData.file);
const shared = workerData.shared;
const tokens = new BigUint64Array(CAPACITY);
const outs = new BigUint64Array(CAPACITY);

for (;;) {
  if (Atomics.load(shared, 0) <= 0) {
    Atomics.wait(shared, 0, 0, 1000);
    continue;
  }
  const n = fns.tamamo_call_wait(tokens, outs, CAPACITY, 1000);
  if (n <= 0) continue;
  const batch = [];
  const transfer = [];
  for (let i = 0; i < n; i++) {
    const [result, body] = decodeFramed(fns, outs[i]);
    batch.push([tokens[i], result, body]);
    if (body && body.byteLength) transfer.push(body.buffer);
  }
  Atomics.sub(shared, 0, n);
  parentPort.postMessage(batch, transfer);
}
