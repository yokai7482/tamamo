'use strict';
// Worker threads for the native calls that block (lib/caller.js). Requests and response
// bodies never come here: they run as native async calls (lib/native.js, lib/waiter.js).
// What does: the chunks of a streamed upload (tamamo_upload_write returns once the request
// has read them), WebSocket I/O, and closing streams. A blocked call holds a thread of its
// own, so it cannot starve libuv's small thread pool (file system, DNS, crypto) or the
// other calls. The shared pool grows to MAX_THREADS; idle threads exit after IDLE_MS.
// Calls that return within milliseconds (tamamo_stream_close: it aborts the read in
// progress and waits for it) go to a lane of their own (runQuick, QUICK_THREADS threads),
// so that MAX_THREADS writes waiting on servers that do not read cannot hold them. Every
// thread is unref()'d while it has nothing to do, so it never keeps the process alive.

const path = require('node:path');
const { Worker } = require('node:worker_threads');
const { TLSClientError } = require('./errors');

const MAX_THREADS = 64;
const QUICK_THREADS = 4;
const IDLE_MS = 10000;
const CALLER = path.join(__dirname, 'caller.js');

class Thread {
  constructor(file) {
    this.worker = new Worker(CALLER, { workerData: { file } });
    this.worker.unref();
    this.pending = new Map(); // id -> { resolve, reject }
    this.nextId = 1;
    this.dead = null;
    this.worker.on('message', ({ id, value, error }) => {
      const entry = this.pending.get(id);
      if (!entry) return;
      this.pending.delete(id);
      if (this.pending.size === 0) this.worker.unref();
      if (error !== undefined) entry.reject(new TLSClientError(`native library: ${error}`));
      else entry.resolve(value);
    });
    const fail = (error) => {
      if (!this.dead) this.dead = error;
      for (const entry of this.pending.values()) entry.reject(this.dead);
      this.pending.clear();
    };
    this.worker.on('error', (error) => fail(new TLSClientError(`native call thread failed: ${error.message}`, { cause: error })));
    this.worker.on('exit', (code) => fail(new TLSClientError(`native call thread exited (${code})`)));
  }

  /** One call in this thread (calls run one after another). */
  call(op, name, args) {
    if (this.dead) return Promise.reject(this.dead);
    const id = this.nextId++;
    // bytes go as a copy of the view alone, transferred: the structured clone of a view
    // (a subarray of a larger Buffer, a pooled small Buffer) copies its whole ArrayBuffer
    const transfer = [];
    const sent = args.map((arg) => {
      if (!ArrayBuffer.isView(arg)) return arg;
      const copy = new Uint8Array(arg.buffer, arg.byteOffset, arg.byteLength).slice();
      transfer.push(copy.buffer);
      return copy;
    });
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      if (this.pending.size === 1) this.worker.ref();
      this.worker.postMessage({ id, op, name, args: sent }, transfer);
    });
  }

  get busy() { return this.pending.size > 0; }

  terminate() {
    this.dead = this.dead || new TLSClientError('native call thread stopped');
    return this.worker.terminate();
  }
}

class Pool {
  constructor(max = MAX_THREADS) {
    this.max = max;
    this.idle = []; // [thread, timer]
    this.count = 0;
    this.queue = [];
  }

  /** Runs op in a free thread; waits for one when MAX_THREADS are busy. */
  run(op, name, args) {
    return new Promise((resolve, reject) => {
      this.queue.push({ op, name, args, resolve, reject });
      this.pump();
    });
  }

  pump() {
    while (this.queue.length) {
      let thread = null;
      while (this.idle.length && !thread) {
        const [candidate, timer] = this.idle.pop();
        clearTimeout(timer);
        if (!candidate.dead) thread = candidate; else this.count--;
      }
      if (!thread) {
        if (this.count >= this.max) return;
        const { native } = require('./native');
        thread = new Thread(native().file);
        this.count++;
      }
      const job = this.queue.shift();
      thread.call(job.op, job.name, job.args).then(job.resolve, job.reject).finally(() => this.release(thread));
    }
  }

  release(thread) {
    if (thread.dead) { this.count--; this.pump(); return; }
    const timer = setTimeout(() => {
      const index = this.idle.findIndex(([candidate]) => candidate === thread);
      if (index >= 0) this.idle.splice(index, 1);
      this.count--;
      thread.terminate();
    }, IDLE_MS);
    timer.unref();
    this.idle.push([thread, timer]);
    this.pump();
  }
}

let pool = null;
let quick = null;

function shared() {
  if (!pool) pool = new Pool();
  return pool;
}

function quickLane() {
  if (!quick) quick = new Pool(QUICK_THREADS);
  return quick;
}

/** A thread of its own (a WebSocket's reader, which blocks until a message comes). */
function dedicated() {
  const { native } = require('./native');
  return new Thread(native().file);
}

module.exports = {
  MAX_THREADS, QUICK_THREADS, Thread, Pool, dedicated,
  run: (op, name, args) => shared().run(op, name, args),
  /** A call that never waits on the network (never on the shared pool's queue). */
  runQuick: (op, name, args) => quickLane().run(op, name, args),
};
