'use strict';
// The native library (native/, a Go c-shared library) through koffi, with the JSON ABI
// that tamamo/__init__.py uses.
//
// Nothing here blocks the event loop:
// * calls that return at once (tamamo_call_start, tamamo_stream_read_start, tamamo_cancel,
//   tamamo_close, tamamo_free, tamamo_ca_add, ...) run on the main thread;
// * request results come from the native completion queue (native/async.go): one worker
//   thread (lib/waiter.js) sits in tamamo_call_wait for the whole process and posts each
//   framed result to the main thread, which settles the request's promise by its token.
//   Requests run on goroutines, so their number is not tied to any thread pool;
// * calls that block until the network moves (tamamo_upload_write, tamamo_ws_connect,
//   tamamo_ws_read, tamamo_ws_write) go to lib/threads.js, worker threads of this package;
//   tamamo_stream_close, which waits for an aborted read, goes to a lane of its own there.
//
// Process lifetime:
// * the library is pinned when it is first loaded (pin()): it stays mapped until the process
//   ends. Every thread of this package loads it through koffi, and koffi unloads it when the
//   thread's isolate goes away; unloading a Go c-shared library while its runtime runs
//   crashes the process;
// * at process exit (process.exit(), an uncaught exception, the end of the event loop) the
//   'exit' hook ends the native calls that could hold a thread forever: it closes the live
//   uploads and WebSockets and cancels the requests in flight (see track()), so that the
//   threads blocked in them return and Node can stop them.

const fs = require('node:fs');
const path = require('node:path');
const { Worker } = require('node:worker_threads');
const { TLSClientError, RequestError } = require('./errors');

const FILE_NAMES = { win32: 'tamamo.dll', darwin: 'tamamo.dylib' };

/** The file name of the library on this platform (the Python package's names). */
function libraryFileName(platform = process.platform) {
  return FILE_NAMES[platform] || 'tamamo.so';
}

/**
 * The paths searched for the library, in order: TAMAMO_LIBRARY, the copy shipped in the
 * package (node/lib/<platform>-<arch>/), then the Python package of a repository checkout
 * (tamamo/ next to node/).
 */
function libraryCandidates(env = process.env, platform = process.platform, arch = process.arch) {
  const name = libraryFileName(platform);
  const out = [];
  if (env.TAMAMO_LIBRARY) out.push({ source: 'TAMAMO_LIBRARY', path: path.resolve(env.TAMAMO_LIBRARY) });
  out.push({ source: 'package', path: path.join(__dirname, `${platform}-${arch}`, name) });
  out.push({ source: 'checkout', path: path.resolve(__dirname, '..', '..', 'tamamo', name) });
  return out;
}

/** The first candidate that is a file; a TLSClientError lists the paths tried. */
function findLibrary(env = process.env, platform = process.platform, arch = process.arch) {
  const candidates = libraryCandidates(env, platform, arch);
  if (env.TAMAMO_LIBRARY) {
    // an explicit path is used or reported, never skipped for another copy
    const first = candidates[0];
    if (isFile(first.path)) return first.path;
    throw new TLSClientError(`native library not found: TAMAMO_LIBRARY=${env.TAMAMO_LIBRARY} (${first.path}) is not a file`);
  }
  for (const candidate of candidates) if (isFile(candidate.path)) return candidate.path;
  const tried = candidates.map((c) => `  ${c.path} (${c.source})`).join('\n');
  throw new TLSClientError(`native library ${libraryFileName(platform)} not found; tried:\n${tried}\n`
    + 'set TAMAMO_LIBRARY to its path, or build native/ (scripts/build-native.ps1 or scripts/build-native.sh)');
}

function isFile(file) {
  try { return fs.statSync(file).isFile(); } catch { return false; }
}

// the C declarations of the exports this package calls (native/*.go //export).
// tamamo_call_wait fills outs with pointers (Go *unsafe.Pointer): uint64_t holds them on the
// 64-bit platforms this package runs on (checkArch; package.json "cpu").
const DECLARATIONS = {
  tamamo_call_start: 'void tamamo_call_start(const char *input, const uint8_t *body, int64_t bodyLen, uint64_t token)',
  tamamo_stream_read_start: 'void tamamo_stream_read_start(const char *streamId, int size, uint64_t token)',
  tamamo_call_wait: 'int tamamo_call_wait(uint64_t *tokens, uint64_t *outs, int capacity, int timeoutMs)',
  tamamo_stream_close: 'void tamamo_stream_close(const char *streamId)',
  tamamo_upload_open: 'void tamamo_upload_open(const char *uploadId)',
  tamamo_upload_write: 'int tamamo_upload_write(const char *uploadId, const uint8_t *data, int64_t n)',
  tamamo_upload_close: 'void tamamo_upload_close(const char *uploadId, const char *errMsg)',
  tamamo_upload_release: 'void tamamo_upload_release(const char *uploadId)',
  tamamo_ws_connect: 'void *tamamo_ws_connect(const char *input)',
  tamamo_ws_read: 'void *tamamo_ws_read(const char *wsId, uint8_t *buf, int size, int timeoutMs)',
  tamamo_ws_write: 'void *tamamo_ws_write(const char *wsId, const uint8_t *buf, int n, int timeoutMs)',
  tamamo_ws_close: 'void tamamo_ws_close(const char *wsId)',
  tamamo_cancel: 'int tamamo_cancel(const char *requestId)',
  tamamo_close: 'void tamamo_close(const char *session)',
  tamamo_free: 'void tamamo_free(void *p)',
  tamamo_ca_add: 'void *tamamo_ca_add(const uint8_t *pem, int n)',
  tamamo_cert_add: 'void *tamamo_cert_add(const uint8_t *cert, int certLen, const uint8_t *key, int keyLen)',
  tamamo_host: 'void *tamamo_host(const char *input)',
  tamamo_debug_stats: 'void *tamamo_debug_stats()',
};
const REQUIRED = ['tamamo_call_start', 'tamamo_call_wait', 'tamamo_stream_read_start', 'tamamo_free'];

/** Throws on a platform whose pointers are not 64 bits wide (see DECLARATIONS). */
function checkArch(arch = process.arch) {
  if (!['x64', 'arm64'].includes(arch)) {
    throw new TLSClientError(`tamamo supports 64-bit platforms only (x64, arm64); this is ${arch}`);
  }
}

/**
 * Keeps the library at file loaded until the process ends; true once it is. Windows:
 * LoadLibraryW (a reference never released) and GetModuleHandleExW with
 * GET_MODULE_HANDLE_EX_FLAG_PIN; elsewhere dlopen with RTLD_NODELETE. The same path that
 * koffi.load opens, so the same module. Best effort: false when the system call is not
 * available.
 */
function pin(file, platform = process.platform) {
  const koffi = require('koffi');
  try {
    if (platform === 'win32') {
      const kernel32 = koffi.load('kernel32.dll');
      const LoadLibraryW = kernel32.func('void *__stdcall LoadLibraryW(const char16_t *name)');
      const GetModuleHandleExW = kernel32.func(
        'int __stdcall GetModuleHandleExW(uint32_t flags, const char16_t *name, _Out_ void **module)');
      if (!LoadLibraryW(file)) return false;
      const GET_MODULE_HANDLE_EX_FLAG_PIN = 0x1;
      return GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN, file, [null]) !== 0;
    }
    const darwin = platform === 'darwin';
    const RTLD_NOW = 0x2;
    const RTLD_NODELETE = darwin ? 0x80 : 0x1000;
    const names = darwin ? ['/usr/lib/libSystem.B.dylib'] : ['libdl.so.2', 'libc.so.6', null];
    for (const name of names) {
      let dlopen;
      try { dlopen = koffi.load(name).func('void *dlopen(const char *file, int mode)'); } catch { continue; }
      return Boolean(dlopen(file, RTLD_NOW | RTLD_NODELETE));
    }
    return false;
  } catch {
    return false;
  }
}

/** koffi functions of the library at file (also used by the worker threads). */
function bind(file) {
  const koffi = require('koffi');
  const lib = koffi.load(file);
  const fns = {};
  for (const [name, decl] of Object.entries(DECLARATIONS)) {
    try { fns[name] = lib.func(decl); } catch (error) {
      if (REQUIRED.includes(name)) {
        throw new TLSClientError(`the native library ${file} is older than this package (it has no ${name}); rebuild native/`,
          { cause: error });
      }
    }
  }
  return fns;
}

/** JSON of a C string the library returned; frees it. */
function decodeString(fns, pointer) {
  if (!pointer) throw new RequestError('native client returned a null response');
  const koffi = require('koffi');
  try { return JSON.parse(koffi.decode(pointer, 'char', -1)); } finally { fns.tamamo_free(pointer); }
}

/**
 * A framed native result (native/call.go framedOut): 8 bytes of little-endian JSON size,
 * the JSON, then bodyLen raw bytes. Returns [result, body Uint8Array | null]; frees it.
 */
function decodeFramed(fns, pointer) {
  if (!pointer) return [{ status: 0, body: 'native client returned a null response' }, null];
  const koffi = require('koffi');
  try {
    const size = Number(new DataView(koffi.view(pointer, 8)).getBigUint64(0, true));
    const head = new Uint8Array(koffi.view(pointer, 8 + size));
    const result = JSON.parse(Buffer.from(head.buffer, head.byteOffset + 8, size).toString('utf8'));
    let body = null;
    if (typeof result.bodyLen === 'number') {
      const end = 8 + size + result.bodyLen;
      body = new Uint8Array(result.bodyLen);
      if (result.bodyLen) body.set(new Uint8Array(koffi.view(pointer, end)).subarray(8 + size));
    }
    return [result, body];
  } finally { fns.tamamo_free(pointer); }
}

let state = null;

/** The loaded library: { file, fns } (loaded on first use). */
function native() {
  if (state) return state;
  checkArch();
  const file = findLibrary();
  // before koffi loads it: no thread's koffi.load is then the last reference
  const pinned = pin(file);
  let fns;
  try { fns = bind(file); } catch (error) {
    if (error instanceof TLSClientError) throw error;
    throw new TLSClientError(`cannot load the native library ${file}: ${error.message}`, { cause: error });
  }
  state = { file, fns, completions: null, pinned };
  process.on('exit', atExit);
  return state;
}

// ---- process exit ----

// what may hold a thread or a call forever: id -> kind; added by track(), removed by untrack()
const live = { upload: new Set(), ws: new Set(), request: new Set() };

/** Registers a native upload, WebSocket or request that the exit hook must end. */
function track(kind, id) { live[kind].add(id); }

function untrack(kind, id) { live[kind].delete(id); }

/**
 * The 'exit' hook (synchronous, on the thread that loaded the library): ends the uploads,
 * WebSockets and requests still live, so that a thread blocked in tamamo_upload_write or
 * tamamo_ws_write returns and Node can stop it instead of waiting for it forever.
 */
function atExit() {
  if (!state) return;
  const { fns } = state;
  for (const id of live.upload) { try { fns.tamamo_upload_close(id, 'process exiting'); } catch { /* ending anyway */ } }
  for (const id of live.ws) { try { if (fns.tamamo_ws_close) fns.tamamo_ws_close(id); } catch { /* ending anyway */ } }
  for (const id of live.request) { try { if (fns.tamamo_cancel) fns.tamamo_cancel(id); } catch { /* ending anyway */ } }
  live.upload.clear();
  live.ws.clear();
  live.request.clear();
}

/** JSON result of a call that returns a C string (tamamo_ca_add, tamamo_host, ...). */
function callJson(name, ...args) {
  const { fns } = native();
  if (!fns[name]) throw new TLSClientError(`the native library ${native().file} is older than this package (it has no ${name}); rebuild native/`);
  return decodeString(fns, fns[name](...args));
}

// ---- completion queue ----

class Completions {
  constructor(file) {
    // [0]: calls started and not yet handed out (the worker waits on it while 0)
    this.shared = new Int32Array(new SharedArrayBuffer(4));
    this.waiting = new Map(); // token -> resolve
    this.nextToken = 1n;
    this.worker = new Worker(path.join(__dirname, 'waiter.js'), { workerData: { file, shared: this.shared } });
    this.worker.unref();
    this.worker.on('message', (batch) => this.dispatch(batch));
    this.worker.on('error', (error) => this.fail(error));
    this.worker.on('exit', (code) => this.fail(new TLSClientError(`native completion thread exited (${code})`)));
    this.failed = null;
  }

  /** Starts a native async call (start(token)) and resolves with [result, body]. */
  run(start) {
    if (this.failed) return Promise.reject(this.failed);
    const token = this.nextToken++;
    return new Promise((resolve) => {
      this.waiting.set(token, resolve);
      if (this.waiting.size === 1) this.worker.ref();
      if (Atomics.add(this.shared, 0, 1) === 0) Atomics.notify(this.shared, 0);
      try { start(token); } catch (error) {
        this.waiting.delete(token);
        Atomics.sub(this.shared, 0, 1);
        if (this.waiting.size === 0) this.worker.unref();
        throw error;
      }
    });
  }

  dispatch(batch) {
    for (const [token, result, body] of batch) {
      const resolve = this.waiting.get(token);
      if (!resolve) continue;
      this.waiting.delete(token);
      resolve([result, body]);
    }
    if (this.waiting.size === 0) this.worker.unref();
  }

  fail(error) {
    if (this.failed) return;
    this.failed = error instanceof TLSClientError ? error : new TLSClientError(String(error && error.message), { cause: error });
    for (const resolve of this.waiting.values()) {
      resolve([{ status: 0, errorKind: 'request', body: this.failed.message }, null]);
    }
    this.waiting.clear();
  }
}

function completions() {
  const lib = native();
  if (!lib.completions) lib.completions = new Completions(lib.file);
  return lib.completions;
}

/** tamamo_call_start: resolves with [result, body Uint8Array | null]. */
function callAsync(payloadText, body) {
  const { fns } = native();
  const bytes = body && body.length ? body : null;
  // the input string and body are copied by tamamo_call_start before it returns
  return completions().run((token) => fns.tamamo_call_start(payloadText, bytes, bytes ? bytes.length : 0, token));
}

/** tamamo_stream_read_start: resolves with [result, body Uint8Array | null]. */
function streamReadAsync(streamId, size) {
  const { fns } = native();
  return completions().run((token) => fns.tamamo_stream_read_start(streamId, size, token));
}

function fn(name) {
  const { fns } = native();
  if (!fns[name]) throw new TLSClientError(`the native library ${native().file} is older than this package (it has no ${name}); rebuild native/`);
  return fns[name];
}

module.exports = {
  libraryFileName, libraryCandidates, findLibrary, checkArch, pin, bind, decodeString, decodeFramed, native,
  callJson, callAsync, streamReadAsync, fn, track, untrack, atExit,
  cancel: (id) => fn('tamamo_cancel')(id) === 1,
  closeSession: (id) => fn('tamamo_close')(id),
  closeStream: (id) => fn('tamamo_stream_close')(id),
  uploadOpen: (id) => fn('tamamo_upload_open')(id),
  uploadClose: (id, message = null) => fn('tamamo_upload_close')(id, message),
  uploadRelease: (id) => fn('tamamo_upload_release')(id),
  wsClose: (id) => fn('tamamo_ws_close')(id),
  debugStats: () => callJson('tamamo_debug_stats'),
  host: (name) => {
    const result = callJson('tamamo_host', JSON.stringify(String(name)));
    if (!('host' in result)) throw new TLSClientError(`native library: ${result.error || result.body}`);
    return String(result.host);
  },
};
