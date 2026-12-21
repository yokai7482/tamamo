'use strict';
// WebSocket (RFC 6455, permessage-deflate RFC 7692) with the session's fingerprint: the
// port of tamamo/websocket.py (_connect, WebSocket, AsyncWebSocket).
//
// Session.websocket() opens the connection as the session's browser opens it: a new
// connection of the session (its proxy, ClientHello, TLS session cache, certificate pins
// and cookie jar) with ALPN http/1.1 only (Chromium, Safari, okhttp), or (Firefox) with the
// profile's ALPN, again with http/1.1 only when the server selects HTTP/2 without allowing
// WebSocket over it. A wss:// WebSocket of Chrome and Firefox goes over HTTP/2 (RFC 8441)
// when the server allows it: Chrome on an HTTP/2 connection the session has, Firefox also
// on the one it opens; the handshake is then an extended CONNECT answered with 200. The
// handshake carries the browser's headers in its order (native/websocket.go writes them);
// the frames are built and parsed here, the native side moves the bytes.
//
// Threads: tamamo_ws_connect and tamamo_ws_write run in the shared pool (lib/threads.js),
// tamamo_ws_read in a thread of the WebSocket's own (a read blocks up to a second), so a
// pending read never holds a write. A reader loop receives the messages into a queue of
// maxQueue (Python's AsyncWebSocket); its thread keeps the process alive only while
// someone waits in receive() (or close()).

const crypto = require('node:crypto');
const zlib = require('node:zlib');
const native = require('./native');
const threads = require('./threads');
const profiles = require('./profiles');
const opts = require('./options');
const body = require('./body');
const { Headers } = require('./headers');
const { CookieJar } = require('./cookies');
const { browserUrl } = require('./proxies');
const { urlsplit, urlunsplit } = require('./urlsplit');
const { parseResponse } = require('./response');
const {
  InvalidRequestError, RequestCancelled, ReadTimeout, WriteTimeout, WebSocketError, WebSocketHandshakeError,
  WebSocketClosed, errorFromResult, safeUrl,
} = require('./errors');
const {
  ProfileValue, RequestHandle, abortError, checkOptions, closeNative, LAYER_STYLES,
} = require('./session');

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const TEXT = 1; const BINARY = 2; const CLOSE = 8; const PING = 9; const PONG = 10; const CONTINUATION = 0;
const NORMAL_CLOSE = new Set([1000, 1001, 1005]); // iteration ends without an error on these
const WRITE_CHUNK = 1 << 20; // bytes per native write
const CLOSE_WAIT = 1000; // ms a close frame of the reading side waits for a send in progress
const READ_SIZE = 64 << 10;
const DIAL_LIMIT_MS = 240000;
const DEFAULT_MAX_MESSAGE = 64 << 20;
const TAIL = Buffer.from([0x00, 0x00, 0xff, 0xff]);

// the options of Session.websocket(): Python's WebSocketOptions + max_queue, and signal
const WS_OPTIONS = new Set(['headers', 'cookies', 'params', 'subprotocols', 'origin', 'compression', 'timeout', 'proxy',
  'maxMessageSize', 'maxQueue', 'signal']);

function closedError(code, reason, url) {
  const text = `WebSocket closed with code ${code}${reason ? ` (${reason})` : ''}`;
  return new WebSocketClosed(text, { kind: 'websocket_closed', stage: 'websocket', url, code, reason });
}

/** Python's repr() of a str or None, for messages. */
function pyRepr(value) {
  return value === null || value === undefined ? 'None' : `'${value}'`;
}

function plain(value) {
  return value instanceof String ? value.valueOf() : value;
}

// ---------------------------------------------------------------------------
// handshake headers, per browser family
// ---------------------------------------------------------------------------

function family(session) {
  if (session.headerStyle === 'okhttp' || session.headerStyle === 'urlconnection') return 'okhttp';
  if (session.custom !== null && session.custom !== undefined) return 'chrome';
  const identifier = session.clientIdentifier;
  if (identifier.startsWith('safari_')
      || (session.clientOs === 'ios' && (identifier.startsWith('chrome_') || identifier.startsWith('firefox_')))) {
    return 'safari'; // Chrome and Firefox on iOS are WebKit
  }
  if (identifier.startsWith('firefox_')) return 'firefox';
  return 'chrome';
}

// the request head of each family; null: the value from the session / request headers
// (left out when they have none), "" for Host and Cookie: filled natively (the URL's host;
// the jar's cookies, left out when none). See tamamo/websocket.py _TEMPLATES.
const TEMPLATES = {
  chrome: [['Host', ''], ['Connection', 'Upgrade'], ['Pragma', 'no-cache'], ['Cache-Control', 'no-cache'],
    ['User-Agent', null], ['Upgrade', 'websocket'], ['Origin', 'origin'], ['Sec-WebSocket-Version', '13'],
    ['Accept-Encoding', null], ['Accept-Language', null], ['Cookie', ''], ['Sec-WebSocket-Key', 'key'],
    ['Sec-WebSocket-Extensions', 'ext'], ['Sec-WebSocket-Protocol', 'protocols']],
  firefox: [['Host', ''], ['User-Agent', null], ['Accept', '*/*'], ['Accept-Language', null],
    ['Accept-Encoding', null], ['Sec-WebSocket-Version', '13'], ['Origin', 'origin'],
    ['Sec-WebSocket-Protocol', 'protocols'], ['Sec-WebSocket-Extensions', 'ext'],
    ['Sec-WebSocket-Key', 'key'], ['Connection', 'Upgrade'], ['Cookie', ''], ['Sec-Fetch-Dest', 'empty'],
    ['Sec-Fetch-Mode', 'websocket'], ['Sec-Fetch-Site', 'site'], ['Pragma', 'no-cache'],
    ['Cache-Control', 'no-cache'], ['Upgrade', 'websocket']],
  safari: [['Host', ''], ['Sec-WebSocket-Version', '13'], ['Upgrade', 'websocket'], ['Sec-WebSocket-Key', 'key'],
    ['Accept-Encoding', null], ['Origin', 'origin'], ['Pragma', 'no-cache'], ['Cache-Control', 'no-cache'],
    ['Sec-WebSocket-Extensions', 'ext'], ['Sec-WebSocket-Protocol', 'protocols'], ['Connection', 'Upgrade'],
    ['Cookie', ''], ['Accept-Language', null], ['User-Agent', null]],
  // the caller's headers come first (okhttp's Request.Builder), then RealWebSocket's and
  // BridgeInterceptor's
  okhttp: [['Upgrade', 'websocket'], ['Connection', 'Upgrade'], ['Sec-WebSocket-Key', 'key'],
    ['Sec-WebSocket-Version', '13'], ['Sec-WebSocket-Extensions', 'ext'], ['Host', ''],
    ['Accept-Encoding', 'gzip'], ['Cookie', ''], ['User-Agent', 'okhttp/4.12.0']],
};
// the offer of permessage-deflate
const OFFERS = {
  chrome: 'permessage-deflate; client_max_window_bits', firefox: 'permessage-deflate',
  safari: 'permessage-deflate', okhttp: 'permessage-deflate',
};

function originOf(url) {
  const parts = urlsplit(url);
  const scheme = { wss: 'https', ws: 'http' }[parts.scheme.toLowerCase()] || parts.scheme.toLowerCase();
  let host = parts.hostname || '';
  if (host.includes(':')) host = `[${host}]`;
  const defaults = { https: 443, http: 80 };
  const port = parts.port;
  const shown = port && port !== defaults[scheme] ? `:${port}` : '';
  return `${scheme}://${host}${shown}`;
}

/** Sec-Fetch-Site of the handshake: the page at origin opens url (last two labels, no PSL). */
function siteOf(origin, url) {
  if (!origin) return 'none';
  const target = originOf(url);
  if (origin === target) return 'same-origin';
  const a = urlsplit(origin);
  const b = urlsplit(target);
  if (a.scheme !== b.scheme) return 'cross-site';
  const hostA = (a.hostname || '').replace(/\.+$/, '');
  const hostB = (b.hostname || '').replace(/\.+$/, '');
  if (hostA === hostB) return 'same-site';
  if (hostA.includes(':') || /^\d+$/.test(hostA.replace(/\./g, '')) || !hostA.includes('.')) return 'cross-site';
  return hostA.split('.').slice(-2).join('.') === hostB.split('.').slice(-2).join('.') ? 'same-site' : 'cross-site';
}

const DEFAULT = Symbol('default origin');

function handshakeHeaders(session, url, headers, key, subprotocols, origin, compression) {
  const fam = family(session);
  const merged = new Headers(session._headers);
  if (headers) merged.update(headers);
  const removed = new Set();
  for (const [name, value] of merged.entries()) if (value === null || value === undefined) removed.add(name.toLowerCase());
  // the profile's default headers (as the session started with them) are not the caller's
  const defaults = new Map();
  for (const [k, v] of profiles.defaultHeaders(session.clientIdentifier, session.clientOs, session.headerStyle).entries()) {
    defaults.set(k.toLowerCase(), v);
  }
  const mine = (name, value) => value !== null && value !== undefined && !(value instanceof ProfileValue)
    && defaults.get(name.toLowerCase()) !== value;
  const own = new Map();
  for (const [name, value] of merged.entries()) if (mine(name, value)) own.set(name.toLowerCase(), value);
  if (origin === DEFAULT) origin = fam === 'okhttp' ? null : originOf(url);
  const values = {
    origin, key, ext: compression ? OFFERS[fam] : null,
    protocols: subprotocols.length ? subprotocols.join(', ') : null, site: siteOf(origin, url),
  };
  const out = [];
  const templated = new Set();
  for (const [name, value] of TEMPLATES[fam]) {
    const lower = name.toLowerCase();
    templated.add(lower);
    if (removed.has(lower)) continue;
    if (lower === 'host' || lower === 'cookie') {
      out.push([name, own.has(lower) ? String(plain(own.get(lower))) : '']); // set by the caller, else native
      continue;
    }
    if (own.has(lower) && !['sec-websocket-key', 'sec-websocket-version', 'upgrade', 'connection'].includes(lower)) {
      out.push([name, String(plain(own.get(lower)))]);
    } else if (value === null) {
      const current = merged.get(name);
      if (current !== null && current !== undefined) out.push([name, String(plain(current))]);
    } else if (Object.prototype.hasOwnProperty.call(values, value)) {
      if (values[value] !== null && values[value] !== undefined) out.push([name, String(values[value])]);
    } else {
      out.push([name, value]);
    }
  }
  // the caller's other headers (Authorization, ...): after the browser's, first in okhttp;
  // the profile's other request headers (sec-ch-ua, Accept, ...) a browser does not send here
  const extra = [];
  for (const [name, value] of merged.entries()) {
    if (mine(name, value) && !templated.has(name.toLowerCase())) extra.push([name, String(plain(value))]);
  }
  if (fam === 'okhttp' && origin) extra.unshift(['Origin', origin]);
  for (const [name, value] of [...out, ...extra]) {
    if (/[\r\n\x00]/.test(name + value)) {
      throw new InvalidRequestError(`invalid header ${pyRepr(name)}: control characters`,
        { kind: 'invalid_request', method: 'GET', url: safeUrl(url) });
    }
  }
  return fam === 'okhttp' ? [...extra, ...out] : [...out, ...extra];
}

// ---------------------------------------------------------------------------
// permessage-deflate
// ---------------------------------------------------------------------------

class Overflow extends Error {}

/** One zlib stream used chunk by chunk: run(data) writes and Z_SYNC_FLUSHes it. */
class ZStream {
  constructor(stream, limit = null) {
    this.stream = stream;
    this.limit = limit;
    this.chunks = [];
    this.size = 0;
    this.pending = null; // { resolve, reject }
    this.failed = null;
    stream.on('data', (chunk) => {
      if (!this.pending) return;
      this.size += chunk.length;
      if (this.limit !== null && this.size > this.limit) { this.fail(new Overflow()); return; }
      this.chunks.push(chunk);
    });
    stream.on('error', (error) => this.fail(error));
  }

  fail(error) {
    if (!this.failed) this.failed = error;
    if (this.pending) { const { reject } = this.pending; this.pending = null; reject(error); }
    try { this.stream.destroy(); } catch { /* already */ }
  }

  run(data) {
    if (this.failed) return Promise.reject(this.failed);
    return new Promise((resolve, reject) => {
      this.pending = { resolve, reject };
      this.chunks = [];
      this.size = 0;
      this.stream.write(data);
      this.stream.flush(zlib.constants.Z_SYNC_FLUSH, () => {
        if (!this.pending) return;
        const out = Buffer.concat(this.chunks);
        this.pending = null;
        this.chunks = [];
        resolve(out);
      });
    });
  }

  close() { try { this.stream.close(); } catch { /* already */ } }
}

/** permessage-deflate as negotiated (RFC 7692 7.1): context takeover unless a
 * *_no_context_takeover parameter says otherwise. */
class Deflate {
  constructor(params) {
    this.clientReset = Object.prototype.hasOwnProperty.call(params, 'client_no_context_takeover');
    this.serverReset = Object.prototype.hasOwnProperty.call(params, 'server_no_context_takeover');
    const bits = params.client_max_window_bits;
    // zlib's raw deflate has no 8-bit window: 9 (still within what the server allows)
    this.clientBits = bits ? Math.max(9, parseInt(bits, 10)) : 15;
    this._compress = null;
    this._decompress = null;
  }

  _newCompress() {
    return new ZStream(zlib.createDeflateRaw({ level: zlib.constants.Z_DEFAULT_COMPRESSION, windowBits: this.clientBits }));
  }

  async compress(data) {
    if (this.clientReset || !this._compress) {
      if (this._compress) this._compress.close();
      this._compress = this._newCompress();
    }
    const out = await this._compress.run(data);
    return out.length >= 4 && out.subarray(out.length - 4).equals(TAIL) ? out.subarray(0, out.length - 4) : out;
  }

  /** The inflated message; Overflow above limit bytes, a zlib error for bad data. */
  async decompress(data, limit) {
    if (this.serverReset || !this._decompress) {
      if (this._decompress) this._decompress.close();
      this._decompress = new ZStream(zlib.createInflateRaw({ windowBits: 15 }));
    }
    this._decompress.limit = limit || null;
    try {
      return await this._decompress.run(Buffer.concat([data, TAIL]));
    } catch (error) {
      this._decompress = null; // the stream failed: the connection fails with it
      throw error;
    }
  }

  close() {
    if (this._compress) this._compress.close();
    if (this._decompress) this._decompress.close();
    this._compress = null;
    this._decompress = null;
  }
}

function parseExtensions(value) {
  const out = [];
  for (const item of value.split(',')) {
    const parts = item.split(';').map((p) => p.trim()).filter(Boolean);
    if (!parts.length) continue;
    const params = {};
    for (const param of parts.slice(1)) {
      const eq = param.indexOf('=');
      const name = (eq < 0 ? param : param.slice(0, eq)).trim().toLowerCase();
      if (Object.prototype.hasOwnProperty.call(params, name)) throw new RangeError(`a parameter given twice in ${pyRepr(value)}`);
      params[name] = eq < 0 ? null : param.slice(eq + 1).trim().replace(/^"+|"+$/g, '');
    }
    out.push([parts[0].toLowerCase(), params]);
  }
  return out;
}

/** The Deflate of the server's Sec-WebSocket-Extensions, or null; RangeError for an answer
 * a browser fails the connection on. */
function negotiated(value, offered) {
  if (!value) return null;
  const extensions = parseExtensions(value);
  if (extensions.length !== 1 || extensions[0][0] !== 'permessage-deflate' || !offered) {
    throw new RangeError(`the server selected extensions that were not offered: ${pyRepr(value)}`);
  }
  const params = extensions[0][1];
  for (const [name, val] of Object.entries(params)) {
    if (name === 'server_no_context_takeover' || name === 'client_no_context_takeover') {
      if (val !== null) throw new RangeError(`invalid ${name} in ${pyRepr(value)}`);
    } else if (name === 'server_max_window_bits' || name === 'client_max_window_bits') {
      if (name === 'client_max_window_bits' && !offered.includes('client_max_window_bits')) {
        throw new RangeError(`client_max_window_bits was not offered: ${pyRepr(value)}`);
      }
      if (val === null || !/^[0-9]+$/.test(val) || !(Number(val) >= 8 && Number(val) <= 15)) {
        throw new RangeError(`invalid ${name} in ${pyRepr(value)}`);
      }
    } else {
      throw new RangeError(`unknown permessage-deflate parameter ${pyRepr(name)}`);
    }
  }
  return new Deflate(params);
}

// ---------------------------------------------------------------------------
// small async primitives
// ---------------------------------------------------------------------------

/** A lock whose acquire() can give up after timeoutMs (threading.Lock.acquire(timeout=)). */
class Lock {
  constructor() {
    this.held = false;
    this.waiters = [];
  }

  acquire(timeoutMs = null) {
    if (!this.held) { this.held = true; return Promise.resolve(true); }
    if (timeoutMs !== null && timeoutMs <= 0) return Promise.resolve(false);
    return new Promise((resolve) => {
      const waiter = { resolve, timer: null };
      if (timeoutMs !== null) {
        waiter.timer = setTimeout(() => {
          const index = this.waiters.indexOf(waiter);
          if (index >= 0) this.waiters.splice(index, 1);
          resolve(false);
        }, timeoutMs);
      }
      this.waiters.push(waiter);
    });
  }

  release() {
    const next = this.waiters.shift();
    if (!next) { this.held = false; return; }
    if (next.timer) clearTimeout(next.timer);
    next.resolve(true); // held passes to the waiter
  }

  async with(fn) {
    await this.acquire();
    try { return await fn(); } finally { this.release(); }
  }
}

/** A growable byte buffer (Python's bytearray with del buf[:n]). */
class ByteBuffer {
  constructor() {
    this.buf = Buffer.alloc(0);
    this.start = 0;
    this.end = 0;
  }

  get length() { return this.end - this.start; }

  at(i) { return this.buf[this.start + i]; }

  view(from, to) { return this.buf.subarray(this.start + from, this.start + to); }

  append(data) {
    const n = data.length;
    if (this.end + n > this.buf.length) {
      const live = this.length;
      if (live + n <= this.buf.length && this.start > 0) {
        this.buf.copy(this.buf, 0, this.start, this.end);
      } else {
        const grown = Buffer.allocUnsafe(Math.max(live + n, this.buf.length * 2, READ_SIZE));
        this.buf.copy(grown, 0, this.start, this.end);
        this.buf = grown;
      }
      this.start = 0;
      this.end = live;
    }
    this.buf.set(data, this.end);
    this.end += n;
  }

  /** A copy of [from, to) and drops everything before to. */
  take(from, to) {
    const out = Buffer.from(this.view(from, to));
    this.start += to;
    if (this.start === this.end) { this.start = 0; this.end = 0; }
    return out;
  }
}

function sleep(ms) {
  return new Promise((resolve) => { setTimeout(resolve, ms); });
}

// ---------------------------------------------------------------------------
// native handle
// ---------------------------------------------------------------------------

/** The native connection of a WebSocket; closed exactly once. */
class NativeWs {
  constructor(wsId) {
    this.wsId = wsId;
    this.closed = false;
    native.track('ws', wsId); // the exit hook ends a read or write that waits (lib/native.js)
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    native.untrack('ws', this.wsId);
    try { native.wsClose(this.wsId); } catch { /* process ending */ }
  }
}

// ---------------------------------------------------------------------------
// frames
// ---------------------------------------------------------------------------

function mask(data, key) {
  const out = Buffer.allocUnsafe(data.length);
  const n = data.length;
  let i = 0;
  if (n >= 8) {
    const k = key.readUInt32LE(0);
    for (; i + 4 <= n; i += 4) out.writeUInt32LE((data.readUInt32LE(i) ^ k) >>> 0, i);
  }
  for (; i < n; i++) out[i] = data[i] ^ key[i & 3];
  return out;
}

function frame(opcode, payload, rsv1 = false) {
  const n = payload.length;
  let head;
  if (n < 126) head = Buffer.from([0x80 | (rsv1 ? 0x40 : 0) | opcode, 0x80 | n]);
  else if (n < 65536) {
    head = Buffer.alloc(4);
    head[0] = 0x80 | (rsv1 ? 0x40 : 0) | opcode; head[1] = 0x80 | 126; head.writeUInt16BE(n, 2);
  } else {
    head = Buffer.alloc(10);
    head[0] = 0x80 | (rsv1 ? 0x40 : 0) | opcode; head[1] = 0x80 | 127; head.writeBigUInt64BE(BigInt(n), 2);
  }
  const key = crypto.randomBytes(4);
  return Buffer.concat([head, key, mask(payload, key)]);
}

const strictUtf8 = new TextDecoder('utf-8', { fatal: true });

function decodeUtf8(data) {
  return strictUtf8.decode(data); // TypeError on invalid UTF-8
}

// ---------------------------------------------------------------------------
// the connection (Python's sync WebSocket, awaitable)
// ---------------------------------------------------------------------------

class Connection {
  constructor(nativeWs, url, response, subprotocol, deflate, maxMessageSize, timeouts) {
    this.url = url;
    this.response = response;
    this.subprotocol = subprotocol;
    this.extensions = response.headers.get('sec-websocket-extensions');
    if (this.extensions === '') this.extensions = null;
    this.closeCode = null;
    this.closeReason = '';
    this._native = nativeWs;
    this._deflate = deflate;
    this._max = maxMessageSize;
    // a write waits at most the write timeout, else the total one (a server that stops
    // reading would hold send() and close() for good)
    const limit = timeouts.write || timeouts.total;
    this._writeMs = limit ? Math.max(1, Math.floor(limit)) : -1;
    this._rbuf = new ByteBuffer();
    this._rlock = new Lock(); // one reader at a time (receive, close)
    this._wlock = new Lock(); // whole frames, in the compressor's order
    this._parts = [];
    this._partsOpcode = 0;
    this._partsDeflated = false;
    this._partsSize = 0;
    this._closeSent = false;
    this.closed = false;
    this._closedWaiters = [];
    this._thread = threads.dedicated();
    this._reading = null; // the native read in progress
    this._wanted = 0; // awaiters that keep the reader thread ref'd
    this._thread.worker.unref();
    this.after = []; // callbacks of _finish
  }

  // -- state --------------------------------------------------------------
  _finish(code, reason) {
    if (this.closeCode === null) { this.closeCode = code; this.closeReason = reason; }
    const first = !this.closed;
    this.closed = true;
    this._native.close();
    if (!first) return;
    for (const resolve of this._closedWaiters.splice(0)) resolve();
    if (this._deflate) this._deflate.close();
    // the thread ends once its read (which the native close ended) has returned
    const thread = this._thread;
    Promise.resolve(this._reading).catch(() => {}).finally(() => { thread.terminate().catch(() => {}); });
    for (const fn of this.after.splice(0)) { try { fn(); } catch { /* best effort */ } }
  }

  _waitClosed(ms) {
    if (this.closed || ms <= 0) return Promise.resolve();
    return new Promise((resolve) => {
      const timer = setTimeout(done, ms);
      function done() { clearTimeout(timer); resolve(); }
      this._closedWaiters.push(done);
    });
  }

  _closedNow() {
    return closedError(this.closeCode || 1006, this.closeReason, safeUrl(this.url));
  }

  /** A protocol error of the server: close with code (as a browser fails the connection)
   * and the error to throw. */
  async _fail(code, message) {
    try { await this._sendClose(code, '', CLOSE_WAIT); } catch { /* a send that holds the connection: it ends */ }
    this._finish(code, message);
    return new WebSocketError(`${message} [${safeUrl(this.url)}]`, {
      kind: 'websocket_protocol', stage: 'websocket', url: safeUrl(this.url),
    });
  }

  _ref(on) {
    this._wanted += on ? 1 : -1;
    const worker = this._thread.worker;
    try {
      if (this._wanted > 0 && this._reading) worker.ref();
      else if (this._wanted <= 0) worker.unref();
    } catch { /* terminated */ }
  }

  // -- writing ------------------------------------------------------------
  /** data, whole, with the write lock held; deadline (performance.now()): a close frame's. */
  async _writeHeld(data, deadline = null) {
    if (this._native.closed) throw this._closedNow();
    let at = 0;
    while (at < data.length) {
      const chunk = at || data.length > WRITE_CHUNK ? data.subarray(at, at + WRITE_CHUNK) : data;
      let limitMs = this._writeMs;
      if (deadline !== null) {
        const left = Math.max(1, Math.floor(deadline - performance.now()));
        limitMs = limitMs < 0 ? left : Math.min(limitMs, left);
      }
      let result;
      try {
        // the thread gets a copy of the chunk alone (lib/threads.js)
        result = await threads.run('json', 'tamamo_ws_write', [this._native.wsId, chunk, chunk.length, limitMs]);
      } catch (error) {
        result = { error: String(error && error.message) };
      }
      at += Number(result.n || 0);
      if ('error' in result || result.eof || result.closed) {
        this._finish(1006, '');
        throw this._closedNow();
      }
      if (result.timeout) {
        this._finish(1006, ''); // a frame went out in part: the connection cannot go on
        throw new WriteTimeout(`WebSocket write timed out [${safeUrl(this.url)}]`,
          { kind: 'write_timeout', stage: 'websocket', url: safeUrl(this.url) });
      }
    }
  }

  _write(data) {
    return this._wlock.with(() => this._writeHeld(data));
  }

  /** A text (string) or binary message, compressed when permessage-deflate was negotiated. */
  async send(message) {
    let opcode;
    let data;
    if (typeof message === 'string') { opcode = TEXT; data = Buffer.from(message, 'utf8'); } else if (body.isBytes(message)) {
      opcode = BINARY; data = body.toBuffer(message);
    } else {
      throw new TypeError(`a WebSocket message is a string or bytes, not ${message === null ? 'null' : typeof message}`);
    }
    // nothing after the close frame; compressed in the order sent
    await this._wlock.with(async () => {
      if (this._closeSent || this.closed) throw this._closedNow();
      if (this._deflate !== null) await this._writeHeld(frame(opcode, await this._deflate.compress(data), true));
      else await this._writeHeld(frame(opcode, data));
    });
  }

  async ping(data = Buffer.alloc(0)) {
    const payload = typeof data === 'string' ? Buffer.from(data, 'utf8') : body.isBytes(data) ? body.toBuffer(data) : null;
    if (payload === null) throw new TypeError('ping data is bytes or a string');
    if (payload.length > 125) throw new RangeError('a ping carries at most 125 bytes');
    await this._wlock.with(async () => {
      if (this._closeSent || this.closed) throw this._closedNow();
      await this._writeHeld(frame(PING, Buffer.from(payload)));
    });
  }

  /** The close frame; wait: at most that many ms for a send in progress. false: the send
   * still holds the connection (the caller ends it). */
  async _sendClose(code, reason, wait) {
    const deadline = performance.now() + Math.max(0, wait);
    if (!(await this._wlock.acquire(Math.max(0, wait)))) return false;
    try {
      if (this._closeSent || this._native.closed) return true;
      this._closeSent = true;
      let payload = Buffer.alloc(0);
      if (code !== null) {
        payload = Buffer.concat([Buffer.from([(code >> 8) & 0xff, code & 0xff]), Buffer.from(reason, 'utf8')]);
      }
      await this._writeHeld(frame(CLOSE, payload), deadline); // within the close's wait
    } finally { this._wlock.release(); }
    return true;
  }

  // -- reading ------------------------------------------------------------
  /** Reads what the connection has into the buffer; ReadTimeout past deadline. The native
   * read waits at most a second at a time. */
  async _fill(deadline) {
    for (;;) {
      if (this._native.closed) {
        this._finish(1006, ''); // closed here, or with its session
        throw this._closedNow();
      }
      const wait = deadline === null ? 1000 : Math.max(1, Math.min(1000, Math.floor(deadline - performance.now())));
      let reply;
      try {
        this._reading = this._thread.call('wsRead', null, [this._native.wsId, READ_SIZE, wait]);
        if (this._wanted <= 0) this._thread.worker.unref();
        reply = await this._reading;
      } catch (error) {
        reply = { result: this._native.closed ? { closed: true } : { error: String(error && error.message) }, data: null };
      } finally {
        this._reading = null;
      }
      const { result, data } = reply;
      const n = Number(result.n || 0);
      if (n && data) {
        this._rbuf.append(data);
        return;
      }
      if (result.timeout) {
        if (deadline !== null && performance.now() >= deadline) {
          throw new ReadTimeout(`no WebSocket message within the timeout [${safeUrl(this.url)}]`,
            { kind: 'read_timeout', stage: 'websocket', url: safeUrl(this.url) });
        }
        continue;
      }
      if (result.closed) {
        this._finish(1006, '');
        throw this._closedNow();
      }
      if (n === 0 && !('eof' in result) && !('error' in result)) continue; // {"n": 0}
      // the server ended the connection without a close frame (eof) or it broke
      this._finish(1006, String(result.error || ''));
      throw this._closedNow();
    }
  }

  async _nextFrame(deadline) {
    for (;;) {
      const buf = this._rbuf;
      if (buf.length >= 2) {
        const b0 = buf.at(0);
        const b1 = buf.at(1);
        if (b1 & 0x80) throw await this._fail(1002, 'the server sent a masked frame');
        let n = b1 & 0x7f;
        let at = 2;
        if (n === 126) {
          if (buf.length < 4) n = -1; else { n = buf.view(2, 4).readUInt16BE(0); at = 4; }
        } else if (n === 127) {
          if (buf.length < 10) n = -1; else { n = Number(buf.view(2, 10).readBigUInt64BE(0)); at = 10; }
        }
        if (n >= 0) {
          if (this._max !== null && n > this._max + 1024) {
            throw await this._fail(1009, `a frame of ${n} bytes is larger than maxMessageSize`);
          }
          if (buf.length >= at + n) {
            const payload = buf.take(at, at + n);
            return [Boolean(b0 & 0x80), (b0 >> 4) & 0x7, b0 & 0x0f, payload];
          }
        }
      }
      await this._fill(deadline);
    }
  }

  async _control(opcode, payload) {
    if (opcode === PING) {
      try { await this._write(frame(PONG, payload)); } catch (error) {
        if (!(error instanceof WebSocketClosed)) throw error;
      }
    } else if (opcode === CLOSE) {
      let code = 1005;
      let reason = '';
      if (payload.length === 1) throw await this._fail(1002, 'a close frame of one byte');
      if (payload.length >= 2) {
        code = payload.readUInt16BE(0);
        if (!(code >= 1000 && code <= 1014 && ![1004, 1005, 1006].includes(code)) && !(code >= 3000 && code <= 4999)) {
          throw await this._fail(1002, `invalid close code ${code}`);
        }
        try { reason = decodeUtf8(payload.subarray(2)); } catch {
          throw await this._fail(1007, 'a close reason that is not UTF-8');
        }
      }
      // the server's code stands even when the echo cannot be written
      if (this.closeCode === null) { this.closeCode = code; this.closeReason = reason; }
      try { await this._sendClose(code === 1005 ? null : code, '', CLOSE_WAIT); } catch (error) {
        if (!(error instanceof WebSocketClosed) && !(error instanceof WriteTimeout)) throw error;
      }
      this._finish(code, reason);
      throw this._closedNow();
    }
  }

  async _message(deadline) {
    for (;;) {
      const [fin, rsv, opcode, payload] = await this._nextFrame(deadline);
      if (opcode >= 8) {
        if (!fin || payload.length > 125 || rsv) throw await this._fail(1002, 'an invalid control frame');
        if (![CLOSE, PING, PONG].includes(opcode)) throw await this._fail(1002, `unknown opcode ${opcode}`);
        await this._control(opcode, payload);
        continue;
      }
      if (![TEXT, BINARY, CONTINUATION].includes(opcode)) throw await this._fail(1002, `unknown opcode ${opcode}`);
      if ((rsv & 0b011) || ((rsv & 0b100) && (this._deflate === null || opcode === CONTINUATION))) {
        throw await this._fail(1002, 'reserved bits that no extension negotiated');
      }
      if (opcode === CONTINUATION) {
        if (!this._partsOpcode) throw await this._fail(1002, 'a continuation frame without a message');
      } else {
        if (this._partsOpcode) throw await this._fail(1002, 'a new message inside a fragmented one');
        this._partsOpcode = opcode;
        this._partsDeflated = Boolean(rsv & 0b100);
      }
      this._parts.push(payload);
      this._partsSize += payload.length;
      // compressed: deflate grows data by at most 5 bytes per 64 KiB stored block
      if (this._max !== null
          && this._partsSize > (this._partsDeflated ? this._max + Math.floor(this._max / 64) + 1024 : this._max)) {
        throw await this._fail(1009, `a message larger than maxMessageSize (${this._max} bytes)`);
      }
      if (!fin) continue;
      let data = this._parts.length === 1 ? this._parts[0] : Buffer.concat(this._parts);
      const kind = this._partsOpcode;
      const deflated = this._partsDeflated;
      this._parts = []; this._partsOpcode = 0; this._partsDeflated = false; this._partsSize = 0;
      if (deflated) {
        try { data = await this._deflate.decompress(data, this._max); } catch (error) {
          if (error instanceof Overflow) throw await this._fail(1009, `a message larger than maxMessageSize (${this._max} bytes)`);
          throw await this._fail(1007, `a message that does not inflate: ${error && error.message}`);
        }
      }
      if (kind === TEXT) {
        try { return decodeUtf8(data); } catch { throw await this._fail(1007, 'a text message that is not UTF-8'); }
      }
      return data;
    }
  }

  /** The next message; ReadTimeout after timeoutMs (null: wait), WebSocketClosed once closed. */
  async recv(timeoutMs = null) {
    const deadline = timeoutMs === null ? null : performance.now() + Math.max(0, timeoutMs);
    await this._rlock.acquire();
    try {
      if (this.closed) throw this._closedNow();
      return await this._message(deadline);
    } finally { this._rlock.release(); }
  }

  /** Sends a close frame, waits up to timeoutMs for the server's (messages that arrive
   * meanwhile are dropped), then ends the connection. */
  async close(code = 1000, reason = '', timeoutMs = 5000) {
    if (this.closed) return;
    const deadline = performance.now() + Math.max(0, timeoutMs);
    try {
      if (!(await this._sendClose(code, reason, timeoutMs))) this._finish(1006, ''); // a send holds it
    } catch (error) {
      if (!(error instanceof WebSocketClosed) && !(error instanceof WriteTimeout)) throw error;
    }
    const left = () => Math.max(0, deadline - performance.now());
    this._ref(true);
    try {
      if (await this._rlock.acquire(left())) {
        try {
          while (!this.closed) {
            try { await this._message(deadline); } catch (error) {
              if (error instanceof WebSocketError || error instanceof ReadTimeout) break;
              throw error;
            }
          }
        } finally { this._rlock.release(); }
      } else {
        await this._waitClosed(left()); // the reader receives: it sees the server's close
      }
    } finally { this._ref(false); }
    if (this.closeCode === null) { this.closeCode = code; this.closeReason = reason; }
    this._finish(code, reason);
  }
}

// ---------------------------------------------------------------------------
// the async face (Python's AsyncWebSocket)
// ---------------------------------------------------------------------------

/** The messages of the reader: at most max items; an error item stays for every later get. */
class MessageQueue {
  constructor(max) {
    this.max = max;
    this.items = [];
    this.getters = [];
    this.room = [];
  }

  get full() { return this.items.length >= this.max; }

  put(item) {
    const getter = this.getters.shift();
    if (getter) { getter(item); return; }
    this.items.push(item);
  }

  /** Resolves when an item can be put (or stop() is called). */
  waitRoom() {
    if (!this.full) return Promise.resolve();
    return new Promise((resolve) => { this.room.push(resolve); });
  }

  wakeRoom() {
    for (const resolve of this.room.splice(0)) resolve();
  }

  /** The next item (an error item is kept: later gets see it too). */
  get() {
    if (this.items.length) {
      const item = this.items[0];
      if (!(item instanceof Error)) { this.items.shift(); this.wakeRoom(); }
      return Promise.resolve(item);
    }
    return new Promise((resolve) => {
      this.getters.push((item) => {
        if (item instanceof Error) this.items.unshift(item);
        resolve(item);
      });
    });
  }

  cancelGetter(resolveFn) {
    const index = this.getters.indexOf(resolveFn);
    if (index >= 0) this.getters.splice(index, 1);
    return index >= 0;
  }

  clear() { this.items = []; this.wakeRoom(); }
}

// the reader holds no reference to the WebSocket: one dropped unclosed is collected, and
// the registry ends its connection and its reader
async function readLoop(conn, queue, state) {
  while (!state.stop) {
    let item;
    try { item = await conn.recv(); } catch (error) { item = error; }
    // a full queue: wait for room, until close() stops the reader
    while (!state.stop && queue.full) await queue.waitRoom();
    if (!state.stop) queue.put(item);
    if (item instanceof Error) return;
  }
}

const abandoned = new FinalizationRegistry(({ conn, queue, state }) => {
  state.stop = true;
  queue.wakeRoom();
  if (!conn.closed) conn._finish(1006, '');
});

class WebSocket {
  /** Use Session.websocket(url, options) (or connect(session, url, options)). */
  constructor(conn, maxQueue = 16) {
    this._conn = conn;
    this._queue = new MessageQueue(maxQueue);
    this._state = { stop: false };
    readLoop(conn, this._queue, this._state);
    abandoned.register(this, { conn, queue: this._queue, state: this._state }, this);
  }

  /** The URL as given. */
  get url() { return this._conn.url; }

  /** The handshake's 101, or its 200 over HTTP/2 (headers, cookies, connectionInfo). */
  get response() { return this._conn.response; }

  /** The subprotocol the server selected, or null. */
  get subprotocol() { return this._conn.subprotocol; }

  /** The negotiated Sec-WebSocket-Extensions, or null. */
  get extensions() { return this._conn.extensions; }

  get closeCode() { return this._conn.closeCode; }

  get closeReason() { return this._conn.closeReason; }

  get closed() { return this._conn.closed; }

  /**
   * The next message: a string (text) or a Buffer (binary). ReadTimeout after timeoutMs
   * (null: wait; a message that arrives later is not lost), WebSocketClosed once closed.
   */
  async receive(timeoutMs = null) {
    if (this._state.stop) throw this._conn._closedNow(); // closed here: what was left is dropped
    if (timeoutMs !== null && timeoutMs !== undefined && !(typeof timeoutMs === 'number' && timeoutMs >= 0)) {
      throw new TypeError('timeoutMs must be a number of milliseconds or null');
    }
    const conn = this._conn;
    let item;
    conn._ref(true);
    try {
      if (timeoutMs === null || timeoutMs === undefined || this._queue.items.length) item = await this._queue.get();
      else {
        item = await new Promise((resolve, reject) => {
          let getter = null;
          const timer = setTimeout(() => {
            if (this._queue.cancelGetter(getter)) {
              reject(new ReadTimeout(`no WebSocket message within the timeout [${safeUrl(this.url)}]`,
                { kind: 'read_timeout', stage: 'websocket', url: safeUrl(this.url) }));
            }
          }, timeoutMs);
          this._queue.get().then((value) => { clearTimeout(timer); resolve(value); });
          getter = this._queue.getters[this._queue.getters.length - 1];
        });
      }
    } finally { conn._ref(false); }
    if (item instanceof Error) throw item;
    return item;
  }

  /** Alias of receive(). */
  recv(timeoutMs = null) { return this.receive(timeoutMs); }

  /** Messages until a normal close (1000, 1001, 1005); other closes throw WebSocketClosed. */
  async* [Symbol.asyncIterator]() {
    for (;;) {
      let message;
      try { message = await this.receive(); } catch (error) {
        if (error instanceof WebSocketClosed && NORMAL_CLOSE.has(error.code)) return;
        throw error;
      }
      yield message;
    }
  }

  /** Sends a text (string) or binary (Buffer, Uint8Array, ArrayBuffer, view) message. */
  send(message) { return this._conn.send(message); }

  ping(data = Buffer.alloc(0)) { return this._conn.ping(data); }

  /**
   * Closes: a close frame with code (1000 or 3000-4999) and reason (<= 123 bytes of UTF-8),
   * up to timeoutMs for the server's close, then the connection ends.
   */
  async close(code = 1000, reason = '', timeoutMs = 5000) {
    if (!this._conn.closed) {
      if (code !== 1000 && !(Number.isInteger(code) && code >= 3000 && code <= 4999)) {
        throw new RangeError('close code is 1000 or 3000-4999 (as WebSocket.close() in a browser)');
      }
      if (Buffer.byteLength(String(reason), 'utf8') > 123) throw new RangeError('close reason is at most 123 bytes of UTF-8');
    }
    this._state.stop = true;
    this._queue.wakeRoom();
    try {
      await this._conn.close(code, String(reason), timeoutMs);
    } finally {
      abandoned.unregister(this);
      this._queue.clear(); // dropped, as the sync close drops them
      this._queue.put(this._conn._closedNow()); // later receive() calls throw it
    }
  }

  toString() {
    const state = this.closed ? `closed ${this.closeCode}` : 'open';
    return `<WebSocket ${safeUrl(this.url)} ${state}>`;
  }

  [Symbol.for('nodejs.util.inspect.custom')]() { return this.toString(); }
}

// `await using ws = await session.websocket(url)` where Symbol.asyncDispose exists
if (typeof Symbol.asyncDispose === 'symbol') {
  WebSocket.prototype[Symbol.asyncDispose] = async function dispose() { await this.close(); };
}

// ---------------------------------------------------------------------------
// handshake
// ---------------------------------------------------------------------------

function wsHttpUrl(url) {
  if (typeof url !== 'string') return url;
  const colon = url.indexOf(':');
  if (colon < 0) return url;
  const scheme = url.slice(0, colon);
  return ({ ws: 'http', wss: 'https' }[scheme.toLowerCase()] || scheme) + url.slice(colon);
}

function httpUrlOf(url) {
  const parts = urlsplit(url);
  const scheme = { ws: 'http', wss: 'https' }[parts.scheme.toLowerCase()] || parts.scheme;
  return urlunsplit([scheme, parts.netloc, parts.path, parts.query, parts.fragment]);
}

/**
 * Opens a WebSocket on the session. options: headers, cookies, params, subprotocols,
 * origin (default: the URL's; null leaves Origin out), compression (default true),
 * timeout (ms, of the handshake; write also bounds every send), proxy, maxMessageSize
 * (bytes after inflating; default 64 MiB, null = no limit), maxQueue (default 16), signal.
 */
async function connect(session, url, options = {}) {
  const o = checkOptions('Session.websocket()', options, WS_OPTIONS);
  const signal = o.signal || null;
  if (signal !== null && (typeof signal !== 'object' || typeof signal.addEventListener !== 'function')) {
    throw new TypeError('signal must be an AbortSignal');
  }
  const maxQueue = o.maxQueue === undefined ? 16 : o.maxQueue;
  if (!(Number.isInteger(maxQueue) && maxQueue >= 1)) throw new RangeError('maxQueue must be positive');
  const maxMessageSize = o.maxMessageSize === undefined ? DEFAULT_MAX_MESSAGE : o.maxMessageSize;
  if (maxMessageSize !== null && !(Number.isInteger(maxMessageSize) && maxMessageSize >= 1)) {
    throw new RangeError('maxMessageSize must be a positive integer (bytes) or null');
  }
  const proxy = o.proxy === undefined ? null : o.proxy;
  const flags = session._flags(proxy, wsHttpUrl(url), false); // never QUIC
  session._checkOpen();
  let scheme = '';
  if (typeof url === 'string') { try { scheme = urlsplit(url).scheme.toLowerCase(); } catch { scheme = ''; } }
  if (!['ws', 'wss', 'http', 'https'].includes(scheme)) {
    throw new InvalidRequestError(`a WebSocket URL is ws:// or wss://: ${typeof url === 'string' ? pyRepr(url) : String(url)}`,
      { kind: 'invalid_request', method: 'GET', url: typeof url === 'string' ? safeUrl(url) : null });
  }
  if (signal && signal.aborted) throw abortError(signal, 'GET', url);
  const httpUrl = browserUrl(httpUrlOf(url));
  const problem = opts.urlProblem(httpUrl);
  if (problem) {
    throw new InvalidRequestError(problem, { kind: 'invalid_request', stage: 'request', method: 'GET', url: safeUrl(url) });
  }
  let subprotocols = o.subprotocols === undefined || o.subprotocols === null ? [] : o.subprotocols;
  if (typeof subprotocols === 'string') subprotocols = [subprotocols];
  subprotocols = [...subprotocols].map(String);
  const handle = new RequestHandle();
  const timeouts = o.timeout !== undefined && o.timeout !== null ? opts.timeoutConfig(o.timeout) : session.timeout;
  const [requestProxy] = session._route(httpUrl, proxy);
  const key = crypto.randomBytes(16).toString('base64');
  const origin = o.origin === undefined ? DEFAULT : o.origin;
  const wsHeaders = handshakeHeaders(session, httpUrl, o.headers, key, subprotocols, origin, o.compression !== false);
  let explicitCookies = {};
  if (o.cookies) explicitCookies = o.cookies instanceof CookieJar ? o.cookies.toDict({ url: httpUrl }) : body.cookiesFor(o.cookies, httpUrl);

  const layer = LAYER_STYLES.has(session.headerStyle);
  const identifier = profiles.nativeIdentifier(session.clientIdentifier, session.clientOs);
  const payload = {
    requestMethod: 'GET', requestUrl: body.withQuery(httpUrl, o.params), tlsClientIdentifier: identifier,
    sessionId: session._sessionIdFor(requestProxy), headers: {}, headerOrder: layer ? [] : ['Host'], requestBody: null,
    requestCookies: Object.entries(explicitCookies).map(([name, value]) => ({ name, value })),
    timeoutMilliseconds: DIAL_LIMIT_MS,
    totalTimeoutMilliseconds: opts.ms(timeouts.total), connectTimeoutMilliseconds: opts.ms(timeouts.connect),
    readTimeoutMilliseconds: opts.ms(timeouts.read), writeTimeoutMilliseconds: opts.ms(timeouts.write),
    followRedirects: false, insecureSkipVerify: !session._verifyOn, isByteRequest: false, isByteResponse: true,
    withCustomCookieJar: true, withRandomTLSExtensionOrder: session.randomTlsExtensionOrder,
    forceHttp1: flags.forceHttp1, disableHttp3: flags.disableHttp3, withProtocolRacing: flags.withProtocolRacing,
    disableSessionTickets: session.disableSessionTickets,
  };
  if (session.tlsResumption !== null && session.tlsResumption !== undefined) payload.tlsResumption = session.tlsResumption;
  if (session._caId !== null && session._caId !== undefined) payload.caId = session._caId;
  if (layer) payload.headerStyle = session.headerStyle;
  if (session.headerStyle === 'urlconnection') payload.defaultUserAgent = profiles.dalvikUserAgent(identifier);
  if (session.keepAlpn) payload.keepAlpn = true;
  if (requestProxy !== null) payload.proxyUrl = requestProxy;
  if (session.udpProxy !== null && session.udpProxy !== undefined) payload.udpProxyUrl = session.udpProxy;
  if (session.serverNameOverwrite !== null && session.serverNameOverwrite !== undefined) {
    payload.serverNameOverwrite = session.serverNameOverwrite;
  }
  if (session.localAddress !== null && session.localAddress !== undefined) payload.localAddress = session.localAddress;
  if (session.custom !== null && session.custom !== undefined) payload.customTlsClient = session.custom;
  if (session._certId !== null && session._certId !== undefined) payload.certId = session._certId;
  if (session.resolve) payload.resolve = session.resolve;
  if (session.dns) payload.dns = session.dns;
  if (session.tcpSyn) payload.tcpSyn = session.tcpSyn;
  if (requestProxy && /^https?:\/\//i.test(requestProxy)) {
    payload.proxyAuth = session.proxyAuth;
    payload.proxyVerify = session._proxyVerify === null ? session._verifyOn : session._proxyVerify;
    const proxyCaId = session._proxyVerify === null ? session._caId : session._proxyCaId;
    if (proxyCaId !== null && proxyCaId !== undefined) payload.proxyCaId = proxyCaId;
    if (session._proxyCertId !== null && session._proxyCertId !== undefined) payload.proxyCertId = session._proxyCertId;
    const agent = wsHeaders.find(([k]) => k.toLowerCase() === 'user-agent');
    if (agent && agent[1]) payload.proxyUserAgent = agent[1];
  }
  payload.requestId = handle.id;
  payload.wsHeaders = wsHeaders;
  const browser = family(session);
  payload.wsAlpn = browser === 'firefox' ? 'firefox' : 'h1';
  // wss:// without forceHttp1: over HTTP/2 when the server allows it (native/websocket.go)
  if (browser === 'chrome' || browser === 'firefox') payload.wsH2 = browser;
  payload.jar = session._cookies.snapshot();

  session._inflight.set(handle.id, handle);
  const onAbort = () => handle.cancel();
  if (signal) signal.addEventListener('abort', onAbort, { once: true });
  let result;
  let elapsed;
  try {
    const start = performance.now();
    handle.started = true;
    if (handle.cancelled) native.cancel(handle.id);
    result = await threads.run('json', 'tamamo_ws_connect', [JSON.stringify(payload)]);
    elapsed = performance.now() - start;
  } finally {
    if (signal) signal.removeEventListener('abort', onAbort);
    session._inflight.delete(handle.id);
    if (session._inflight.size === 0 && session._idle) { session._idle(); session._idle = null; }
    const live = session._closed ? new Set() : new Set([session._sessionId, ...session._proxySessions]);
    if (!live.has(payload.sessionId)) closeNative(payload.sessionId);
  }
  if (!result.status) {
    if (handle.cancelled && signal && signal.aborted) throw abortError(signal, 'GET', url, handle.id);
    throw errorFromResult(result, 'GET', url);
  }
  const nativeWs = result.wsId ? new NativeWs(result.wsId) : null;
  if (!handle.complete()) {
    if (nativeWs !== null) nativeWs.close();
    throw signal && signal.aborted ? abortError(signal, 'GET', url, handle.id)
      : new RequestCancelled('request cancelled', { kind: 'cancelled', method: 'GET', url: safeUrl(url), requestId: handle.id });
  }
  session._cookies.applyNative(result.jarDelta);
  const response = parseResponse(result, null, url, elapsed, 'GET');
  response.connectionInfo = result.connectionInfo || null;
  response.requestId = handle.id;
  // RFC 8441: an extended CONNECT, answered with 200 and without Upgrade, Connection and
  // Sec-WebSocket-Accept; requestHeaders are its fields as they went out. Over HTTP/1.1,
  // the head without the caller's Proxy-Authorization, which the native side drops
  // (wsCheckedHeaders)
  const h2 = result.usedProtocol === 'HTTP/2.0';
  const sent = h2 ? (result.requestHeaders || [])
    : wsHeaders.filter(([k]) => k.toLowerCase() !== 'proxy-authorization');
  response._request = { method: h2 ? 'CONNECT' : 'GET', url: result.target || url, headers: sent.map((h) => [...h]), body: null };

  const refuse = (message) => {
    if (nativeWs !== null) nativeWs.close();
    return new WebSocketHandshakeError(`${message} [GET ${safeUrl(url)}]`, {
      kind: 'websocket_handshake', stage: 'websocket', method: 'GET', url: safeUrl(url), requestId: handle.id, response,
    });
  };
  if (response.status !== (h2 ? 200 : 101) || nativeWs === null) {
    throw refuse(`the server answered the WebSocket handshake with ${response.status}`);
  }
  const header = (name) => response.headers.get(name) || null;
  if (!h2) {
    if ((header('upgrade') || '').toLowerCase() !== 'websocket') {
      throw refuse(`Upgrade: ${pyRepr(header('upgrade'))} instead of websocket`);
    }
    if (!(header('connection') || '').split(',').map((t) => t.trim().toLowerCase()).includes('upgrade')) {
      throw refuse(`Connection: ${pyRepr(header('connection'))} without upgrade`);
    }
    const accept = crypto.createHash('sha1').update(key + GUID).digest('base64');
    if (header('sec-websocket-accept') !== accept) throw refuse('Sec-WebSocket-Accept does not match the key');
  }
  const protocol = header('sec-websocket-protocol');
  if (protocol !== null && !subprotocols.includes(protocol)) {
    throw refuse(`the server selected the subprotocol ${pyRepr(protocol)}, which was not offered`);
  }
  const offered = (wsHeaders.find(([k]) => k.toLowerCase() === 'sec-websocket-extensions') || [null, null])[1];
  let deflate;
  try { deflate = negotiated(header('sec-websocket-extensions'), offered); } catch (error) {
    if (error instanceof RangeError) throw refuse(error.message);
    throw error;
  }
  let conn;
  try {
    conn = new Connection(nativeWs, url, response, protocol, deflate, maxMessageSize, timeouts);
  } catch (error) {
    nativeWs.close();
    throw error;
  }
  const ws = new WebSocket(conn, maxQueue);
  if (!session._websockets) session._websockets = new Set();
  session._websockets.add(ws);
  const ref = new WeakRef(ws);
  const sockets = session._websockets;
  conn.after.push(() => { const w = ref.deref(); if (w) sockets.delete(w); });
  return ws;
}

module.exports = {
  connect, WebSocket, WS_OPTIONS,
  _private: {
    family, handshakeHeaders, originOf, siteOf, parseExtensions, negotiated, frame, mask, Deflate, Lock, DEFAULT,
  },
};
