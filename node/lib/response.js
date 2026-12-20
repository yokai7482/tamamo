'use strict';
// Response, its headers and the native body stream of a `stream: true` response
// (tamamo/__init__.py: Response, _NativeStream).

const http = require('node:http');
const { Readable } = require('node:stream');
const native = require('./native');
const threads = require('./threads');
const { StreamClosed, HTTPStatusError, errorFromResult, safeUrl } = require('./errors');

/**
 * Response headers: case-insensitive, every value of a repeated header kept. get() joins
 * repeated values with ", " (as Python's response["name"]); getAll() returns them all.
 */
class ResponseHeaders {
  constructor(source = {}) {
    this._entries = new Map(); // lowercase -> [name as received, values[]]
    for (const [name, values] of Object.entries(source || {})) {
      const list = Array.isArray(values) ? values.map(String) : [String(values)];
      const key = name.toLowerCase();
      const entry = this._entries.get(key);
      if (entry) entry[1].push(...list); else this._entries.set(key, [name, list]);
    }
  }

  get(name) {
    const entry = this._entries.get(String(name).toLowerCase());
    return entry ? entry[1].join(', ') : null;
  }

  getAll(name) {
    const entry = this._entries.get(String(name).toLowerCase());
    return entry ? [...entry[1]] : [];
  }

  /** The Set-Cookie values (never joined: they may hold commas). */
  getSetCookie() { return this.getAll('set-cookie'); }

  has(name) { return this._entries.has(String(name).toLowerCase()); }

  get size() { return this._entries.size; }

  /** [name, joined value] per header, names as the server sent them. */
  *entries() { for (const [name, values] of this._entries.values()) yield [name, values.join(', ')]; }

  *keys() { for (const [name] of this._entries.values()) yield name; }

  *values() { for (const [, values] of this._entries.values()) yield values.join(', '); }

  [Symbol.iterator]() { return this.entries(); }

  forEach(callback, thisArg) {
    for (const [name, value] of this.entries()) callback.call(thisArg, value, name, this);
  }

  /** name -> values[], as the native layer returned them (Python's response.headers). */
  raw() {
    const out = {};
    for (const [name, values] of this._entries.values()) out[name] = [...values];
    return out;
  }

  toJSON() { return this.raw(); }
}

// a stream dropped without close() is closed when it is garbage-collected
const abandoned = new FinalizationRegistry(({ streamId, after }) => closeStreamNative(streamId, after));

function closeStreamNative(streamId, after) {
  // closing waits for a native read that is being aborted: kept off the event loop
  const done = threads.runQuick('void', 'tamamo_stream_close', [streamId]).catch(() => {});
  return done.finally(() => { for (const fn of after) { try { fn(); } catch { /* released anyway */ } } });
}

/** The native body handle of a `stream: true` response; closed exactly once. */
class NativeStream {
  constructor(streamId, requestId, after = []) {
    this.streamId = streamId;
    this.requestId = requestId;
    this.eof = false;
    this.closed = false;
    this.after = after;
    this.closing = null;
    abandoned.register(this, { streamId, after }, this);
  }

  /** Up to size bytes (an empty Buffer at the end); a native async read, no thread waits. */
  async read(size, method, url) {
    if (this.eof) return Buffer.alloc(0);
    if (this.closed) throw new StreamClosed('response stream is closed', { kind: 'stream_closed', method, url: safeUrl(url) });
    const [result, body] = await native.streamReadAsync(this.streamId, size);
    if (!result.status) {
      this.close();
      throw errorFromResult(result, method, url);
    }
    const data = body ? Buffer.from(body.buffer, body.byteOffset, body.byteLength) : Buffer.alloc(0);
    if (result.eof) {
      this.eof = true;
      this.close();
    }
    return data;
  }

  /** Aborts a read in progress (it fails with RequestCancelled); never blocks. */
  cancel() {
    if (this.requestId && !this.closed) native.cancel(this.requestId);
  }

  /** Releases the native stream; resolves once it is closed. */
  close() {
    if (!this.closing) {
      this.closed = true;
      abandoned.unregister(this);
      this.closing = closeStreamNative(this.streamId, this.after);
    }
    return this.closing;
  }
}

function charsetOf(headers, fallback) {
  let charset = fallback;
  const type = headers.getAll('content-type')[0];
  if (type) {
    for (const piece of type.split(';').slice(1)) {
      const part = piece.trim();
      if (part.toLowerCase().startsWith('charset=')) charset = part.slice(part.indexOf('=') + 1).trim().replace(/^[ "]+|[ "]+$/g, '');
    }
  }
  return charset;
}

function decoderFor(charset) {
  try { return new TextDecoder(charset, { fatal: false }); } catch { return new TextDecoder('utf-8', { fatal: false }); }
}

class Response {
  constructor({ status = 0, headers = {}, cookies = {}, content = Buffer.alloc(0), url = '', usedProtocol = '',
    history = [], elapsed = 0, method = null } = {}) {
    this.status = status;
    this.headers = headers instanceof ResponseHeaders ? headers : new ResponseHeaders(headers);
    /** name -> value of the cookies the response (and its redirects) set. */
    this.cookies = { ...cookies };
    this.url = url;
    /** The protocol as the native layer reports it ("HTTP/1.1", "HTTP/2.0", "HTTP/3.0"). */
    this.usedProtocol = usedProtocol;
    /** The followed redirects, oldest first. */
    this.history = history;
    /** Milliseconds from sending the request to the response headers. */
    this.elapsed = elapsed;
    /** The charset of text() when Content-Type names none. */
    this.encoding = 'utf-8';
    this.fingerprint = null;
    this.connectionInfo = null;
    this.requestId = null;
    this.method = method;
    /** How many times the request was sent (retries). */
    this.attempts = 1;
    this._content = Buffer.from(content.buffer || content, content.byteOffset || 0, content.byteLength ?? content.length);
    this._stream = null;
    this._owner = null; // the one-shot session of a module-level streamed request
    this._reading = null;
  }

  get statusCode() { return this.status; }

  get statusText() { return http.STATUS_CODES[this.status] || ''; }

  /** "1.1", "2" or "3" ("" when unknown). */
  get httpVersion() {
    const protocol = this.usedProtocol.toLowerCase();
    if (protocol.includes('3') || protocol.includes('quic')) return '3';
    if (protocol.includes('2')) return '2';
    return protocol ? '1.1' : '';
  }

  get ok() { return this.status >= 200 && this.status < 400; }

  /** A 3xx with a Location header (followed ones are in history). */
  get isRedirect() { return this.status >= 300 && this.status < 400 && this.headers.has('location'); }

  /** True once a streamed body was read to the end or closed (always true otherwise). */
  get bodyUsed() { return this._stream === null || this._stream.closed; }

  /** The body of a buffered response (or a streamed one already read with bytes()). */
  get content() {
    if (this._stream !== null) {
      throw new StreamClosed('streamed body not read yet: use `await response.bytes()`',
        { kind: 'stream_not_read', method: this.method, url: safeUrl(this.url) });
    }
    return this._content;
  }

  /** The whole body as a Buffer; reads the rest of a streamed body. */
  async bytes() {
    const stream = this._stream;
    if (stream !== null) {
      if (this._reading) return this._reading;
      if (stream.closed) {
        throw new StreamClosed('response body was already consumed or closed',
          { kind: 'stream_closed', method: this.method, url: safeUrl(this.url) });
      }
      this._reading = (async () => {
        const parts = [];
        try {
          while (!stream.eof) parts.push(await stream.read(1 << 20, this.method, this.url));
        } finally {
          await this.close();
        }
        this._content = Buffer.concat(parts);
        this._stream = null;
        return this._content;
      })();
      try { return await this._reading; } finally { this._reading = null; }
    }
    return this._content;
  }

  async arrayBuffer() {
    const data = await this.bytes();
    return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
  }

  /** The body decoded with the Content-Type charset (else encoding); bad bytes become U+FFFD. */
  async text() {
    const data = await this.bytes();
    return decoderFor(charsetOf(this.headers, this.encoding)).decode(data);
  }

  async json() { return JSON.parse(await this.text()); }

  raiseForStatus() {
    if (!this.ok) {
      throw new HTTPStatusError(`HTTP ${this.status} for ${safeUrl(this.url)}`, {
        kind: 'http_status', method: this.method, url: safeUrl(this.url), requestId: this.requestId, response: this,
      });
    }
    return this;
  }

  /**
   * The body in chunks of at most chunkSize bytes (bounded memory for a stream). Leaving the
   * loop early closes the stream.
   */
  async *iterBytes(chunkSize = 65536) {
    if (!(Number.isInteger(chunkSize) && chunkSize >= 1)) throw new RangeError('chunkSize must be a positive integer');
    const stream = this._stream;
    if (stream === null) {
      const data = this._content;
      for (let start = 0; start < data.length; start += chunkSize) yield data.subarray(start, start + chunkSize);
      return;
    }
    if (stream.closed && !stream.eof) {
      throw new StreamClosed('response body was already consumed or closed',
        { kind: 'stream_closed', method: this.method, url: safeUrl(this.url) });
    }
    try {
      while (!stream.eof) {
        const chunk = await stream.read(chunkSize, this.method, this.url);
        if (chunk.length) yield chunk;
      }
    } finally {
      await this.close();
    }
  }

  /** The body as text chunks, decoded with the response's charset across chunk borders. */
  async *iterText(chunkSize = 65536) {
    const decoder = decoderFor(charsetOf(this.headers, this.encoding));
    for await (const chunk of this.iterBytes(chunkSize)) {
      const text = decoder.decode(chunk, { stream: true });
      if (text) yield text;
    }
    const tail = decoder.decode();
    if (tail) yield tail;
  }

  [Symbol.asyncIterator]() { return this.iterBytes(); }

  /** The body as a Readable stream of Buffers; destroying it closes the native stream. */
  stream(chunkSize = 65536) {
    const iterator = this.iterBytes(chunkSize);
    const readable = Readable.from(iterator, { objectMode: false });
    readable.once('close', () => { iterator.return(undefined).catch(() => {}); });
    return readable;
  }

  /** Releases the native stream (and the one-shot session that produced it). */
  async close() {
    const stream = this._stream;
    const owner = this._owner;
    this._owner = null;
    // tamamo_stream_close also aborts a read in progress
    if (stream !== null) await stream.close();
    if (owner !== null) await owner.close();
  }

  toString() { return `<Response [${this.status}] ${Math.round(this.elapsed)}ms>`; }

  [Symbol.for('nodejs.util.inspect.custom')]() { return this.toString(); }
}

/** A Response from a native result (tamamo/__init__.py _parseResponse). */
function parseResponse(result, body, requestUrl, elapsed, method) {
  let content = body;
  if (!content) {
    let text = result.body || '';
    if (typeof text === 'string' && text.startsWith('data:') && text.includes(';base64,')) text = text.split(';base64,')[1];
    content = Buffer.from(typeof text === 'string' ? text : '', 'base64');
  }
  const history = (result.history || []).map(historyResponse);
  return new Response({
    status: Number(result.status || 0), headers: result.headers || {}, cookies: result.cookies || {}, content,
    url: result.target || requestUrl, usedProtocol: result.usedProtocol || '', history, elapsed, method,
  });
}

/** One followed redirect: status, headers, Set-Cookie values and body (empty above 64 KiB). */
function historyResponse(item) {
  return new Response({
    status: Number(item.status || 0), headers: item.headers || {}, cookies: item.cookies || {},
    content: item.body ? Buffer.from(item.body, 'base64') : Buffer.alloc(0), url: item.url || '',
    usedProtocol: item.usedProtocol || '', history: [], elapsed: Number(item.elapsed || 0) * 1000, method: item.method || null,
  });
}

module.exports = { Response, ResponseHeaders, NativeStream, parseResponse, historyResponse, charsetOf };
