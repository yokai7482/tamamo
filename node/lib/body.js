'use strict';
// Request bodies, query strings and per-request cookies (tamamo/__init__.py: _encodeBody,
// _urlencode, _query, _cookiesFor, _Upload).

const crypto = require('node:crypto');
const { InvalidRequestError } = require('./errors');
const { CookieJar } = require('./cookies');
const { encodeMultipart, resolveFiles, FieldError, isForm } = require('./multipart');
const native = require('./native');
const threads = require('./threads');

const SAFE = new Uint8Array(256);
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-~') SAFE[c.charCodeAt(0)] = 1;

function invalid(message) {
  return new InvalidRequestError(message, { kind: 'invalid_request' });
}

function isBytes(value) {
  return value instanceof Uint8Array || value instanceof ArrayBuffer || ArrayBuffer.isView(value);
}

function toBuffer(value) {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof ArrayBuffer) return Buffer.from(value);
  return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
}

function isBlob(value) {
  return typeof Blob !== 'undefined' && value instanceof Blob;
}

/** A source of chunks: a Readable, an async iterable or an iterable that is not a string or bytes. */
function isChunkSource(value) {
  if (value === null || typeof value !== 'object' || isBytes(value)) return false;
  if (typeof value[Symbol.asyncIterator] === 'function') return true;
  if (typeof value.getReader === 'function') return true; // a web ReadableStream
  return typeof value[Symbol.iterator] === 'function' && !Array.isArray(value) && !(value instanceof Map)
    && !(value instanceof URLSearchParams);
}

/** urllib's quote_plus: bytes as they are, strings as UTF-8; space as "+". */
function quotePlus(value) {
  const bytes = isBytes(value) ? toBuffer(value) : Buffer.from(String(value), 'utf8');
  let out = '';
  for (const b of bytes) {
    if (SAFE[b]) out += String.fromCharCode(b);
    else if (b === 0x20) out += '+';
    else out += `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
  }
  return out;
}

/** [name, value] pairs of an object, a Map, URLSearchParams or a list of pairs. */
function pairsOf(name, value) {
  let entries;
  if (value instanceof Map || value instanceof URLSearchParams) entries = [...value.entries()];
  else if (Array.isArray(value)) entries = value;
  else if (value !== null && typeof value === 'object') entries = Object.entries(value);
  else throw invalid(`${name} must be an object, a Map or a list of [name, value] pairs`);
  for (const pair of entries) {
    if (!Array.isArray(pair) || pair.length !== 2) throw invalid(`${name} must be an object, a Map or a list of [name, value] pairs`);
  }
  return entries;
}

/**
 * A form or a query string from pairs, as requests encodes them: an array value repeats
 * the name, null and undefined values are left out.
 */
function urlencode(name, value) {
  const parts = [];
  for (const [key, values] of pairsOf(name, value)) {
    const list = Array.isArray(values) ? values : [values];
    for (const item of list) {
      if (item === null || item === undefined) continue;
      parts.push(`${quotePlus(key)}=${quotePlus(item)}`);
    }
  }
  return parts.join('&');
}

/** The query string of params: a string as it is, else encoded pairs. */
function query(params) {
  if (typeof params === 'string') return params;
  if (isBytes(params)) {
    const text = toBuffer(params);
    if (text.some((b) => b > 0x7f)) throw invalid('params as bytes must be ASCII; pass a string or an object');
    return text.toString('latin1');
  }
  if (params instanceof URLSearchParams) return params.toString();
  if (params === null || typeof params !== 'object') {
    throw invalid(`params must be an object, a Map, URLSearchParams, a list of [name, value] pairs, or a string; got ${typeof params}`);
  }
  return urlencode('params', params);
}

/** url with params appended before the fragment (requests' rules for "?" and "&"). */
function withQuery(url, params) {
  const text = params === null || params === undefined || params === '' ? '' : query(params);
  if (!text) return url;
  const hashAt = url.indexOf('#');
  const base = hashAt < 0 ? url : url.slice(0, hashAt);
  const rest = hashAt < 0 ? '' : url.slice(hashAt);
  const queryAt = base.indexOf('?');
  const joint = queryAt >= 0 && base.slice(queryAt + 1) ? '&' : queryAt >= 0 ? '' : '?';
  return base + joint + text + rest;
}

/** name -> value of the per-request cookies for url (a jar, an object, a Map or a list of cookies). */
function cookiesFor(cookies, url) {
  if (cookies === null || cookies === undefined) return {};
  if (typeof cookies === 'string' || isBytes(cookies)) {
    throw invalid('cookies must be an object, a CookieJar, or a list of cookies; got a string (a Cookie header goes into headers)');
  }
  if (cookies instanceof CookieJar) return cookies.toDict({ url });
  if (cookies instanceof Map) return Object.fromEntries([...cookies].map(([k, v]) => [String(k), String(v)]));
  if (!Array.isArray(cookies) && typeof cookies === 'object') {
    return Object.fromEntries(Object.entries(cookies).map(([k, v]) => [k, String(v)]));
  }
  try { return new CookieJar(cookies).toDict({ url }); } catch (error) {
    throw invalid(`cookies must be an object, a CookieJar, or a list of cookies: ${error.message}`);
  }
}

function setDefault(headers, name, value) {
  if (!headers.has(name)) headers.set(name, value);
}

/**
 * A streamed request body (tamamo/__init__.py _Upload): chunks of an async iterable fed to
 * the native upload while the request reads them; length -1 = unknown (chunked).
 */
class Upload {
  constructor(source, length = -1) {
    this.id = crypto.randomUUID().replace(/-/g, '');
    this.source = source;
    this.length = length;
    this.started = false;
    this.error = null;
    this.stopped = false;
    this.feeding = null;
    this.sent = 0;
  }

  /** Opens the native upload and starts feeding it (once). */
  start() {
    if (this.started) throw invalid('request body: a stream or iterator body can be sent once');
    this.started = true;
    native.uploadOpen(this.id);
    native.track('upload', this.id); // the exit hook ends a write that waits (lib/native.js)
    this.feeding = this.feed();
  }

  async feed() {
    let message = null;
    let iterator = null;
    try {
      iterator = chunksOf(this.source);
      for await (const chunk of iterator) {
        if (this.stopped) break;
        const data = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : isBytes(chunk) ? toBuffer(chunk) : null;
        if (data === null) throw new TypeError(`request body chunks must be strings or bytes, got ${chunk === null ? 'null' : typeof chunk}`);
        if (!data.length) continue;
        // blocks (in a thread of lib/threads.js) until the request has read the chunk
        const status = await threads.run('int', 'tamamo_upload_write', [this.id, data, data.length]);
        if (status !== 0) { this.stopped = true; break; }
        this.sent += data.length;
      }
    } catch (error) {
      this.error = error;
      message = `${error && error.name ? error.name : 'Error'}: ${error && error.message !== undefined ? error.message : String(error)}`;
    } finally {
      if (iterator && typeof iterator.return === 'function' && (this.stopped || this.error)) {
        try { await iterator.return(); } catch { /* the source is abandoned anyway */ }
      }
    }
    try { native.uploadClose(this.id, message); } catch { /* released below */ }
    native.untrack('upload', this.id);
  }

  /** Releases the native upload; stops feeding. */
  release() {
    if (!this.started || this.stopped === 'released') return;
    this.stopped = 'released';
    native.untrack('upload', this.id);
    try { native.uploadRelease(this.id); } catch { /* nothing left to release */ }
  }

  summary() {
    return { stream: true, length: this.length };
  }
}

/** An async iterator of the chunks of a Readable, a web ReadableStream, a Blob or an iterable. */
function chunksOf(source) {
  if (isBlob(source)) return chunksOf(source.stream());
  if (typeof source[Symbol.asyncIterator] === 'function') return source[Symbol.asyncIterator]();
  if (typeof source.getReader === 'function') {
    const reader = source.getReader();
    return {
      async next() { return reader.read(); },
      async return() { await reader.cancel(); return { done: true, value: undefined }; },
      [Symbol.asyncIterator]() { return this; },
    };
  }
  const iterator = source[Symbol.iterator]();
  return {
    async next() { return iterator.next(); },
    async return() { if (iterator.return) iterator.return(); return { done: true, value: undefined }; },
    [Symbol.asyncIterator]() { return this; },
  };
}

const BLOB_INLINE = 1 << 20;

/**
 * The body of one request: { body: string | Buffer | Upload | null, byte } and the
 * Content-Type it implies (set on headers unless they have one). layer: the okhttp /
 * urlconnection styles, where raw bytes get no implicit Content-Type; rawType false:
 * the caller removed Content-Type (headers: { 'Content-Type': null }).
 */
async function encodeBody({ body, json, form, files }, headers, { layer = false, rawType = true } = {}) {
  const given = [['body', body], ['json', json], ['form', form]].filter(([, v]) => v !== undefined).map(([k]) => k);
  // as in requests, empty files are no files
  const hasFiles = files === undefined || files === null ? false
    : files instanceof Map ? files.size > 0
      : Array.isArray(files) ? files.length > 0
        : typeof files === 'object' ? Object.keys(files).length > 0 : true;
  if (given.length > 1) throw invalid(`pass one of body, json and form, not ${given.join(' and ')}`);
  if (hasFiles) {
    if (body !== undefined || json !== undefined) throw invalid('files cannot be combined with body or json; pass the other fields in form');
    if (form !== undefined && form !== null && !isForm(form)) {
      throw invalid('form with files must be an object or a list of [name, value] pairs, the fields of the multipart body');
    }
    let resolved;
    try { resolved = await resolveFiles(files); } catch (error) {
      if (error instanceof InvalidRequestError) throw error;
      throw invalid(`files: ${error.message}`);
    }
    let encoded;
    try { encoded = encodeMultipart(form === undefined ? null : form, resolved); } catch (error) {
      if (error instanceof FieldError) throw invalid(`${error.argument === 'data' ? 'form with files' : 'files'}: ${error.message}`);
      throw invalid(`files: ${error.message}`);
    }
    const [data, contentType] = encoded;
    setDefault(headers, 'Content-Type', contentType);
    return { body: toBuffer(data), byte: true };
  }
  if (json !== undefined) {
    setDefault(headers, 'Content-Type', 'application/json');
    const text = JSON.stringify(json);
    if (text === undefined) throw invalid(`json: ${typeof json} cannot be encoded as JSON`);
    return { body: text, byte: false };
  }
  if (form !== undefined && form !== null) {
    const text = urlencode('form', form);
    if (!text) return { body: null, byte: false };
    setDefault(headers, 'Content-Type', 'application/x-www-form-urlencoded');
    return { body: text, byte: false };
  }
  if (body === undefined || body === null) return { body: null, byte: false };
  if (typeof body === 'string') return { body: body || null, byte: false };
  if (body instanceof URLSearchParams) {
    const text = body.toString();
    if (!text) return { body: null, byte: false };
    setDefault(headers, 'Content-Type', 'application/x-www-form-urlencoded;charset=UTF-8');
    return { body: text, byte: false };
  }
  const octet = () => { if (!layer && rawType) setDefault(headers, 'Content-Type', 'application/octet-stream'); };
  if (isBytes(body)) {
    const data = toBuffer(body);
    if (!data.length) return { body: null, byte: false };
    octet();
    return { body: data, byte: true };
  }
  if (isBlob(body)) {
    if (!body.size) return { body: null, byte: false };
    if (body.type && rawType) setDefault(headers, 'Content-Type', body.type);
    else octet();
    if (body.size <= BLOB_INLINE) return { body: Buffer.from(await body.arrayBuffer()), byte: true };
    return { body: new Upload(body, body.size), byte: true };
  }
  if (isChunkSource(body)) {
    const declared = headers.get('Content-Length');
    let length = -1;
    if (declared !== undefined && declared !== null) {
      const text = String(declared).trim();
      if (!/^[0-9]+$/.test(text) || BigInt(text) >= 1n << 63n) throw invalid(`Content-Length must be an integer, got ${JSON.stringify(declared)}`);
      length = Number(text);
    }
    octet();
    return { body: new Upload(body, length), byte: true };
  }
  throw invalid('body must be a string, a Buffer / TypedArray / ArrayBuffer, a Blob, URLSearchParams, a Readable, '
    + `an async iterable or an iterator of chunks; got ${Array.isArray(body) ? 'an array' : typeof body}`);
}

/** Whether a body is read as it is sent (a stream or an iterator): such a request is not retried. */
function streamed(options) {
  const { body } = options;
  return body !== undefined && body !== null && !isBytes(body) && typeof body !== 'string' && isChunkSource(body);
}

module.exports = {
  quotePlus, urlencode, query, withQuery, cookiesFor, encodeBody, streamed, Upload, chunksOf, isBytes, toBuffer, isBlob,
};
