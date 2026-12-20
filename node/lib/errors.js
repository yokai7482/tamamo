'use strict';
// Exception classes of the Python package (tamamo/__init__.py, tamamo/websocket.py) as
// Error subclasses with the same names. JavaScript has single inheritance: the classes
// that Python derives from two bases (ConnectTimeout is a Timeout and a ConnectError,
// WebSocketClosed a WebSocketError and a ConnectionClosed) extend the first one and
// answer `instanceof` for the second through Symbol.hasInstance.

class TLSClientError extends Error {
  constructor(message = '', options = undefined) {
    super(message, options);
    this.name = new.target.name;
  }
}

class RequestError extends TLSClientError {
  /**
   * kind names the failure class, stage where it happened (connect / write / read / body /
   * request). detail is the native message (credentials removed), cause a NativeError of it.
   */
  constructor(message = '', { kind = 'request', stage = null, method = null, url = null, elapsed = null,
    requestId = null, retryable = false, detail = null, response = null, cause = undefined } = {}) {
    super(message, cause === undefined ? undefined : { cause });
    this.kind = kind;
    this.stage = stage;
    this.method = method;
    this.url = url;
    this.elapsed = elapsed;
    this.requestId = requestId;
    this.retryable = retryable;
    this.detail = detail === null || detail === undefined ? message : detail;
    this.response = response;
    this.attempts = 1;
  }
}

class SessionConfigurationError extends TLSClientError {}
class InvalidRequestError extends RequestError {}
class RequestCancelled extends RequestError {}
class ConnectError extends RequestError {}
class ProxyError extends ConnectError {}
class TLSError extends ConnectError {}
class ProtocolError extends ConnectError {}
class ConnectionClosed extends RequestError {}
class Timeout extends RequestError {}
class ConnectTimeout extends Timeout {}
class ReadTimeout extends Timeout {}
class WriteTimeout extends Timeout {}
class ResponseTooLarge extends RequestError {}
class StreamClosed extends RequestError {}
class HTTPStatusError extends RequestError {}
class TooManyRedirects extends RequestError {}

class WebSocketError extends RequestError {}
class WebSocketHandshakeError extends WebSocketError {}
class WebSocketClosed extends WebSocketError {
  constructor(message = '', options = {}) {
    super(message, { kind: 'connection_closed', ...options });
    this.code = options.code === undefined ? null : options.code;
    this.reason = options.reason === undefined ? '' : options.reason;
  }
}

/** Native (Go) error text, the `cause` of a public error. */
class NativeError extends Error {
  constructor(message) {
    super(message);
    this.name = 'NativeError';
  }
}

// second bases: instanceof follows them like Python's isinstance
function alsoInstance(base, ...extra) {
  const own = Function.prototype[Symbol.hasInstance];
  Object.defineProperty(base, Symbol.hasInstance, {
    value(instance) {
      if (own.call(this, instance)) return true;
      return this === base && extra.some((cls) => own.call(cls, instance));
    },
  });
}
alsoInstance(ConnectError, ConnectTimeout);
alsoInstance(ConnectionClosed, WebSocketClosed);

const ERROR_KINDS = {
  timeout: Timeout, connect_timeout: ConnectTimeout, read_timeout: ReadTimeout,
  write_timeout: WriteTimeout, connect: ConnectError, dns: ConnectError, proxy: ProxyError,
  tls: TLSError, connection_closed: ConnectionClosed, cancelled: RequestCancelled,
  body_too_large: ResponseTooLarge, invalid_request: InvalidRequestError,
  configuration: InvalidRequestError, stream_closed: StreamClosed, protocol: ProtocolError,
  too_many_redirects: TooManyRedirects,
};
const RETRYABLE = new Set(['timeout', 'connect_timeout', 'read_timeout', 'write_timeout', 'connect', 'dns',
  'proxy', 'connection_closed']);

// up to the last @ of the authority: a password may hold another @
const USERINFO = /\b([a-z][a-z0-9+.-]*:\/\/)[^\s/?#]*@/gi;
const AUTH_WORDS = 'challenge|message|authentication|authenticate|authenticates|negotiate|realm|tokens?'
  + '|and|or|with|without|only|from|the|under|against|is|in|goes|answers?';
const AUTH_VALUE = new RegExp('\\b([Bb][Aa][Ss][Ii][Cc]|[Bb][Ee][Aa][Rr][Ee][Rr]|[Nn][Tt][Ll][Mm]'
  + '|[Nn][Ee][Gg][Oo][Tt][Ii][Aa][Tt][Ee])\\s+'
  + `(?!(?:${caseless(AUTH_WORDS)})(?![A-Za-z0-9._~+/-]))[A-Za-z0-9._~+/=-]+`, 'g');

// (?i:...) of Python for a part of the pattern: every letter as [xX]
function caseless(text) {
  return text.replace(/[a-z]/g, (c) => `[${c}${c.toUpperCase()}]`);
}

/** Drop credentials from URLs (scheme://user:pass@) and Basic/Bearer/NTLM tokens. */
function redact(text) {
  return String(text).replace(USERINFO, '$1***@').replace(AUTH_VALUE, '$1 ***');
}

/** A URL without its user info (for messages and error attributes). */
function safeUrl(url) {
  if (!url) return url;
  let parsed;
  try { parsed = new URL(url); } catch { return redact(url); }
  if (!parsed.username && !parsed.password) {
    // "http://@host/": an empty user info is still one
    const authority = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(url);
    if (!authority || !authority[1].includes('@')) return url;
  }
  const scheme = /^[a-z][a-z0-9+.-]*:/i.exec(url)[0];
  const rest = url.slice(scheme.length + 2);
  const end = rest.search(/[/?#]/);
  const authority = end < 0 ? rest : rest.slice(0, end);
  const hostPort = authority.slice(authority.lastIndexOf('@') + 1);
  return `${scheme}//${hostPort}${end < 0 ? '' : rest.slice(end)}`;
}

/** The public error of a failed native result (status 0). */
function errorFromResult(result, method = null, url = null) {
  const kind = String(result.errorKind || 'request');
  const detail = redact(String(result.body || 'request failed'));
  const safe = safeUrl(url);
  const message = method && safe ? `${detail} [${method} ${safe}]` : detail;
  const cause = new NativeError(detail);
  if (kind === 'session_configuration') {
    // a redirect hop that its route cannot carry (native/route.go)
    return new SessionConfigurationError(message, { cause });
  }
  const Cls = ERROR_KINDS[kind] || RequestError;
  const error = new Cls(message, {
    kind, stage: result.errorStage === undefined ? null : result.errorStage, method, url: safe,
    // the library reports seconds; milliseconds here, as Response.elapsed
    elapsed: typeof result.elapsed === 'number' ? result.elapsed * 1000 : null,
    requestId: result.requestId === undefined ? null : result.requestId,
    retryable: RETRYABLE.has(kind) && result.errorFinal !== true, detail, cause,
  });
  // a failure while connecting sent nothing, unless redirects were already followed
  Object.defineProperty(error, '_sent', {
    value: result.errorStage !== 'connect' || Boolean(result.redirects), writable: true, enumerable: false,
  });
  return error;
}

module.exports = {
  TLSClientError, RequestError, SessionConfigurationError, InvalidRequestError, RequestCancelled,
  ConnectError, ProxyError, TLSError, ProtocolError, ConnectionClosed, Timeout, ConnectTimeout,
  ReadTimeout, WriteTimeout, ResponseTooLarge, StreamClosed, HTTPStatusError, TooManyRedirects,
  WebSocketError, WebSocketHandshakeError, WebSocketClosed, NativeError,
  ERROR_KINDS, RETRYABLE, redact, safeUrl, errorFromResult,
};
