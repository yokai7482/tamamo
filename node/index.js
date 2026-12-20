'use strict';
// tamamo for Node.js: the public API. The native library loads on the first request.

const errors = require('./lib/errors');
const profiles = require('./lib/profiles');
const session = require('./lib/session');
const { Response, ResponseHeaders } = require('./lib/response');
const { Headers } = require('./lib/headers');
const { CookieJar } = require('./lib/cookies');
const { TimeoutConfig, Retry } = require('./lib/options');
const multipart = require('./lib/multipart');
const native = require('./lib/native');
const { WebSocket } = require('./lib/websocket');

const { Session, describe } = session;

/** One request on a session of its own (session and request options in one object). */
function request(method, url, options) { return session.request(method, url, options); }

function get(url, options) { return request('GET', url, options); }
function head(url, options) { return request('HEAD', url, options); }
function post(url, options) { return request('POST', url, options); }
function put(url, options) { return request('PUT', url, options); }
function patch(url, options) { return request('PATCH', url, options); }
function del(url, options) { return request('DELETE', url, options); }
function options(url, opts) { return request('OPTIONS', url, opts); }

/** Every profile name, sorted as in Python's ALL_IDENTIFIERS. */
function profileNames() { return [...profiles.ALL_IDENTIFIERS]; }

/** The baseline headers of a profile (a Headers object, in wire order). */
function defaultHeaders(profile, clientOs = null, headerStyle = null) {
  return profiles.defaultHeaders(profile, clientOs, headerStyle);
}

/** multipart/form-data: [body, contentType] of fields and files. */
function encodeMultipart(fields = null, files = null, boundary = null) {
  return multipart.encodeMultipart(fields, files, boundary);
}

/** The path of the native library this process uses (loads it). */
function libraryPath() { return native.native().file; }

/** The paths searched for the native library, in order: [{ path, source }]. */
function libraryCandidates() { return native.libraryCandidates(); }

module.exports = {
  Session,
  Response,
  ResponseHeaders,
  Headers,
  CookieJar,
  TimeoutConfig,
  Retry,
  Profiles: profiles.Profiles,
  ALL_IDENTIFIERS: profiles.ALL_IDENTIFIERS,
  ALL_CLIENT_OS: profiles.ALL_CLIENT_OS,
  ALL_HEADER_STYLES: profiles.ALL_HEADER_STYLES,
  profiles: profileNames,
  find: profiles.find,
  defaultHeaders,
  encodeMultipart,
  chooseBoundary: multipart.chooseBoundary,
  describe,
  request,
  get,
  head,
  post,
  put,
  patch,
  delete: del,
  options,
  libraryPath,
  libraryCandidates,
  /** The package version (Python's tamamo.__version__). */
  version: require('./package.json').version,
  TLSClientError: errors.TLSClientError,
  RequestError: errors.RequestError,
  SessionConfigurationError: errors.SessionConfigurationError,
  InvalidRequestError: errors.InvalidRequestError,
  RequestCancelled: errors.RequestCancelled,
  ConnectError: errors.ConnectError,
  ProxyError: errors.ProxyError,
  TLSError: errors.TLSError,
  ProtocolError: errors.ProtocolError,
  ConnectionClosed: errors.ConnectionClosed,
  Timeout: errors.Timeout,
  ConnectTimeout: errors.ConnectTimeout,
  ReadTimeout: errors.ReadTimeout,
  WriteTimeout: errors.WriteTimeout,
  ResponseTooLarge: errors.ResponseTooLarge,
  StreamClosed: errors.StreamClosed,
  HTTPStatusError: errors.HTTPStatusError,
  TooManyRedirects: errors.TooManyRedirects,
  WebSocketError: errors.WebSocketError,
  WebSocketHandshakeError: errors.WebSocketHandshakeError,
  WebSocketClosed: errors.WebSocketClosed,
  WebSocket,
};
