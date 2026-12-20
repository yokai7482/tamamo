// ESM entry: the CommonJS module's exports, named.
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const tamamo = require('./index.js');

export default tamamo;
export const {
  Session, Response, ResponseHeaders, Headers, CookieJar, TimeoutConfig, Retry, Profiles,
  ALL_IDENTIFIERS, ALL_CLIENT_OS, ALL_HEADER_STYLES, profiles, find, defaultHeaders, encodeMultipart,
  chooseBoundary, describe, request, get, head, post, put, patch, options, libraryPath, libraryCandidates, version,
  TLSClientError, RequestError, SessionConfigurationError, InvalidRequestError, RequestCancelled, ConnectError,
  ProxyError, TLSError, ProtocolError, ConnectionClosed, Timeout, ConnectTimeout, ReadTimeout, WriteTimeout,
  ResponseTooLarge, StreamClosed, HTTPStatusError, TooManyRedirects, WebSocketError, WebSocketHandshakeError,
  WebSocketClosed, WebSocket,
} = tamamo;
const del = tamamo.delete;
export { del as delete };
