// Type declarations of the tamamo Node.js package (index.js, index.mjs).

/// <reference types="node" />

import type { Readable } from 'node:stream';

/** A header map: a plain object, a Map, Headers or [name, value] pairs. null removes a default header. */
export type HeadersInit =
  | Record<string, string | null | undefined>
  | Map<string, string | null | undefined>
  | Headers
  | Iterable<readonly [string, string | null | undefined]>;

/** Query parameters: values may be arrays (repeated keys). */
export type ParamsInit =
  | Record<string, string | number | boolean | null | undefined | ReadonlyArray<string | number | boolean>>
  | Map<string, unknown>
  | URLSearchParams
  | Iterable<readonly [string, unknown]>
  | string;

/** Fields of form: or of a multipart form (with files:). */
export type FormInit =
  | Record<string, string | number | Buffer | ReadonlyArray<string | number | Buffer>>
  | Map<string, unknown>
  | Iterable<readonly [string, unknown]>
  | string;

/** The content of an uploaded file. */
export type FileContent = string | Buffer | Uint8Array | Blob | Readable | AsyncIterable<Uint8Array | string>
  | { read(): unknown };

/**
 * A file of a multipart form: its content, or [filename, content, contentType?, headers?]
 * (the Python tuple), or an object. filename undefined: the field name; null: no filename.
 */
export type FileSpec =
  | FileContent
  | readonly [string | null, FileContent, (string | null)?, (Record<string, string> | null)?]
  | { filename?: string | null; content: FileContent; contentType?: string | null; headers?: Record<string, string> | null };

export type FilesInit = Record<string, FileSpec> | Map<string, FileSpec> | Iterable<readonly [string, FileSpec]>;

/** A request body: bytes, text, or a stream (sent as it is read). */
export type BodyInit = string | URLSearchParams | Buffer | Uint8Array | ArrayBuffer | ArrayBufferView | Blob | Readable
  | ReadableStream<Uint8Array> | AsyncIterable<Uint8Array | string> | Iterable<Uint8Array | string>;

/** Cookies to send: name -> value, a Map or a CookieJar. */
export type CookiesInit = Record<string, string> | Map<string, string> | CookieJar
  | Iterable<CookieObject | readonly [string, string]>;

/** Milliseconds (total), [connect, read], a TimeoutConfig or its fields; null: no limit. */
export type TimeoutInit = number | readonly [number | null, number | null] | TimeoutConfig | TimeoutOptions | null;

export interface TimeoutOptions {
  total?: number | null;
  connect?: number | null;
  read?: number | null;
  write?: number | null;
}

export class TimeoutConfig {
  constructor(options?: TimeoutOptions);
  readonly total: number | null;
  readonly connect: number | null;
  readonly read: number | null;
  readonly write: number | null;
}

export interface RetryOptions {
  /** Retries after the first attempt (default 3). */
  total?: number;
  /** ms before the first retry, doubled each time (default 500). */
  backoff?: number;
  /** Upper bound of a wait, ms (default 30000). */
  maxBackoff?: number;
  /** Methods that are retried (default: the idempotent ones); null: every method. */
  methods?: Iterable<string> | null;
  /** Statuses that are retried (default: none). */
  statuses?: Iterable<number>;
  /** Wait as long as a Retry-After header asks (default true). */
  respectRetryAfter?: boolean;
}

export class Retry {
  constructor(options?: RetryOptions);
  readonly total: number;
  readonly backoff: number;
  readonly maxBackoff: number;
  readonly methods: ReadonlySet<string> | null;
  readonly statuses: ReadonlySet<number>;
  readonly respectRetryAfter: boolean;
}

/** Retries: a count, a Retry or its fields. */
export type RetriesInit = number | Retry | RetryOptions | null;

export type HttpVersion = 'auto' | '1.1' | '2' | '3';

export interface SessionOptions {
  /** The client to impersonate, for example 'chrome_160' (see profiles()). Default: the library's default profile. */
  profile?: string | null;
  /** Same as profile (the Python name). */
  clientIdentifier?: string | null;
  /** The operating system of the profile's headers: 'windows', 'macos', 'linux', 'android', 'ios', ... */
  clientOs?: string | null;
  headerStyle?: string | null;
  httpVersion?: HttpVersion;
  forceHttp1?: boolean;
  disableHttp3?: boolean;
  /** Proxy URL for every request: http://, https://, socks5://, socks5h://, socks4://, socks4a://. '' means no proxy. */
  proxy?: string | null;
  proxyAuth?: 'basic' | string;
  proxyVerify?: boolean | string | null;
  proxyCert?: string | readonly [string, string] | null;
  udpProxy?: string | null;
  /** Read HTTP(S)_PROXY, ALL_PROXY and NO_PROXY from the environment (default true). */
  trustEnv?: boolean;
  noProxy?: string | readonly string[] | null;
  timeout?: TimeoutInit;
  retries?: RetriesInit;
  headers?: HeadersInit | null;
  headerOrder?: readonly string[] | null;
  cookies?: CookiesInit | null;
  /** true (system CAs), false (no check) or the path of a PEM CA file. */
  verify?: boolean | string | URL;
  /** Client certificate: the path of a PEM with certificate and key, or [certificate, key]. */
  cert?: string | URL | readonly [string | URL, string | URL] | null;
  randomTlsExtensionOrder?: boolean;
  disableSessionTickets?: boolean;
  tlsResumption?: boolean | null;
  serverNameOverwrite?: string | null;
  localAddress?: string | null;
  /** Host name -> IP address(es), used instead of DNS. */
  resolve?: Record<string, string | readonly string[]> | Map<string, string | readonly string[]> | null;
  /** A DNS-over-HTTPS URL or the IP address of a DNS server. */
  dns?: string | null;
  /**
   * Send the TCP SYN of another OS on every connection ('profile': the profile's OS).
   * Windows only, through the WinDivert 2.2 driver named by TAMAMO_WINDIVERT, in a process
   * that runs as administrator; not with a proxy. See docs/tcp-syn.md.
   */
  tcpSyn?: 'profile' | 'windows' | 'macos' | 'ios' | 'linux' | 'android' | null;
  maxContentSize?: number | null;
  ja3String?: string | null;
  supportedSignatureAlgorithms?: readonly string[] | null;
  keyShareCurves?: readonly string[] | null;
  keyShareData?: unknown;
  supportedVersions?: readonly string[] | null;
  alpnProtocols?: readonly string[] | null;
  alpsProtocols?: readonly string[] | null;
  certCompressionAlgos?: readonly string[] | null;
  trustAnchorsPayload?: unknown;
  h2Settings?: Record<string, number> | null;
  h2SettingsOrder?: readonly string[] | null;
  connectionFlow?: number;
  pseudoHeaderOrder?: readonly string[] | null;
  priorityFrames?: unknown;
  headerPriority?: unknown;
  fillCustomWithChromeDefaults?: boolean;
  tlsExtensionOrder?: readonly (string | number)[] | null;
  echConfigList?: string | Buffer | null;
  grease?: boolean | null;
  pskMode?: string | null;
  keepAlpn?: boolean;
}

export interface RequestOptions {
  params?: ParamsInit | null;
  /** Raw body: text (UTF-8), bytes, or a stream for a streamed upload. */
  body?: BodyInit | null;
  /** A value sent as JSON. */
  json?: unknown;
  /** application/x-www-form-urlencoded fields, or the fields of a multipart form with files. */
  form?: FormInit | null;
  /** Files: the body becomes multipart/form-data. */
  files?: FilesInit | null;
  headers?: HeadersInit | null;
  cookies?: CookiesInit | null;
  timeout?: TimeoutInit;
  proxy?: string | null;
  allowRedirects?: boolean;
  headerOrder?: readonly string[] | null;
  hostOverride?: string | null;
  /** Return once the headers arrive; read the body with the response's iterator or stream(). */
  stream?: boolean;
  maxContentSize?: number | null;
  retries?: RetriesInit;
  signal?: AbortSignal | null;
}

/** Options of the top-level request(): session options and request options together. */
export type OneShotOptions = SessionOptions & RequestOptions;

export interface WebSocketOptions {
  headers?: HeadersInit | null;
  cookies?: CookiesInit | null;
  params?: ParamsInit | null;
  subprotocols?: readonly string[] | null;
  /** Default: the URL's origin; null leaves the Origin header out. */
  origin?: string | null;
  /** permessage-deflate (default true). */
  compression?: boolean;
  timeout?: TimeoutInit;
  proxy?: string | null;
  /** Bytes after inflating (default 64 MiB); null: no limit. */
  maxMessageSize?: number | null;
  /** Messages read ahead of receive() (default 16). */
  maxQueue?: number;
  signal?: AbortSignal | null;
}

/** Case-insensitive header map that keeps insertion (wire) order. */
export class Headers implements Iterable<[string, string]> {
  constructor(...sources: Array<HeadersInit | null | undefined>);
  readonly size: number;
  get(name: string): string | undefined;
  get<T>(name: string, defaultValue: T): string | T;
  set(name: string, value: string | null): void;
  has(name: string): boolean;
  delete(name: string): boolean;
  pop(name: string, defaultValue?: unknown): string | unknown;
  setdefault(name: string, defaultValue?: string | null): string | null;
  update(...sources: Array<HeadersInit | null | undefined>): void;
  clear(): void;
  copy(): Headers;
  keys(): IterableIterator<string>;
  values(): IterableIterator<string>;
  entries(): IterableIterator<[string, string]>;
  forEach(callback: (value: string, name: string, headers: Headers) => void, thisArg?: unknown): void;
  toJSON(): Record<string, string>;
  [Symbol.iterator](): IterableIterator<[string, string]>;
}

/** Response headers: case-insensitive, every value of a repeated header kept. */
export class ResponseHeaders implements Iterable<[string, string]> {
  constructor(source?: Record<string, string | string[]>);
  readonly size: number;
  /** The values of name joined with ", "; null when absent. */
  get(name: string): string | null;
  /** Every value of name. */
  getAll(name: string): string[];
  /** Every Set-Cookie value. */
  getSetCookie(): string[];
  has(name: string): boolean;
  keys(): IterableIterator<string>;
  values(): IterableIterator<string>;
  entries(): IterableIterator<[string, string]>;
  forEach(callback: (value: string, name: string, headers: ResponseHeaders) => void, thisArg?: unknown): void;
  /** name -> every value, as the library returned them. */
  raw(): Record<string, string[]>;
  toJSON(): Record<string, string>;
  [Symbol.iterator](): IterableIterator<[string, string]>;
}

export class Response implements AsyncIterable<Buffer> {
  readonly status: number;
  /** Same as status (the Python name). */
  readonly statusCode: number;
  /** The reason phrase of the status ("OK", "Not Found"). */
  readonly statusText: string;
  readonly ok: boolean;
  readonly isRedirect: boolean;
  readonly headers: ResponseHeaders;
  /** name -> value of the cookies this response (and its redirects) set. */
  readonly cookies: Record<string, string>;
  /** The final URL, after redirects. */
  readonly url: string;
  readonly method: string | null;
  /** The protocol as the library reports it: "HTTP/1.1", "HTTP/2.0", "HTTP/3.0". */
  readonly usedProtocol: string;
  /** "1.1", "2" or "3". */
  readonly httpVersion: string;
  /** The followed redirects, oldest first. */
  readonly history: Response[];
  /** Milliseconds from sending the request to the response headers. */
  readonly elapsed: number;
  /** How many times the request was sent (retries). */
  readonly attempts: number;
  readonly requestId: string | null;
  readonly fingerprint: Record<string, unknown> | null;
  readonly connectionInfo: Record<string, unknown> | null;
  /** The charset of text() when Content-Type names none (default "utf-8"). */
  encoding: string;
  /** True once a streamed body is read or closed. */
  readonly bodyUsed: boolean;
  /** The body (not for stream: true responses before they are read). */
  readonly content: Buffer;
  bytes(): Promise<Buffer>;
  arrayBuffer(): Promise<ArrayBuffer>;
  text(): Promise<string>;
  json<T = any>(): Promise<T>;
  /** Throws HTTPStatusError when the status is outside 200-399; returns the response otherwise. */
  raiseForStatus(): this;
  iterBytes(chunkSize?: number): AsyncGenerator<Buffer>;
  iterText(chunkSize?: number): AsyncGenerator<string>;
  /** The body as a Readable stream. */
  stream(chunkSize?: number): Readable;
  /** Releases a streamed body that is not read to the end. */
  close(): Promise<void>;
  [Symbol.asyncIterator](): AsyncGenerator<Buffer>;
}

/** A cookie object as accepted by CookieJar.update() (browser / Playwright export shape). */
export interface CookieObject {
  name: string;
  value: string;
  domain?: string;
  path?: string;
  expires?: number | null;
  secure?: boolean;
  httpOnly?: boolean;
  sameSite?: string | null;
  hostOnly?: boolean;
}

export interface JarCookie {
  readonly name: string;
  readonly value: string;
  readonly domain: string;
  readonly path: string;
  readonly expires: number | null;
  readonly secure: boolean;
  readonly httpOnly: boolean;
  readonly sameSite: string | null;
  readonly hostOnly: boolean;
}

export interface CookieScope {
  domain?: string | null;
  path?: string | null;
}

export interface SetCookieOptions {
  domain?: string;
  path?: string;
  expires?: number | null;
  secure?: boolean;
  httpOnly?: boolean;
  sameSite?: string | null;
  hostOnly?: boolean;
}

export type CookieFileFormat = 'json' | 'netscape' | 'playwright' | string;

/** Cookies by (name, domain, path); a cookie without a domain goes to every host. */
export class CookieJar implements Iterable<JarCookie> {
  constructor(initial?: CookiesInit | null);
  static fromFile(source: string | URL, options?: { format?: CookieFileFormat | null }): CookieJar;
  readonly size: number;
  set(name: string, value: string, options?: SetCookieOptions): void;
  get(name: string, defaultValue?: string | null, scope?: CookieScope): string | null;
  getCookie(name: string, scope?: CookieScope): JarCookie | null;
  /** The cookie name of domain and path (the most specific match), or null. */
  find(name: string, domain?: string | null, path?: string | null): JarCookie | null;
  has(name: string): boolean;
  remove(name: string, scope?: CookieScope): void;
  clearDomain(domain: string): void;
  clear(): void;
  update(values: CookiesInit | string, options?: { domain?: string }): void;
  /** Adds the cookies of a Cookie header ("a=1; b=2"). */
  load(header: string, options?: { domain?: string }): void;
  loadFile(source: string | URL, options?: { format?: CookieFileFormat | null }): void;
  save(target: string | URL, options?: { format?: CookieFileFormat | null }): void;
  export(options?: { format?: CookieFileFormat; expired?: boolean }): unknown;
  /** name -> value, optionally of one domain or of the cookies a URL gets. */
  toDict(options?: { domain?: string | null; url?: string | null }): Record<string, string>;
  /** The Cookie header value a request to url would carry. */
  forUrl(url: string): string;
  snapshot(): JarCookie[];
  [Symbol.iterator](): IterableIterator<JarCookie>;
}

export class WebSocket implements AsyncIterable<string | Buffer> {
  readonly url: string;
  /** The handshake's 101 response, or its 200 over HTTP/2 (RFC 8441). */
  readonly response: Response;
  readonly subprotocol: string | null;
  readonly extensions: string | null;
  readonly closeCode: number | null;
  readonly closeReason: string;
  readonly closed: boolean;
  /** Sends a text (string) or binary message. */
  send(message: string | Buffer | Uint8Array | ArrayBuffer | ArrayBufferView): Promise<void>;
  ping(data?: string | Buffer | Uint8Array): Promise<void>;
  /** The next message: string (text) or Buffer (binary). ReadTimeout after timeoutMs, WebSocketClosed once closed. */
  receive(timeoutMs?: number | null): Promise<string | Buffer>;
  recv(timeoutMs?: number | null): Promise<string | Buffer>;
  close(code?: number, reason?: string, timeoutMs?: number): Promise<void>;
  /** Messages until a normal close; other closes throw WebSocketClosed. */
  [Symbol.asyncIterator](): AsyncGenerator<string | Buffer>;
}

export class Session {
  constructor(options?: SessionOptions);
  /** The profile name. */
  readonly profile: string;
  readonly clientIdentifier: string;
  readonly clientOs: string | null;
  /** The OS whose TCP SYN the connections send (tcpSyn), or null for this host's own. */
  readonly tcpSyn: 'windows' | 'macos' | 'ios' | 'linux' | 'android' | null;
  readonly httpVersion: HttpVersion;
  /** The proxy as scheme://host:port, without its user name and password. */
  readonly proxy: string | null;
  readonly timeout: TimeoutConfig;
  readonly retries: Retry;
  readonly verify: boolean | string;
  readonly trustEnv: boolean;
  readonly closed: boolean;
  /** Default headers of every request (wire order). */
  headers: Headers;
  readonly cookies: CookieJar;
  /** The fingerprint of the last request, when the library reported one. */
  readonly lastFingerprint: Record<string, unknown> | null;
  request(method: string, url: string | URL, options?: RequestOptions): Promise<Response>;
  get(url: string | URL, options?: RequestOptions): Promise<Response>;
  head(url: string | URL, options?: RequestOptions): Promise<Response>;
  post(url: string | URL, options?: RequestOptions): Promise<Response>;
  put(url: string | URL, options?: RequestOptions): Promise<Response>;
  patch(url: string | URL, options?: RequestOptions): Promise<Response>;
  delete(url: string | URL, options?: RequestOptions): Promise<Response>;
  options(url: string | URL, options?: RequestOptions): Promise<Response>;
  websocket(url: string | URL, options?: WebSocketOptions): Promise<WebSocket>;
  /** New TLS connections on the next request. */
  resetConnection(): void;
  /** Closes the session; running requests get grace ms (null: wait), then are cancelled. */
  close(grace?: number | null): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

export interface ErrorOptions {
  cause?: unknown;
  kind?: string | null;
  stage?: string | null;
  method?: string | null;
  url?: string | null;
  elapsed?: number | null;
  requestId?: string | null;
  retryable?: boolean;
  detail?: string | null;
  response?: Response | null;
}

/** The base class of every tamamo error. */
export class TLSClientError extends Error {
  constructor(message?: string, options?: ErrorOptions);
}
export class SessionConfigurationError extends TLSClientError {}
/** An error of a request; the fields come from the library. */
export class RequestError extends TLSClientError {
  /** The library's error kind: 'timeout', 'connect', 'tls', 'proxy', 'cancelled', ... */
  kind: string | null;
  /** Where it failed: 'connect', 'tls', 'write', 'read', ... */
  stage: string | null;
  method: string | null;
  /** The URL without its user and password. */
  url: string | null;
  /** Milliseconds until the error, as the library measured it. */
  elapsed: number | null;
  requestId: string | null;
  retryable: boolean;
  detail: string;
  response: Response | null;
  attempts: number;
}
export class InvalidRequestError extends RequestError {}
export class RequestCancelled extends RequestError {}
export class ConnectError extends RequestError {}
export class ProxyError extends ConnectError {}
export class TLSError extends ConnectError {}
export class ProtocolError extends ConnectError {}
export class ConnectionClosed extends RequestError {}
export class Timeout extends RequestError {}
/** Also `instanceof ConnectError`. */
export class ConnectTimeout extends Timeout {}
export class ReadTimeout extends Timeout {}
export class WriteTimeout extends Timeout {}
export class ResponseTooLarge extends RequestError {}
export class StreamClosed extends RequestError {}
export class HTTPStatusError extends RequestError {
  response: Response;
}
export class TooManyRedirects extends RequestError {}
export class WebSocketError extends RequestError {}
export class WebSocketHandshakeError extends WebSocketError {}
/** Also `instanceof ConnectionClosed`. */
export class WebSocketClosed extends WebSocketError {
  code: number | null;
  reason: string;
}

/** Profile names by constant: Profiles.CHROME_160 === 'chrome_160', Profiles.LATEST_CHROME, ... */
export const Profiles: Readonly<Record<string, string>>;
export const ALL_IDENTIFIERS: readonly string[];
export const ALL_CLIENT_OS: readonly string[];
export const ALL_HEADER_STYLES: readonly string[];

/** Every profile name. */
export function profiles(): string[];
/** Profile names that contain text (case-insensitive). */
export function find(text: string): string[];
/** The default headers of a profile, in wire order. */
export function defaultHeaders(profile: string, clientOs?: string | null, headerStyle?: string | null): Headers;
/** multipart/form-data bytes and content type, as the Python package encodes them. */
export function encodeMultipart(fields: FormInit | null, files: FilesInit | null, boundary?: string | null):
  [Buffer, string] & { body: Buffer; contentType: string };
export function chooseBoundary(): string;

/**
 * The fingerprint of a profile, read from one request to a TLS server started on 127.0.0.1
 * (no network). The keys are those of Python's tamamo.describe(): ja3, ja4, akamai_fingerprint,
 * user_agent, http_version, request_headers, header_order, ...
 */
export function describe(profile?: string | null, options?: SessionOptions): Promise<Record<string, any>>;

/** One request on a session of its own (closed when the response, or its stream, is done). */
export function request(method: string, url: string | URL, options?: OneShotOptions): Promise<Response>;
export function get(url: string | URL, options?: OneShotOptions): Promise<Response>;
export function head(url: string | URL, options?: OneShotOptions): Promise<Response>;
export function post(url: string | URL, options?: OneShotOptions): Promise<Response>;
export function put(url: string | URL, options?: OneShotOptions): Promise<Response>;
export function patch(url: string | URL, options?: OneShotOptions): Promise<Response>;
declare function del(url: string | URL, options?: OneShotOptions): Promise<Response>;
export { del as delete };
export function options(url: string | URL, options?: OneShotOptions): Promise<Response>;

/** The path of the native library this process uses (loads it). */
export function libraryPath(): string;
/** The package version, as tamamo.__version__ in Python. */
export const version: string;
/** The paths searched for the native library, in order. */
export function libraryCandidates(): Array<{ source: 'TAMAMO_LIBRARY' | 'package' | 'checkout'; path: string }>;

declare const tamamo: {
  Session: typeof Session;
  Response: typeof Response;
  ResponseHeaders: typeof ResponseHeaders;
  Headers: typeof Headers;
  CookieJar: typeof CookieJar;
  TimeoutConfig: typeof TimeoutConfig;
  Retry: typeof Retry;
  WebSocket: typeof WebSocket;
  Profiles: typeof Profiles;
  ALL_IDENTIFIERS: typeof ALL_IDENTIFIERS;
  ALL_CLIENT_OS: typeof ALL_CLIENT_OS;
  ALL_HEADER_STYLES: typeof ALL_HEADER_STYLES;
  profiles: typeof profiles;
  find: typeof find;
  defaultHeaders: typeof defaultHeaders;
  encodeMultipart: typeof encodeMultipart;
  chooseBoundary: typeof chooseBoundary;
  describe: typeof describe;
  request: typeof request;
  get: typeof get;
  head: typeof head;
  post: typeof post;
  put: typeof put;
  patch: typeof patch;
  delete: typeof del;
  options: typeof options;
  libraryPath: typeof libraryPath;
  libraryCandidates: typeof libraryCandidates;
  version: typeof version;
  TLSClientError: typeof TLSClientError;
  SessionConfigurationError: typeof SessionConfigurationError;
  RequestError: typeof RequestError;
  InvalidRequestError: typeof InvalidRequestError;
  RequestCancelled: typeof RequestCancelled;
  ConnectError: typeof ConnectError;
  ProxyError: typeof ProxyError;
  TLSError: typeof TLSError;
  ProtocolError: typeof ProtocolError;
  ConnectionClosed: typeof ConnectionClosed;
  Timeout: typeof Timeout;
  ConnectTimeout: typeof ConnectTimeout;
  ReadTimeout: typeof ReadTimeout;
  WriteTimeout: typeof WriteTimeout;
  ResponseTooLarge: typeof ResponseTooLarge;
  StreamClosed: typeof StreamClosed;
  HTTPStatusError: typeof HTTPStatusError;
  TooManyRedirects: typeof TooManyRedirects;
  WebSocketError: typeof WebSocketError;
  WebSocketHandshakeError: typeof WebSocketHandshakeError;
  WebSocketClosed: typeof WebSocketClosed;
};
export default tamamo;
