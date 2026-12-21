'use strict';
// Session: the port of tamamo/__init__.py _Core + AsyncSession. A request becomes the same
// JSON payload Python builds (_requestSteps, _buildPayload) and runs as a native async call
// (tamamo_call_start; see lib/native.js).

const crypto = require('node:crypto');
const { setTimeout: sleep } = require('node:timers/promises');
const native = require('./native');
const profiles = require('./profiles');
const { Headers } = require('./headers');
const { CookieJar } = require('./cookies');
const { NoProxy, environProxies, browserUrl, httpUrl } = require('./proxies');
const { urlsplit } = require('./urlsplit');
const custom = require('./custom');
const opts = require('./options');
const body = require('./body');
const { Response, NativeStream, parseResponse } = require('./response');
const {
  TLSClientError, RequestError, SessionConfigurationError, InvalidRequestError, RequestCancelled, errorFromResult, safeUrl,
} = require('./errors');

const DIAL_LIMIT_MS = 240000;
const NEVER_OMITTED = new Set(['host', 'content-length', 'transfer-encoding', 'cookie']);
const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/; // RFC 9110 field name
const BAD_FIELD_VALUE = /[\x00-\x08\x0a-\x1f\x7f]/; // control characters (HTAB allowed)
const LAYER_STYLES = new Set(['okhttp', 'urlconnection']);
const REDIRECT_DROPPED = new Set(['content-type', 'content-encoding', 'content-language', 'content-location',
  'content-length', 'transfer-encoding', 'origin']);
const H2_PRIORITY_PROFILES = new Set(['chrome_124', 'chrome_130_PSK', 'chrome_131', 'chrome_131_PSK', 'chrome_133',
  'chrome_133_PSK', 'chrome_144', 'chrome_144_PSK', 'chrome_146', 'chrome_146_PSK', 'chrome_150', 'chrome_150_PSK',
  'chrome_152', 'chrome_152_PSK', 'brave_146', 'brave_146_PSK', 'edge_131', 'edge_latest', '*chrome']);

function h2Priority(identifier) {
  if (H2_PRIORITY_PROFILES.has(identifier)) return true;
  return /^(chrome|edge|brave|opera)_(\d+)(?:_PSK)?$/.test(identifier) && (profiles.chromiumMajor(identifier) || 0) > 152;
}

const HTTP3_PROFILES = new Set([...profiles.HTTP3_FINGERPRINTS, '*chrome']);

// ---- options ----

const SESSION_DEFAULTS = {
  profile: null, clientOs: null, randomTlsExtensionOrder: true, httpVersion: 'auto', proxy: null, timeout: 30000,
  headerOrder: null, headers: null, cookies: null, verify: true, cert: null, forceHttp1: false, disableHttp3: false,
  disableSessionTickets: false, tlsResumption: null, serverNameOverwrite: null, localAddress: null, resolve: null,
  dns: null, ja3String: null, supportedSignatureAlgorithms: null, keyShareCurves: null, supportedVersions: null,
  alpnProtocols: null, alpsProtocols: null, certCompressionAlgos: null, trustAnchorsPayload: null, h2Settings: null,
  h2SettingsOrder: null, connectionFlow: 0, pseudoHeaderOrder: null, priorityFrames: null, headerPriority: null,
  fillCustomWithChromeDefaults: true, tlsExtensionOrder: null, echConfigList: null, grease: null, pskMode: null,
  udpProxy: null, proxyAuth: 'basic', proxyVerify: null, proxyCert: null, trustEnv: true, noProxy: null,
  keyShareData: null, headerStyle: null, keepAlpn: false, maxContentSize: null, retries: 0, tcpSyn: null,
};
const SESSION_OPTIONS = new Set([...Object.keys(SESSION_DEFAULTS), 'clientIdentifier']);
const REQUEST_OPTIONS = new Set(['params', 'body', 'json', 'form', 'files', 'headers', 'cookies', 'timeout', 'proxy',
  'allowRedirects', 'headerOrder', 'hostOverride', 'stream', 'maxContentSize', 'retries', 'signal']);

// options of other HTTP clients, with the tamamo way
const FOREIGN_OPTIONS = {
  proxies: "tamamo takes one proxy URL for every scheme: proxy: 'http://host:port'",
  auth: "set the Authorization header instead: headers: { Authorization: '...' }",
  hooks: 'hooks are not supported',
  maxRedirects: 'the redirect limit cannot be changed; allowRedirects: false turns redirects off',
  impersonate: "choose the client with profile, for example profile: 'chrome_160'",
  ja3: 'pass ja3String',
  http2: "choose the protocol with httpVersion: '2' (or '1.1', '3', 'auto')",
  followRedirects: 'pass allowRedirects',
  redirect: "pass allowRedirects: false for redirect: 'manual'",
  data: 'pass body (a string, bytes or a stream), form (fields) or json',
  method: 'pass the method as the first argument of request()',
};

function checkOptions(where, given, allowed) {
  if (given === null || given === undefined) return {};
  if (typeof given !== 'object' || Array.isArray(given)) throw new TypeError(`${where}: options must be an object`);
  for (const name of Object.keys(given)) {
    if (allowed.has(name)) continue;
    let hint = '';
    if (FOREIGN_OPTIONS[name]) hint = FOREIGN_OPTIONS[name];
    else {
      const all = [...new Set([...allowed, ...SESSION_OPTIONS, ...REQUEST_OPTIONS])];
      const [close] = profiles._private.getCloseMatches(name, all, 1, 0.6);
      if (close) {
        const place = allowed.has(close) ? '' : SESSION_OPTIONS.has(close) ? ' (a session option)' : ' (a request option)';
        hint = `did you mean ${JSON.stringify(close)}?${place}`;
      }
    }
    throw new TypeError(`${where} got an unexpected option ${JSON.stringify(name)}${hint ? `: ${hint}` : ''}`);
  }
  return given;
}

/** A header value the profile set (the session's Priority), not one the caller set. */
class ProfileValue extends String {}

function plainValue(value) {
  return value instanceof String ? value.valueOf() : value;
}

function sessionId() {
  return crypto.randomUUID();
}

function requestId() {
  return crypto.randomUUID().replace(/-/g, '');
}

function hostFirst(order) {
  return order.some((k) => typeof k === 'string' && k.toLowerCase() === 'host') ? [...order] : ['Host', ...order];
}

// native sessions of a session dropped without close() are closed when it is collected
const forgotten = new FinalizationRegistry((ids) => {
  for (const id of [ids.main, ...ids.proxies]) { try { native.closeSession(id); } catch { /* process ending */ } }
});

/** One native request: its id (for tamamo_cancel) and the cancel/complete race. */
class RequestHandle {
  constructor() {
    this.id = requestId();
    this.cancelled = false;
    this.done = false;
    this.started = false;
  }

  cancel() {
    if (this.done) return false;
    if (this.cancelled) return true; // a second tamamo_cancel would leave a tombstone
    this.cancelled = true;
    if (this.started) { try { native.cancel(this.id); } catch { /* the call ends anyway */ } }
    return true;
  }

  complete() {
    if (this.cancelled) return false;
    this.done = true;
    return true;
  }
}

function abortError(signal, method, url, id = null) {
  const reason = signal && signal.reason;
  return new RequestCancelled('request cancelled', {
    kind: 'cancelled', method, url: safeUrl(url), requestId: id, cause: reason === undefined ? undefined : reason,
  });
}

/** An abortable pause (retries). */
async function pause(ms, signal, method, url) {
  if (!(ms > 0)) return;
  try { await sleep(ms, undefined, signal ? { signal } : undefined); } catch (error) {
    if (signal && signal.aborted) throw abortError(signal, method, url);
    throw error;
  }
}

class Session {
  /**
   * A session: a browser or app profile, its default headers, a cookie jar and the native
   * connections. Options mirror tamamo.Session (camelCase; times in milliseconds).
   */
  constructor(options = {}) {
    checkOptions('Session()', options, SESSION_OPTIONS);
    const o = { ...SESSION_DEFAULTS };
    for (const [key, value] of Object.entries(options)) if (value !== undefined) o[key] = value;
    if (options.clientIdentifier !== undefined && options.clientIdentifier !== null) {
      if (o.profile !== null && o.profile !== options.clientIdentifier) {
        throw new SessionConfigurationError('pass the profile once: profile or clientIdentifier');
      }
      o.profile = options.clientIdentifier;
    }
    const ja3String = o.ja3String;
    // malformed JA3: rejected here, not by the first request
    if (ja3String !== null) custom.checkJa3(ja3String);
    try {
      this.clientIdentifier = profiles.validate(o.profile);
      this.clientOs = profiles.validateOs(o.clientOs, this.clientIdentifier);
      // ja3 sessions have no profile: raw unless headerStyle says otherwise
      this.headerStyle = profiles.resolveHeaderStyle(ja3String ? '' : this.clientIdentifier, o.headerStyle);
    } catch (error) {
      if (error instanceof SessionConfigurationError || !(error instanceof Error)) throw error;
      // an unknown profile, OS or header style (Python: SessionConfigurationError, a ValueError)
      throw new SessionConfigurationError(error.message, { cause: error });
    }
    this.keepAlpn = Boolean(o.keepAlpn);
    const direct = o.proxy === ''; // proxy: '' = direct connections, the environment not read
    const proxy = opts.proxyUrl(o.proxy) || null;
    const udpProxy = opts.proxyUrl(o.udpProxy, 'udpProxy') || null;
    let alpn = o.alpnProtocols;
    if (typeof alpn === 'string') alpn = [alpn];
    const httpVer = opts.version(o.httpVersion);
    opts.checkProtocol({
      httpVersion: httpVer, forceHttp1: o.forceHttp1, disableHttp3: o.disableHttp3, keepAlpn: this.keepAlpn,
      udpProxy, proxy: null, alpn: alpn === null ? null : [...alpn],
    });
    checkClientProtocol(httpVer, ja3String === null ? this.clientIdentifier : '', this.headerStyle);
    this.randomTlsExtensionOrder = Boolean(o.randomTlsExtensionOrder);
    this.httpVersion = httpVer;
    // the URL with its credentials, not enumerable (JSON, Object.entries): session.proxy
    // shows it without them
    Object.defineProperty(this, '_proxy', { value: proxy, writable: true, enumerable: false, configurable: true });
    this.verify = o.verify;
    this._caId = opts.verifyOption(o.verify);
    this._verifyOn = typeof o.verify === 'boolean' ? o.verify : true;
    this.cert = o.cert;
    this._certId = opts.certFile(o.cert, 'cert');
    this.proxyAuth = opts.proxyAuth(o.proxyAuth);
    this.proxyVerify = o.proxyVerify;
    [this._proxyVerify, this._proxyCaId] = opts.proxyVerifyOption(o.proxyVerify);
    this.proxyCert = o.proxyCert;
    this._proxyCertId = opts.certFile(o.proxyCert, 'proxyCert');
    this.trustEnv = Boolean(o.trustEnv);
    this.noProxy = o.noProxy;
    const readEnv = this.trustEnv && proxy === null && !direct;
    let envNoProxy = new NoProxy(null);
    this._envProxies = {};
    if (readEnv) {
      const found = environProxies();
      for (const scheme of ['http', 'https', 'all']) if (found[scheme]) this._envProxies[scheme] = found[scheme];
      if (found.no) envNoProxy = noProxyOption(found.no[0], found.no[1]);
    }
    this._noProxy = o.noProxy !== null ? noProxyOption(o.noProxy, 'noProxy') : envNoProxy;
    this.timeout = opts.timeoutConfig(o.timeout);
    if (o.maxContentSize !== null && !(Number.isInteger(o.maxContentSize) && o.maxContentSize >= 1)) {
      throw new SessionConfigurationError('maxContentSize must be a positive integer (bytes) or null');
    }
    this.maxContentSize = o.maxContentSize;
    this.retries = opts.retryPolicy(o.retries);
    this.forceHttp1 = Boolean(o.forceHttp1);
    this.disableHttp3 = Boolean(o.disableHttp3);
    this.disableSessionTickets = Boolean(o.disableSessionTickets);
    if (o.tlsResumption !== null && typeof o.tlsResumption !== 'boolean') {
      throw new SessionConfigurationError("tlsResumption must be true, false or null (the profile's default)");
    }
    if (o.tlsResumption && o.disableSessionTickets) {
      throw new SessionConfigurationError('tlsResumption: true cannot be combined with disableSessionTickets: true');
    }
    this.serverNameOverwrite = o.serverNameOverwrite;
    this.localAddress = o.localAddress;
    this.resolve = opts.resolveMap(o.resolve);
    this.dns = opts.dnsServer(o.dns);
    // read-only: the native session keeps the SYN it was built with
    Object.defineProperty(this, '_tcpSyn', {
      value: opts.tcpSyn(o.tcpSyn, { profile: ja3String === null ? this.clientIdentifier : null, clientOs: this.clientOs }),
      enumerable: false,
    });
    if (this.tcpSyn !== null && proxy !== null) throw new SessionConfigurationError(opts.SYN_PROXY);
    // advanced ClientHello controls (iOS CFNetwork-class fingerprints)
    if (o.tlsExtensionOrder !== null) {
      if (ja3String === null) throw new SessionConfigurationError('tlsExtensionOrder requires ja3String');
      if (![...o.tlsExtensionOrder].every((x) => Number.isInteger(x) && x >= 0 && x <= 65535)) {
        throw new SessionConfigurationError('tlsExtensionOrder must be integers 0..65535');
      }
    }
    let ech = null;
    if (o.echConfigList !== null) {
      if (ja3String === null) throw new SessionConfigurationError('echConfigList requires ja3String');
      ech = body.isBytes(o.echConfigList) ? Buffer.from(body.toBuffer(o.echConfigList)) : null;
      if (ech === null || ech.length < 2 || ech.readUInt16BE(0) !== ech.length - 2) {
        throw new SessionConfigurationError('echConfigList must be a serialized ECHConfigList (2-byte length prefix)');
      }
      const ja3Parts = ja3String.split(',');
      if (ja3Parts.length < 3 || !ja3Parts[2].split('-').includes('65037')) {
        throw new SessionConfigurationError('echConfigList needs extension 65037 (encrypted_client_hello) in ja3String');
      }
      if (httpVer === '3') {
        throw new SessionConfigurationError("echConfigList works over TCP only (HTTP/1.1, HTTP/2), not with httpVersion: '3'");
      }
    }
    if (o.grease !== null && ja3String === null) throw new SessionConfigurationError('grease requires ja3String');
    if (o.pskMode !== null) {
      if (o.pskMode !== 'psk' && o.pskMode !== 'no_psk') throw new SessionConfigurationError("pskMode must be 'psk' or 'no_psk'");
      if (ja3String === null) throw new SessionConfigurationError('pskMode requires ja3String');
    }
    if (udpProxy !== null && !/^socks5h?:\/\//i.test(udpProxy)) {
      throw new SessionConfigurationError('udpProxy must be a socks5:// proxy (QUIC goes through its UDP ASSOCIATE)');
    }
    this.tlsExtensionOrder = o.tlsExtensionOrder && o.tlsExtensionOrder.length ? [...o.tlsExtensionOrder] : null;
    this.echConfigList = ech;
    this.grease = o.grease;
    this.pskMode = o.pskMode;
    this.udpProxy = udpProxy;
    this.keyShareData = null;
    if (o.keyShareData !== null) {
      if (ja3String === null) throw new SessionConfigurationError('keyShareData requires ja3String');
      const entries = o.keyShareData instanceof Map ? [...o.keyShareData] : Object.entries(o.keyShareData);
      this.keyShareData = new Map(entries.map(([group, data]) => {
        if (!body.isBytes(data)) throw new SessionConfigurationError(`keyShareData[${group}] must be bytes`);
        return [Number(group), Buffer.from(body.toBuffer(data))];
      }));
    }
    /** The fingerprint the native layer saw on the last request (JA3, JA4, Akamai, ...). */
    this.lastFingerprint = null;
    // session.headers starts as the profile + OS default set, in wire order
    this._headers = profiles.defaultHeaders(this.clientIdentifier, this.clientOs, this.headerStyle);
    // the profile's own Priority (Safari 18+, Chrome on iOS) is marked, so that a request can
    // tell it from one the caller set, even to the same value
    this._profilePriority = false;
    for (const [key, value] of [...this._headers.entries()]) {
      if (key.toLowerCase() === 'priority' && typeof value === 'string') {
        this._headers.set(key, new ProfileValue(value));
        this._profilePriority = true;
      }
    }
    if (o.headers) this._headers.update(o.headers);
    this.headerOrder = o.headerOrder && o.headerOrder.length ? [...o.headerOrder] : null;
    this._cookies = o.cookies instanceof CookieJar ? o.cookies : new CookieJar(o.cookies);
    this.custom = null;
    const [h2Resolved, h2OrderResolved] = custom.h2Settings(o.h2Settings, o.h2SettingsOrder);
    const listOf = (value, fn) => (value === null ? null : [...value].map(fn));
    let customData = {
      ja3String,
      supportedSignatureAlgorithms: listOf(o.supportedSignatureAlgorithms, custom.sigAlg),
      keyShareCurves: listOf(o.keyShareCurves, custom.normalizeCurveName),
      supportedVersions: listOf(o.supportedVersions, custom.normalizeVersionName),
      alpnProtocols: alpn === null ? null : [...alpn],
      alpsProtocols: o.alpsProtocols === null ? null : [...(typeof o.alpsProtocols === 'string' ? [o.alpsProtocols] : o.alpsProtocols)],
      certCompressionAlgos: listOf(o.certCompressionAlgos,
        (v) => custom.mapperName('certCompressionAlgos', v, custom.CERT_COMPRESSION_NAMES)),
      trustAnchorsPayload: custom.trustAnchorsHex(o.trustAnchorsPayload, ja3String),
      h2Settings: h2Resolved, h2SettingsOrder: h2OrderResolved, connectionFlow: o.connectionFlow,
      pseudoHeaderOrder: custom.pseudoOrder(o.pseudoHeaderOrder), priorityFrames: o.priorityFrames,
      headerPriority: o.headerPriority,
    };
    customData = Object.fromEntries(Object.entries(customData).filter(([, v]) => v !== null && v !== undefined && v !== 0));
    if (ja3String) {
      if (o.profile !== null) throw new SessionConfigurationError('ja3String cannot be combined with profile');
      // what the ja3 and the explicit options leave open comes from this Chrome profile
      if (o.fillCustomWithChromeDefaults) customData.chromeDefaultsProfile = profiles.Profiles.LATEST_CHROME;
      if (this.tlsExtensionOrder) customData.tlsExtensionOrder = this.tlsExtensionOrder;
      if (this.echConfigList !== null) customData.echConfigList = this.echConfigList.toString('base64');
      if (this.grease !== null) customData.grease = this.grease;
      if (this.pskMode !== null) customData.pskMode = this.pskMode;
      if (this.keyShareData && this.keyShareData.size) {
        customData.keyShareData = Object.fromEntries([...this.keyShareData].map(([g, d]) => [String(g), d.toString('base64')]));
      }
      this.clientIdentifier = '';
      this.custom = customData;
    } else if (Object.keys(customData).length) {
      throw new SessionConfigurationError(`${Object.keys(customData).map((k) => custom.CUSTOM_OPTION_NAMES[k] || k).join(', ')} require ja3String`);
    }
    this.tlsResumption = this.disableSessionTickets ? false : o.tlsResumption !== null ? o.tlsResumption
      : this.custom !== null ? null : profiles.resumesByDefault(this.clientIdentifier);
    this._sessionId = sessionId();
    this._proxySessions = new Set();
    this._closed = false;
    this._inflight = new Map(); // request id -> handle
    // WeakRefs of the open streamed bodies (close() ends them): a response dropped without
    // close() stays collectable, and lib/response.js closes its stream when it is collected
    this._streams = new Set();
    this._idle = null; // resolves when _inflight empties (close)
    this._liveIds = { main: this._sessionId, proxies: this._proxySessions };
    forgotten.register(this, this._liveIds, this);
  }

  /** Default headers of every request (case-insensitive, in wire order). */
  get headers() { return this._headers; }

  set headers(value) { this._headers = value instanceof Headers ? value : new Headers(value); }

  /** The session's cookie jar. */
  get cookies() { return this._cookies; }

  get closed() { return this._closed; }

  /** The session's proxy as scheme://host:port: no user name or password (they stay private). */
  get proxy() { return proxyDisplay(this._proxy); }

  /** The profile name (clientIdentifier). */
  get profile() { return this.clientIdentifier; }

  /** The OS whose TCP SYN the connections send (tcpSyn), or null for this host's own. */
  get tcpSyn() { return this._tcpSyn; }

  // ---- native session ids ----

  _sessionIdFor(route) {
    // a native session keeps the proxy it was built with: another route gets its own
    if (route === this._proxy) return this._sessionId;
    const derived = `${this._sessionId}~${crypto.createHash('sha256').update(route === null ? 'None' : String(route)).digest('hex').slice(0, 16)}`;
    this._proxySessions.add(derived);
    return derived;
  }

  /** Native session ids to close: the main id and every per-route session (force: a fresh one). */
  _retire() {
    const oldId = this._sessionId;
    this._sessionId = sessionId();
    const derived = [...this._proxySessions];
    this._proxySessions = new Set();
    this._liveIds.main = this._sessionId;
    this._liveIds.proxies = this._proxySessions;
    return [oldId, ...derived];
  }

  /** New TLS connections on the next request (the old native sessions are closed). */
  resetConnection() {
    for (const id of this._retire()) closeNative(id);
  }

  _checkOpen() {
    if (this._closed) throw new SessionConfigurationError('session is closed');
  }

  // ---- routing ----

  /** [proxy, source variable] of a request to url (tamamo _Core._route). */
  _route(url, proxy) {
    if (proxy !== null && proxy !== undefined) return [opts.proxyUrl(proxy) || null, null];
    if (this.headerStyle === 'okhttp' && typeof url === 'string') url = httpUrl(url);
    let chosen = this._proxy;
    let source = null;
    if (chosen === null && Object.keys(this._envProxies).length) {
      let scheme = '';
      try { scheme = typeof url === 'string' ? urlsplit(url).scheme.toLowerCase() : ''; } catch { scheme = ''; }
      scheme = { ws: 'http', wss: 'https' }[scheme] || scheme;
      const entry = this._envProxies[scheme] || this._envProxies.all;
      if (entry) [chosen, source] = entry;
    }
    if (chosen && this._noProxy.bool() && typeof url === 'string' && this._noProxy.matches(url)) return [null, null];
    return [chosen || null, source];
  }

  _redirectRoutes(proxy) {
    let tlsSource = null;
    let noProxy = this._noProxy.payload();
    let proxies;
    if (proxy !== null && proxy !== undefined) {
      proxies = proxy ? { all: opts.proxyUrl(proxy) } : {};
      noProxy = { everything: false, rules: [] };
    } else if (this._noProxy.everything) proxies = {};
    else if (this._proxy !== null) proxies = { all: this._proxy };
    else {
      proxies = {};
      for (const [scheme, [url]] of Object.entries(this._envProxies)) if (url) proxies[scheme] = url;
      tlsSource = this._envProxies.https || this._envProxies.all || null;
    }
    if (!Object.keys(proxies).length) return null;
    const routes = new Set(Object.values(proxies));
    const hasBoth = 'http' in proxies && 'https' in proxies;
    if ((proxy === null || proxy === undefined) && (this._noProxy.bool() || (!('all' in proxies) && !hasBoth))) routes.add(null);
    const table = {};
    for (const route of routes) {
      const entry = {
        sessionId: this._sessionIdFor(route),
        flags: opts.transportFlags(this.httpVersion, {
          forceHttp1: this.forceHttp1, disableHttp3: this.disableHttp3, headerStyle: this.headerStyle,
          quic: opts.carriesQuic(route, this.udpProxy),
        }),
      };
      try {
        if (this.tcpSyn !== null && route) throw new SessionConfigurationError(opts.SYN_PROXY);
        opts.checkProtocol({
          httpVersion: this.httpVersion, forceHttp1: this.forceHttp1, disableHttp3: this.disableHttp3,
          keepAlpn: this.keepAlpn, udpProxy: this.udpProxy, proxy: route, alpn: null,
        });
      } catch (error) {
        if (!(error instanceof SessionConfigurationError)) throw error;
        const from = tlsSource !== null && tlsSource[0] === route ? tlsSource[1] : null;
        entry.error = from ? `${error.message} (the proxy comes from ${from}; trustEnv: false ignores it)` : error.message;
      }
      table[route || ''] = entry;
    }
    if (routes.size === 1 && !('error' in Object.values(table)[0])) return null;
    return { proxies, noProxy, routes: table };
  }

  _h3Identity() {
    if (this.custom === null) return this.clientIdentifier;
    return this.custom.chromeDefaultsProfile ? '*chrome' : '';
  }

  /** Per-request protocol check and flags (tamamo _Core._flags). */
  _flags(proxy, url, tls = null) {
    if (typeof url === 'string') url = browserUrl(url);
    const [routed, source] = this._route(url, proxy);
    try {
      const alpn = this.custom ? this.custom.alpnProtocols || null : null;
      if (this.tcpSyn !== null && routed) throw new SessionConfigurationError(opts.SYN_PROXY);
      opts.checkProtocol({
        httpVersion: this.httpVersion, forceHttp1: this.forceHttp1, disableHttp3: this.disableHttp3, keepAlpn: this.keepAlpn,
        udpProxy: this.udpProxy, proxy: (tls === null ? opts.tlsUrl(url) : tls) ? routed : null, alpn,
      });
      checkClientProtocol(this.httpVersion, this._h3Identity(), this.headerStyle);
      const flags = opts.transportFlags(this.httpVersion, {
        forceHttp1: this.forceHttp1, disableHttp3: this.disableHttp3, headerStyle: this.headerStyle,
        quic: opts.carriesQuic(routed, this.udpProxy),
      });
      if (flags.withProtocolRacing && !HTTP3_PROFILES.has(this._h3Identity())) {
        process.emitWarning('no captured HTTP/3 fingerprint for this profile: the QUIC handshake and HTTP/3 '
          + "settings are the library's defaults, not this client's", { code: 'TAMAMO_HTTP3_FINGERPRINT' });
      }
      return flags;
    } catch (error) {
      if (!(error instanceof SessionConfigurationError) || source === null) throw error;
      throw new SessionConfigurationError(`${error.message} (the proxy comes from ${source}; trustEnv: false ignores it)`);
    }
  }

  // ---- header order ----

  _headerOrder(requested, headers, method = 'GET', added = []) {
    if (requested !== null || this.headerOrder !== null) return requested;
    if (this.custom !== null || LAYER_STYLES.has(this.headerStyle)) return null;
    let dest = null;
    for (const [k, v] of headers.entries()) {
      if (k.toLowerCase() === 'sec-fetch-dest' && (typeof v === 'string' || v instanceof String)) { dest = plainValue(v); break; }
    }
    const slots = profiles.headerSlots(this.clientIdentifier, method, this.clientOs, [...headers.keys(), ...added], dest);
    if (slots === null || slots === undefined) return null;
    const known = new Set(slots);
    const rest = [...headers.keys()].filter((name) => !known.has(name.toLowerCase()));
    if (known.has('connection') && !this.clientIdentifier.startsWith('firefox_') && !this.clientIdentifier.startsWith('tor_')
        && (profiles.chromiumMajor(this.clientIdentifier) === null || profiles.chromiumMajor(this.clientIdentifier) === undefined)) {
      // Safari and URLSession end an HTTP/1.1 request with Connection, after any header
      return [...slots.filter((n) => n !== 'connection'), ...rest, 'connection'];
    }
    return [...slots, ...rest];
  }

  _h1HeaderOrder(requested, headers, method = 'GET', added = []) {
    if (requested !== null || this.headerOrder !== null) return null;
    if (this.custom !== null || LAYER_STYLES.has(this.headerStyle)) return null;
    const slots = profiles.h1HeaderSlots(this.clientIdentifier, method, this.clientOs, [...headers.keys(), ...added]);
    if (slots === null || slots === undefined) return null;
    const known = new Set(slots);
    return [...slots, ...[...headers.keys()].filter((name) => !known.has(name.toLowerCase()))];
  }

  // ---- one request ----

  /**
   * The payload of one request and what finishing it needs (tamamo _Core._requestSteps up
   * to the native call).
   */
  async _prepare(method, url, o, handle, flags, describe = false) {
    this._checkOpen();
    const problem = opts.urlProblem(url);
    if (problem) {
      throw new InvalidRequestError(problem, {
        kind: 'invalid_request', stage: 'request', method, url: typeof url === 'string' ? safeUrl(url) : null,
      });
    }
    url = browserUrl(url);
    const timeouts = o.timeout !== undefined && o.timeout !== null ? opts.timeoutConfig(o.timeout) : this.timeout;
    const limit = o.maxContentSize !== undefined && o.maxContentSize !== null ? o.maxContentSize : this.maxContentSize;
    if (limit !== null && !(Number.isInteger(limit) && limit >= 1)) {
      throw new InvalidRequestError('maxContentSize must be a positive integer (bytes) or null', { kind: 'invalid_request' });
    }
    const [requestProxy] = this._route(url, o.proxy);
    const merged = new Headers(this._headers);
    if (o.headers) merged.update(o.headers);
    // null removes a header (requests semantics), also one the transport would add
    const removed = [];
    for (const [key, value] of [...merged.entries()]) {
      if (value === null || value === undefined) removed.push(key.toLowerCase());
    }
    for (const key of removed) merged.delete(key);
    for (const [key, value] of [...merged.entries()]) {
      if (typeof value !== 'string' && !(value instanceof String)) merged.set(key, String(value));
    }
    const layer = LAYER_STYLES.has(this.headerStyle);
    let priority = this.custom === null && !layer ? profiles.webkitPriority(this.clientIdentifier, this.clientOs, merged) : null;
    if (priority === undefined) priority = null;
    const setPriority = merged.get('priority');
    const hasSetPriority = setPriority !== undefined && setPriority !== null;
    if (!hasSetPriority && this._profilePriority && !removed.includes('priority')) removed.push('priority');
    if (priority !== null && !removed.includes('priority') && (!hasSetPriority || setPriority instanceof ProfileValue)) {
      if (hasSetPriority) merged.set('priority', priority);
    } else {
      priority = null;
    }
    for (const [key, value] of merged.entries()) {
      if (!TOKEN.test(key) || BAD_FIELD_VALUE.test(plainValue(value))) {
        throw new InvalidRequestError(`invalid header ${JSON.stringify(key)}: field names must be tokens `
          + 'and values must not contain control characters', { kind: 'invalid_request', method, url: safeUrl(url) });
      }
    }
    const encoded = await body.encodeBody(o, merged, { layer, rawType: !removed.includes('content-type') });
    this._checkOpen();
    // the transport sends the length of a body (a Content-Length set here would go out twice)
    if (encoded.body !== null) merged.delete('Content-Length');
    const omitted = removed.filter((key) => !merged.has(key) && !NEVER_OMITTED.has(key) && TOKEN.test(key));
    const explicitCookies = o.cookies ? body.cookiesFor(o.cookies, url) : {};
    const headerOrderOption = o.headerOrder === undefined ? null : o.headerOrder;
    const requestOrder = this._headerOrder(headerOrderOption, merged, method);
    const cookieOrders = {};
    const withCookie = profiles.ordersByHeaderSet(this.clientIdentifier) && !merged.has('cookie') ? ['cookie'] : null;
    const requestUrl = body.withQuery(url, o.params);
    let order = requestOrder !== null ? [...requestOrder] : this.headerOrder !== null ? [...this.headerOrder] : [...merged.keys()];
    if (!layer) {
      const named = order.filter((k) => typeof k === 'string' && k.toLowerCase() === 'host');
      if (!named.length) order.unshift('Host');
      else if (requestOrder === null && this.headerOrder === null) order = [named[0], ...order.filter((k) => !named.includes(k))];
    }
    const headersJson = {};
    for (const [key, value] of merged.entries()) headersJson[key] = plainValue(value);
    const upload = encoded.body instanceof body.Upload ? encoded.body : null;
    const payload = {
      requestMethod: method, requestUrl, tlsClientIdentifier: profiles.nativeIdentifier(this.clientIdentifier, this.clientOs),
      sessionId: this._sessionIdFor(requestProxy), headers: headersJson, headerOrder: order,
      requestBody: upload ? null : encoded.body,
      requestCookies: Object.entries(explicitCookies).map(([name, value]) => ({ name, value })),
      timeoutMilliseconds: DIAL_LIMIT_MS,
      totalTimeoutMilliseconds: opts.ms(timeouts.total), connectTimeoutMilliseconds: opts.ms(timeouts.connect),
      readTimeoutMilliseconds: opts.ms(timeouts.read), writeTimeoutMilliseconds: opts.ms(timeouts.write),
      followRedirects: o.allowRedirects !== false, insecureSkipVerify: !this._verifyOn, isByteRequest: encoded.byte,
      isByteResponse: true, withCustomCookieJar: true, withRandomTLSExtensionOrder: this.randomTlsExtensionOrder,
      forceHttp1: flags.forceHttp1, disableHttp3: flags.disableHttp3, withProtocolRacing: flags.withProtocolRacing,
      disableSessionTickets: this.disableSessionTickets,
    };
    if (upload) { payload.uploadId = upload.id; payload.uploadLength = upload.length; }
    if (this.tlsResumption !== null) payload.tlsResumption = this.tlsResumption;
    if (this._caId !== null) payload.caId = this._caId;
    if (layer) payload.headerStyle = this.headerStyle;
    if (this.headerStyle === 'urlconnection') payload.defaultUserAgent = profiles.dalvikUserAgent(this.clientIdentifier);
    if (this.keepAlpn) payload.keepAlpn = true;
    if (requestProxy !== null) payload.proxyUrl = requestProxy;
    if (this.udpProxy !== null) payload.udpProxyUrl = this.udpProxy;
    payload.withFingerprint = true;
    if (o.hostOverride !== undefined && o.hostOverride !== null) payload.requestHostOverride = o.hostOverride;
    if (this.serverNameOverwrite !== null) payload.serverNameOverwrite = this.serverNameOverwrite;
    if (this.localAddress !== null) payload.localAddress = this.localAddress;
    if (this.custom !== null) payload.customTlsClient = this.custom;
    if (this._certId !== null) payload.certId = this._certId;
    if (this.resolve) payload.resolve = this.resolve;
    if (this.dns) payload.dns = this.dns;
    if (this.tcpSyn) payload.tcpSyn = this.tcpSyn;
    const allowRedirects = o.allowRedirects !== false;
    const routes = allowRedirects ? this._redirectRoutes(o.proxy) : null;
    if (routes !== null) payload.redirectRoutes = routes;
    const routeUrls = [...(requestProxy ? [requestProxy] : []), ...(routes ? Object.keys(routes.routes) : [])];
    if (routeUrls.some((route) => /^https?:\/\//i.test(route))) {
      payload.proxyAuth = this.proxyAuth;
      // proxyVerify null follows verify, its CA file included
      payload.proxyVerify = this._proxyVerify === null ? this._verifyOn : this._proxyVerify;
      const proxyCaId = this._proxyVerify === null ? this._caId : this._proxyCaId;
      if (proxyCaId !== null) payload.proxyCaId = proxyCaId;
      if (this._proxyCertId !== null) payload.proxyCertId = this._proxyCertId;
      // CONNECT carries the request's User-Agent, as a browser's does
      const agent = merged.get('user-agent');
      if (typeof agent === 'string' || agent instanceof String) payload.proxyUserAgent = plainValue(agent);
    }
    payload.requestId = handle.id;
    if (this.httpVersion === '2') payload.requireProtocol = 'h2';
    if (headerOrderOption !== null || this.headerOrder !== null) payload.ownHeaderOrder = true;
    if (allowRedirects && method !== 'GET' && method !== 'HEAD') {
      // a 301, 302 or 303 turns the request into a GET: that hop takes the GET order
      const getHeaders = new Headers([...merged.entries()].filter(([k]) => !REDIRECT_DROPPED.has(k.toLowerCase())));
      const getOrder = this._headerOrder(headerOrderOption, getHeaders, 'GET');
      if (getOrder !== null && JSON.stringify([...getOrder]) !== JSON.stringify([...(requestOrder || [])])) {
        payload.getHeaderOrder = hostFirst(getOrder);
      }
      const getH1Order = this._h1HeaderOrder(headerOrderOption, getHeaders, 'GET');
      if (getH1Order !== null) payload.getH1HeaderOrder = getH1Order;
      if (withCookie) {
        let ord = this._headerOrder(headerOrderOption, getHeaders, 'GET', withCookie);
        if (ord !== null) cookieOrders.getHeaderOrder = hostFirst(ord);
        ord = this._h1HeaderOrder(headerOrderOption, getHeaders, 'GET', withCookie);
        if (ord !== null) cookieOrders.getH1HeaderOrder = ord;
      }
    }
    const h1Order = this._h1HeaderOrder(headerOrderOption, merged, method);
    if (h1Order !== null) payload.h1HeaderOrder = h1Order;
    if (withCookie) {
      let ord = this._headerOrder(headerOrderOption, merged, method, withCookie);
      if (ord !== null) cookieOrders.headerOrder = hostFirst(ord);
      ord = this._h1HeaderOrder(headerOrderOption, merged, method, withCookie);
      if (ord !== null) cookieOrders.h1HeaderOrder = ord;
    }
    if (Object.keys(cookieOrders).length) payload.cookieOrders = cookieOrders;
    // Safari 16 and 17: the destination's priority over HTTP/3 only
    if (priority !== null && !merged.has('priority') && !omitted.includes('priority')) payload.h3Priority = priority;
    const h2Extra = [];
    if (!layer) {
      const identity = this._h3Identity();
      if (h2Priority(identity) && !omitted.includes('priority')) h2Extra.push(['priority', 'u=0, i']);
      else if (Object.prototype.hasOwnProperty.call(profiles.APPLE_H2_PRIORITY, identity) && !omitted.includes('priority')) {
        h2Extra.push(['priority', priority || profiles.APPLE_H2_PRIORITY[identity]]);
      } else if (this.clientOs === 'ios' && this.clientIdentifier.startsWith('chrome_') && this.custom === null
          && !omitted.includes('priority')) {
        h2Extra.push(['priority', priority || 'u=0, i']); // Chrome on iOS: WebKit's priority
      }
      if (this.clientIdentifier.startsWith('firefox_') && this.custom === null) {
        for (const [k, v] of profiles.FIREFOX_H2_EXTRA) if (!omitted.includes(k) && !merged.has(k)) h2Extra.push([k, v]);
      }
    }
    if (h2Extra.length) payload.h2Headers = h2Extra;
    if (omitted.length) payload.omitHeaders = omitted;
    payload.jar = this._cookies.snapshot();
    if (o.stream) payload.stream = true;
    if (describe) payload.describe = true;
    if (limit !== null) payload.maxBodyBytes = limit;
    return { payload, upload, url, routes, merged };
  }

  /** One attempt: the native call and its result (tamamo _Core._requestSteps). */
  async _send(method, url, o, flags, signal, describe = false) {
    const handle = new RequestHandle();
    const prepared = await this._prepare(method, url, o, handle, flags, describe);
    const { payload, upload, routes } = prepared;
    url = prepared.url;
    if (signal && signal.aborted) {
      if (upload) upload.release();
      throw abortError(signal, method, url, handle.id);
    }
    this._inflight.set(handle.id, handle);
    const onAbort = () => handle.cancel();
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    let result;
    let raw;
    let elapsed;
    let done = false;
    try {
      const text = JSON.stringify(payload);
      // a string body goes as UTF-8 bytes beside the JSON, bytes as they are (_callArgs)
      let bodyBytes = null;
      const value = upload === null ? payload.requestBody : null;
      if (typeof value === 'string' && value) bodyBytes = Buffer.from(value, 'utf8');
      else if (Buffer.isBuffer(value)) bodyBytes = value;
      const sent = bodyBytes === null ? text : JSON.stringify({ ...payload, requestBody: null });
      if (upload) upload.start();
      const start = performance.now();
      handle.started = true;
      native.track('request', handle.id); // cancelled at process exit (lib/native.js)
      if (handle.cancelled) native.cancel(handle.id);
      [result, raw] = await native.callAsync(sent, bodyBytes);
      elapsed = performance.now() - start;
      done = true;
    } finally {
      if (signal) signal.removeEventListener('abort', onAbort);
      native.untrack('request', handle.id);
      this._inflight.delete(handle.id);
      if (this._inflight.size === 0 && this._idle) { this._idle(); this._idle = null; }
      // a streamed response may still read the body: the transport ends it
      if (upload && !(done && o.stream && result && result.status && result.streamId)) upload.release();
      // a session the call built for an id that resetConnection() or close() retired meanwhile
      const ids = new Set([payload.sessionId, ...Object.values((routes || {}).routes || {}).map((e) => e.sessionId)]);
      const live = this._closed ? new Set() : new Set([this._sessionId, ...this._proxySessions]);
      for (const id of ids) if (!live.has(id)) closeNative(id);
    }
    if (!result.status) {
      if (upload && upload.error) throw upload.error; // the body's source failed
      if (handle.cancelled && signal && signal.aborted) throw abortError(signal, method, url, handle.id);
      throw errorFromResult(result, method, url);
    }
    const streamUpload = upload && o.stream ? upload : null;
    const nativeStream = result.streamId
      ? new NativeStream(result.streamId, handle.id, streamUpload ? [() => streamUpload.release()] : []) : null;
    if (!handle.complete()) {
      // cancelled while the result was on its way: a late response must not touch the session
      if (nativeStream) nativeStream.close();
      throw signal && signal.aborted ? abortError(signal, method, url, handle.id)
        : new RequestCancelled('request cancelled', { kind: 'cancelled', method, url: safeUrl(url), requestId: handle.id });
    }
    this._cookies.applyNative(result.jarDelta);
    if (result.fingerprint) this.lastFingerprint = result.fingerprint;
    const response = parseResponse(result, raw, url, elapsed, method);
    response.fingerprint = result.fingerprint || null;
    response.connectionInfo = result.connectionInfo || null;
    response.requestId = handle.id;
    if (nativeStream) {
      response._stream = nativeStream;
      // nothing that outlives the response may hold the stream: the callbacks of after are
      // held by the registry that closes a collected stream, the listener by the signal
      const ref = new WeakRef(nativeStream);
      this._streams.add(ref);
      nativeStream.after.push(() => this._streams.delete(ref));
      if (signal) {
        // the signal also ends the body: a read in progress fails with RequestCancelled
        const abortStream = () => { const stream = ref.deref(); if (stream) stream.cancel(); };
        signal.addEventListener('abort', abortStream, { once: true });
        nativeStream.after.push(() => signal.removeEventListener('abort', abortStream));
      }
    }
    return response;
  }

  _retryFor(o) {
    let policy = o.retries !== undefined ? opts.retryPolicy(o.retries) : this.retries;
    if (body.streamed(o)) policy = opts.retryPolicy(0); // its chunks are read once
    let keyed = this._headers.has('idempotency-key');
    if (o.headers) {
      const entries = o.headers instanceof Map || o.headers instanceof Headers || o.headers instanceof globalThis.Headers
        ? [...o.headers.entries()] : Array.isArray(o.headers) ? o.headers : Object.entries(o.headers);
      for (const [name, value] of entries) if (String(name).toLowerCase() === 'idempotency-key') keyed = value !== null && value !== undefined;
    }
    return [policy, keyed];
  }

  /**
   * Sends a request. options: params, body | json | form (+ files), headers, cookies,
   * timeout, proxy, allowRedirects, headerOrder, hostOverride, stream, maxContentSize,
   * retries, signal. Resolves with a Response.
   */
  async request(method, url, options = {}) {
    const o = { ...checkOptions('request()', options, REQUEST_OPTIONS) };
    method = String(method).toUpperCase();
    const signal = o.signal || null;
    if (signal !== null && (typeof signal !== 'object' || typeof signal.addEventListener !== 'function')) {
      throw new TypeError('signal must be an AbortSignal');
    }
    this._checkOpen();
    if (signal && signal.aborted) throw abortError(signal, method, url);
    const [policy, keyed] = this._retryFor(o);
    if (policy.total && o.files) {
      // every attempt sends the same content: Blobs and streams in files are read once
      o.files = await require('./multipart').resolveFiles(o.files);
    }
    if (policy.total && o.body !== undefined && body.isBlob(o.body)) o.body = Buffer.from(await o.body.arrayBuffer());
    const flags = this._flags(o.proxy, url);
    let attempt = 0;
    for (;;) {
      attempt += 1;
      let response;
      try {
        response = await this._send(method, url, o, flags, signal);
      } catch (error) {
        if (!(error instanceof RequestError)) throw error;
        const wait = policy.afterError(method, error, attempt, keyed);
        error.attempts = attempt;
        if (wait === null || this._closed || (signal && signal.aborted)) throw error;
        await pause(wait, signal, method, url);
        if (this._closed) throw error;
        continue;
      }
      response.attempts = attempt;
      const wait = policy.afterResponse(method, response, attempt, keyed);
      if (wait === null || this._closed) return response;
      await response.close();
      await pause(wait, signal, method, url);
    }
  }

  get(url, options) { return this.request('GET', url, options); }

  head(url, options) { return this.request('HEAD', url, options); }

  post(url, options) { return this.request('POST', url, options); }

  put(url, options) { return this.request('PUT', url, options); }

  patch(url, options) { return this.request('PATCH', url, options); }

  delete(url, options) { return this.request('DELETE', url, options); }

  options(url, options) { return this.request('OPTIONS', url, options); }

  /** Opens a WebSocket on this session's profile, cookies and proxy (lib/websocket.js). */
  websocket(url, options = {}) {
    return require('./websocket').connect(this, url, options);
  }

  /**
   * Closes the session: requests still running get grace milliseconds (null = wait for
   * them), then they are cancelled; open response streams and the native sessions close.
   */
  async close(grace = 5000) {
    if (this._closed) return;
    this._closed = true;
    forgotten.unregister(this);
    if (this._inflight.size) {
      const idle = new Promise((resolve) => { this._idle = resolve; });
      if (grace === null || grace === undefined) await idle;
      else {
        let timer;
        await Promise.race([idle, new Promise((resolve) => { timer = setTimeout(resolve, Math.max(0, grace)); })]);
        clearTimeout(timer);
      }
      for (const handle of [...this._inflight.values()]) handle.cancel();
      if (this._inflight.size) await new Promise((resolve) => { this._idle = resolve; });
    }
    await Promise.all([...this._streams].map((ref) => ref.deref()).filter(Boolean).map((stream) => stream.close()));
    for (const id of [this._sessionId, ...this._proxySessions]) closeNative(id);
    if (this._websockets) await Promise.all([...this._websockets].map((ws) => ws.close().catch(() => {})));
  }

  toString() { return `<Session ${this.clientIdentifier || 'ja3'}${this._closed ? ' closed' : ''}>`; }

  [Symbol.for('nodejs.util.inspect.custom')]() { return this.toString(); }
}

// `await using session = new Session()` (Node 20+, where Symbol.asyncDispose exists)
if (typeof Symbol.asyncDispose === 'symbol') {
  Session.prototype[Symbol.asyncDispose] = async function dispose() { await this.close(); };
}

/** scheme://host:port of a proxy URL (null stays null). */
function proxyDisplay(url) {
  if (url === null || url === undefined) return null;
  let parsed;
  try { parsed = new URL(url); } catch { return safeUrl(url); }
  return `${parsed.protocol}//${parsed.hostname}${parsed.port ? `:${parsed.port}` : ''}`;
}

function closeNative(id) {
  try { native.closeSession(id); } catch (error) { if (!(error instanceof TLSClientError)) throw error; }
}

function noProxyOption(value, option) {
  if (value !== null && value !== undefined && typeof value !== 'string' && !Array.isArray(value)) {
    throw new SessionConfigurationError(`${option} must be a string or a list of hosts, got ${opts.typeName(value)}`);
  }
  try { return new NoProxy(value); } catch (error) {
    if (error instanceof RangeError || error instanceof TypeError) {
      throw new SessionConfigurationError(String(error.message).replace('no_proxy', option));
    }
    throw error;
  }
}

/** The HTTP versions a client never speaks (tamamo _checkClientProtocol). */
function checkClientProtocol(httpVer, identifier, headerStyle = 'raw') {
  if ((httpVer === '2' || httpVer === '3') && headerStyle === 'urlconnection') {
    throw new SessionConfigurationError(`httpVersion: '${httpVer}' with headerStyle: 'urlconnection': HttpURLConnection speaks HTTP/1.1 only`);
  }
  if (httpVer === '2' && Object.prototype.hasOwnProperty.call(profiles.NO_HTTP2, identifier)) {
    throw new SessionConfigurationError(`httpVersion: '2' with profile ${JSON.stringify(identifier)}: ${profiles.NO_HTTP2[identifier]}; this client never sends HTTP/2`);
  }
  if (httpVer === '3' && Object.prototype.hasOwnProperty.call(profiles.NO_HTTP3, identifier)) {
    throw new SessionConfigurationError(`httpVersion: '3' with profile ${JSON.stringify(identifier)}: ${profiles.NO_HTTP3[identifier]}; this client never sends HTTP/3`);
  }
}

// ---- one-shot requests ----

/** Splits the options of a module-level request into session and request options. */
function splitOptions(where, options = {}) {
  const all = new Set([...SESSION_OPTIONS, ...REQUEST_OPTIONS]);
  checkOptions(where, options, all);
  const sessionOptions = {};
  const requestOptions = {};
  for (const [key, value] of Object.entries(options || {})) {
    // headers, cookies, timeout, proxy, retries, headerOrder, maxContentSize: per request
    if (REQUEST_OPTIONS.has(key)) requestOptions[key] = value;
    else sessionOptions[key] = value;
  }
  return [sessionOptions, requestOptions];
}

/** One request on a session of its own; session options (profile, verify, ...) accepted too. */
async function request(method, url, options = {}) {
  const [sessionOptions, requestOptions] = splitOptions('tamamo.request()', options);
  const session = new Session(sessionOptions);
  let response;
  try { response = await session.request(method, url, requestOptions); } catch (error) {
    await session.close();
    throw error;
  }
  if (response._stream === null) await session.close();
  else response._owner = session; // closed with the stream
  return response;
}

/** describe(): the fingerprint of a profile, from one request to a native local server. */
async function describe(profile = null, options = {}) {
  for (const name of ['proxy', 'udpProxy', 'localAddress', 'resolve', 'dns']) {
    if (options[name] !== undefined && options[name] !== null) {
      throw new SessionConfigurationError(`describe() connects to a local server only; remove ${name}`);
    }
  }
  const sessionOptions = { ...options, verify: false, trustEnv: false };
  if (profile !== null) {
    if (sessionOptions.profile !== undefined && sessionOptions.profile !== null && sessionOptions.profile !== profile) {
      throw new SessionConfigurationError('pass the profile once: as the argument or as profile');
    }
    sessionOptions.profile = profile;
  }
  const session = new Session(sessionOptions);
  try {
    if (session.httpVersion === '3') {
      throw new SessionConfigurationError('describe() covers TCP connections; HTTP/3 fingerprints are not described');
    }
    const flags = session._flags(null, 'https://localhost/');
    const response = await session._send('GET', 'https://localhost/', {}, flags, null, true);
    const fp = response.fingerprint || {};
    const headers = (fp.request_headers || []).map(([name, value]) => [name,
      ['host', ':authority'].includes(String(name).toLowerCase()) ? 'localhost' : value]);
    const userAgent = headers.find(([k]) => String(k).toLowerCase() === 'user-agent');
    const out = {
      client_identifier: session.clientIdentifier || null, user_agent: userAgent ? userAgent[1] : null,
      http_version: response.httpVersion, tls_resumption: session.tlsResumption,
    };
    for (const key of ['ja3', 'ja3_hash_md5', 'ja4', 'ja4_r', 'akamai_fingerprint', 'akamai_hash_sha256_96',
      'alpn_offered', 'tls_extensions', 'tls_version']) out[key] = fp[key] === undefined ? null : fp[key];
    if (response.httpVersion !== '2') { out.akamai_fingerprint = null; out.akamai_hash_sha256_96 = null; }
    out.request_headers = headers;
    const dependent = new Set(['cookie', 'content-length', 'content-type', 'transfer-encoding', 'authorization',
      'proxy-authorization', 'referer', 'origin', 'range', 'if-none-match', 'if-modified-since', 'if-match',
      'if-unmodified-since', 'if-range']);
    out.header_order = headers.map(([name]) => String(name).toLowerCase()).filter((n) => !n.startsWith(':') && !dependent.has(n));
    return out;
  } finally {
    await session.close();
  }
}

module.exports = {
  Session, Response, request, describe, checkOptions, splitOptions, ProfileValue, RequestHandle, abortError,
  SESSION_OPTIONS, REQUEST_OPTIONS, LAYER_STYLES, closeNative,
};
