'use strict';
// Checks and conversions of session and request options (tamamo/__init__.py: _resolveMap,
// _dnsServer, _proxyUrl, _proxyAuth, _caFile, _certFile, _verify, _proxyVerify, _urlProblem,
// TimeoutConfig, Retry, _version, _checkProtocol, _transportFlags, ...). Same messages,
// except that JavaScript names (camelCase options, milliseconds) appear where the user
// wrote them.

const fs = require('node:fs');
const net = require('node:net');
const { SessionConfigurationError, InvalidRequestError, TLSClientError } = require('./errors');
const { urlsplit } = require('./urlsplit');

const PROXY_SCHEMES = ['http', 'https', 'socks5', 'socks5h', 'socks4', 'socks4a'];
// the characters of the user info of a URL (RFC 3986); any other must be percent-encoded
const USERINFO_CHARS = new Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:%@");

function repr(value) {
  if (typeof value === 'string') return `'${value.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
  if (value === null || value === undefined) return String(value);
  try { return JSON.stringify(value); } catch { return String(value); }
}

function typeName(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'Array';
  if (typeof value === 'object') return (value.constructor && value.constructor.name) || 'Object';
  return typeof value;
}

/** A proxy URL for messages: everything up to its last @ hidden. */
function shownProxy(value) {
  const sep = value.indexOf('://');
  if (sep < 0) return value;
  const rest = value.slice(sep + 3);
  if (!rest.includes('@')) return value;
  return `${value.slice(0, sep)}://***@${rest.slice(rest.lastIndexOf('@') + 1)}`;
}

/** An IP address in Python's ipaddress text form, or null when it is none. */
function ipText(value) {
  if (typeof value !== 'string') return null;
  const kind = net.isIP(value);
  if (kind === 4) {
    // ipaddress refuses leading zeros ("01.2.3.4"); net.isIP does too
    return value;
  }
  if (kind === 6) return ipv6Text(value);
  return null;
}

/** The short form of an IPv6 address (RFC 5952, as Python prints it). */
function ipv6Text(address) {
  let text = address.toLowerCase();
  let tail = [];
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  if (v4) {
    const octets = v4[1].split('.').map(Number);
    tail = [((octets[0] << 8) | octets[1]).toString(16), ((octets[2] << 8) | octets[3]).toString(16)];
    text = text.slice(0, -v4[1].length);
    if (text.endsWith(':') && !text.endsWith('::')) text = text.slice(0, -1);
  }
  let groups;
  if (text.includes('::')) {
    const [left, right] = text.split('::');
    const l = left ? left.split(':') : [];
    const r = right ? right.split(':') : [];
    const missing = 8 - l.length - r.length - tail.length;
    groups = [...l, ...Array(missing).fill('0'), ...r, ...tail];
  } else {
    groups = [...(text ? text.split(':') : []), ...tail];
  }
  groups = groups.map((g) => parseInt(g, 16).toString(16));
  // the longest run of two or more zero groups becomes ::
  let best = -1; let bestLen = 0;
  for (let i = 0; i < 8;) {
    if (groups[i] !== '0') { i++; continue; }
    let j = i;
    while (j < 8 && groups[j] === '0') j++;
    if (j - i > bestLen && j - i > 1) { best = i; bestLen = j - i; }
    i = j;
  }
  if (best < 0) return groups.join(':');
  const head = groups.slice(0, best).join(':');
  const rest = groups.slice(best + bestLen).join(':');
  return `${head}::${rest}`;
}

function isAscii(text) {
  return /^[\x00-\x7f]*$/.test(text);
}

/** resolve: host name -> IP address or addresses, checked and normalized. */
function resolveMap(resolve) {
  if (resolve === null || resolve === undefined) return null;
  const entries = resolve instanceof Map ? [...resolve.entries()]
    : typeof resolve === 'object' && !Array.isArray(resolve) ? Object.entries(resolve) : null;
  if (!entries) throw new SessionConfigurationError('resolve must be a mapping of host names to IP addresses');
  const out = {};
  for (const [name, value] of entries) {
    let host = typeof name === 'string' ? name.trim().replace(/\.+$/, '').toLowerCase() : '';
    if (!host || [...'/:@[]% '].some((c) => host.includes(c))) {
      throw new SessionConfigurationError(`resolve: ${repr(name)} is not a host name`);
    }
    if (!isAscii(host)) {
      let native = null;
      try { native = require('./native'); native.native(); } catch (error) {
        if (!(error instanceof TLSClientError)) throw error;
        native = null; // no native library yet: it checks and encodes the name itself
      }
      if (native) {
        try { host = native.host(host); } catch (error) {
          if (!(error instanceof TLSClientError)) throw error;
          throw new SessionConfigurationError(`resolve: ${repr(name)} is not a host name (${error.message})`);
        }
      }
    }
    if (host.length > 253 || host.split('.').some((label) => !label || label.length > 63)) {
      throw new SessionConfigurationError(`resolve: ${repr(name)} is not a host name (an empty label, a label `
        + 'longer than 63 bytes or a name longer than 253)');
    }
    if (net.isIP(host)) throw new SessionConfigurationError(`resolve: ${repr(name)} is an IP address, not a host name`);
    const values = typeof value === 'string' ? [value] : Array.isArray(value) || value instanceof Set ? [...value] : [value];
    if (!values.length) throw new SessionConfigurationError(`resolve: ${repr(name)} has no address`);
    for (const item of values) {
      const address = typeof item === 'string' && !item.includes('%')
        ? ipText(item.trim().replace(/^\[+|\]+$/g, '')) : null;
      if (address === null) throw new SessionConfigurationError(`resolve: ${repr(name)}: ${repr(item)} is not an IP address`);
      (out[host] = out[host] || []).push(address);
    }
  }
  return Object.keys(out).length ? out : null;
}

/** dns: a DNS-over-HTTPS URL or the IP address of a DNS server. */
function dnsServer(dns) {
  if (dns === null || dns === undefined) return null;
  const value = typeof dns === 'string' ? dns.trim() : '';
  if (value.toLowerCase().startsWith('https://')) {
    try { if (urlsplit(value.replace('{?dns}', '')).hostname) return value; } catch { /* below */ }
  } else {
    const server = value.toLowerCase().startsWith('udp://') ? value.slice(6) : value;
    let host = server; let port = null;
    if (server.startsWith('[')) {
      const close = server.indexOf(']');
      host = close < 0 ? server.slice(1) : server.slice(1, close);
      const rest = close < 0 ? '' : server.slice(close + 1);
      port = rest.startsWith(':') ? rest.slice(1) : !rest ? null : '';
    } else if (server.split(':').length === 2) {
      [host, port] = server.split(':');
    }
    const portOk = port === null || (/^[0-9]+$/.test(port) && Number(port) > 0 && Number(port) < 65536);
    if (portOk && !host.includes('%') && net.isIP(host)) return value;
  }
  throw new SessionConfigurationError(`dns must be an https:// DNS-over-HTTPS URL or the IP address of a DNS server, not ${repr(dns)}`);
}

const SYN_OSES = ['android', 'ios', 'linux', 'macos', 'windows'];
// a proxied route cannot carry a tcpSyn session's connections (native/tcpsyn.go errSynProxy)
const SYN_PROXY = "tcpSyn: the target sees the SYN of the proxy, not this host's; tcpSyn needs a direct connection";

/** tcpSyn: the OS whose TCP SYN the session's connections send (tamamo _tcpSyn,
 * docs/tcp-syn.md): 'profile' (the profile's clientOs), an OS name, or null (this host's
 * own SYN). profile: the session's profile, null for ja3String. */
function tcpSyn(value, { profile, clientOs }) {
  if (value === null || value === undefined) return null;
  // as Go's WithTCPSyn and tamamo._tcpSyn read it: only space, tab, CR and LF trimmed and
  // only A-Z lowered (trim() takes U+FEFF and U+00A0; toLowerCase() other letters too)
  const name = typeof value === 'string'
    ? value.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '').replace(/[A-Z]/g, (c) => c.toLowerCase())
    : null;
  if (name !== 'profile' && !SYN_OSES.includes(name)) {
    throw new SessionConfigurationError(`tcpSyn must be 'profile', one of ${SYN_OSES.join(', ')}, or null; got ${repr(value)}`);
  }
  if (process.platform !== 'win32') {
    throw new SessionConfigurationError("tcpSyn works on Windows only (through the WinDivert driver); "
      + "on this OS the SYN is the kernel's, see docs/tcp-syn.md");
  }
  if (name !== 'profile') return name;
  if (profile === null) {
    throw new SessionConfigurationError("tcpSyn: 'profile' needs a profile; with ja3String name the OS, e.g. tcpSyn: 'windows'");
  }
  return clientOs;
}

/** A proxy URL, checked before any request. "" means no proxy. */
function proxyUrl(value, option = 'proxy') {
  if (value === null || value === undefined || value === '') return value;
  if (typeof value !== 'string') throw new SessionConfigurationError(`${option} must be a URL string, got ${typeName(value)}`);
  const shown = shownProxy(value);
  if (!value.includes('://')) {
    throw new SessionConfigurationError(`${option} ${repr(shown)} has no scheme; write it as http://host:port `
      + `(or ${PROXY_SCHEMES.slice(1).map((s) => `${s}://`).join(', ')})`);
  }
  let parts;
  try { parts = urlsplit(value); } catch {
    throw new SessionConfigurationError(`${option} ${repr(shown)}: invalid URL`);
  }
  const scheme = parts.scheme.toLowerCase();
  if (!PROXY_SCHEMES.includes(scheme)) {
    const original = value.slice(0, value.indexOf(':'));
    throw new SessionConfigurationError(`${option} ${repr(shown)}: unsupported scheme ${repr(original)}; `
      + `use one of ${PROXY_SCHEMES.map((s) => `${s}://`).join(', ')}`);
  }
  const rest = value.slice(value.indexOf('://') + 3);
  const userinfo = rest.includes('@') ? rest.slice(0, rest.lastIndexOf('@')) : '';
  const bad = [...userinfo].find((c) => !USERINFO_CHARS.has(c));
  if (bad !== undefined) {
    const what = { ' ': 'a space', '\\': 'a backslash' }[bad] || repr(bad);
    const hint = bad === '\\' ? ' (DOMAIN\\user as DOMAIN%5Cuser)' : '';
    throw new SessionConfigurationError(`${option} ${repr(shown)}: the user name or password holds ${what}; `
      + `write it as ${encodeURIComponent(bad).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)}${hint}`);
  }
  let port;
  try { port = parts.port; } catch { throw new SessionConfigurationError(`${option} ${repr(shown)}: invalid port`); }
  if (!parts.hostname) throw new SessionConfigurationError(`${option} ${repr(shown)}: no host`);
  if (/%(?![0-9A-Fa-f]{2})/.test(value)) {
    throw new SessionConfigurationError(`${option} ${repr(shown)}: invalid percent-escape; write % as %25`);
  }
  if (port === null && scheme.startsWith('socks')) {
    throw new SessionConfigurationError(`${option} ${repr(shown)}: a SOCKS proxy needs a port (usually 1080)`);
  }
  return value;
}

const PROXY_AUTH = ['basic', 'digest', 'ntlm', 'negotiate', 'auto'];

function proxyAuth(value) {
  if (typeof value !== 'string' || !PROXY_AUTH.includes(value.toLowerCase())) {
    throw new SessionConfigurationError(`proxyAuth must be one of ${PROXY_AUTH.map(repr).join(', ')}, got ${repr(value)}`);
  }
  return value.toLowerCase();
}

function pathOf(value) {
  if (value instanceof URL) return require('node:url').fileURLToPath(value);
  return value;
}

/** The CAs of a PEM file, handed to the native layer now; returns their id. */
function caFile(value, option) {
  const file = pathOf(value);
  if (typeof file !== 'string') throw new SessionConfigurationError(`${option}: the path must be a string, got ${typeName(file)}`);
  if (!file) throw new SessionConfigurationError(`${option}: the path is empty`);
  let pem;
  try {
    if (fs.statSync(file).isDirectory()) {
      throw new SessionConfigurationError(`${option}: ${repr(file)} is a directory; give a PEM file of CA certificates`);
    }
    pem = fs.readFileSync(file);
  } catch (error) {
    if (error instanceof SessionConfigurationError) throw error;
    throw new SessionConfigurationError(`${option}: cannot read ${repr(file)}: ${error.message}`);
  }
  const native = require('./native');
  const result = native.callJson('tamamo_ca_add', pem, pem.length);
  if (!('id' in result)) throw new SessionConfigurationError(`${option}: ${repr(file)} ${result.error || 'cannot be read'}`);
  return String(result.id);
}

/** cert / proxyCert: a PEM file with chain and key, or [certificate file, key file]. */
function certFile(value, option) {
  if (value === null || value === undefined) return null;
  let paths;
  if (typeof value === 'string' || value instanceof URL) paths = [value];
  else if (Array.isArray(value) && value.length === 2) {
    ['certificate file', 'key file'].forEach((name, index) => {
      if (typeof value[index] !== 'string' && !(value[index] instanceof URL)) {
        throw new SessionConfigurationError(`${option}: the ${name} must be a path, got ${typeName(value[index])}`);
      }
    });
    paths = value;
  } else {
    throw new SessionConfigurationError(`${option} must be the path of a PEM file with the certificate and its key, `
      + `or a [certificate file, key file] pair, got ${typeName(value)}`);
  }
  const files = paths.map((item) => {
    const file = pathOf(item);
    if (!file) throw new SessionConfigurationError(`${option}: the path is empty`);
    try {
      if (fs.statSync(file).isDirectory()) throw new SessionConfigurationError(`${option}: ${repr(file)} is a directory, not a PEM file`);
      return [file, fs.readFileSync(file)];
    } catch (error) {
      if (error instanceof SessionConfigurationError) throw error;
      throw new SessionConfigurationError(`${option}: cannot read ${repr(file)}: ${error.message}`);
    }
  });
  const [certPath, certPem] = files[0];
  const [keyPath, keyPem] = files[files.length - 1];
  const native = require('./native');
  const result = native.callJson('tamamo_cert_add', certPem, certPem.length, keyPem, keyPem.length);
  if (!('id' in result)) {
    const file = result.file === 'key' ? keyPath : certPath;
    throw new SessionConfigurationError(`${option}: ${repr(file)} ${result.error || 'cannot be read'}`);
  }
  return String(result.id);
}

/** verify: the id of the CAs of verify: 'ca.pem'; null for true and false. */
function verifyOption(value) {
  if (typeof value === 'boolean') return null;
  if (typeof value !== 'string' && !(value instanceof URL)) {
    throw new SessionConfigurationError(`verify must be true, false or the path of a PEM CA file, got ${typeName(value)}`);
  }
  return caFile(value, 'verify');
}

/** proxyVerify: [check the certificate, CA id]; null = follow verify. */
function proxyVerifyOption(value) {
  if (value === null || value === undefined || typeof value === 'boolean') return [value === undefined ? null : value, null];
  if (typeof value !== 'string' && !(value instanceof URL)) {
    throw new SessionConfigurationError('proxyVerify must be true, false, null (follow verify) or the path '
      + `of a PEM CA file, got ${typeName(value)}`);
  }
  return [true, caFile(value, 'proxyVerify')];
}

/** Why a request URL cannot be sent, or null. */
function urlProblem(url) {
  if (typeof url !== 'string') return `URL must be a string, not ${typeName(url)}`;
  if (/[\r\n\x00]/.test(url)) return 'URL contains control characters';
  const { browserUrl } = require('./proxies');
  let parts; let port;
  try { parts = urlsplit(browserUrl(url)); port = parts.port; } catch (error) { return `invalid URL: ${error.message}`; }
  const scheme = parts.scheme.toLowerCase();
  if (!scheme) return 'URL has no scheme; use http:// or https://';
  if (scheme !== 'http' && scheme !== 'https') return `unsupported URL scheme ${repr(url.slice(0, url.indexOf(':')))}; use http:// or https://`;
  if (!parts.hostname) return 'URL has no host';
  if (port === 0) return 'invalid URL port 0';
  return null;
}

// ---- timeouts ----

/**
 * Split timeouts in milliseconds (null = no limit for that stage): total, connect, read,
 * write; the stages of tamamo.TimeoutConfig.
 */
class TimeoutConfig {
  constructor({ total = null, connect = null, read = null, write = null } = {}) {
    for (const [name, value] of Object.entries({ total, connect, read, write })) {
      if (value === null || value === undefined) continue;
      if (typeof value !== 'number' || !(value > 0) || !Number.isFinite(value)) {
        throw new SessionConfigurationError(`timeout ${name} must be a positive number of milliseconds or null, got ${repr(value)}`);
      }
    }
    this.total = total === undefined ? null : total;
    this.connect = connect === undefined ? null : connect;
    this.read = read === undefined ? null : read;
    this.write = write === undefined ? null : write;
    Object.freeze(this);
  }
}

/** timeout: a number (total ms), [connect, read], a TimeoutConfig or its plain object, null (no limits). */
function timeoutConfig(value) {
  if (value === null || value === undefined) return new TimeoutConfig();
  if (value instanceof TimeoutConfig) return value;
  if (Array.isArray(value)) {
    if (value.length !== 2) throw new SessionConfigurationError('timeout array must be [connect, read]');
    return new TimeoutConfig({ connect: value[0], read: value[1] });
  }
  if (typeof value === 'object') {
    const unknown = Object.keys(value).filter((k) => !['total', 'connect', 'read', 'write'].includes(k));
    if (unknown.length) throw new SessionConfigurationError(`timeout: unknown stage ${repr(unknown[0])}; use total, connect, read, write`);
    return new TimeoutConfig(value);
  }
  return new TimeoutConfig({ total: value });
}

/** Native milliseconds of a stage: 0 = no limit. */
function ms(value) {
  return value === null || value === undefined ? 0 : Math.max(1, Math.round(value));
}

// ---- retries ----

const IDEMPOTENT_METHODS = ['GET', 'HEAD', 'OPTIONS', 'TRACE', 'PUT', 'DELETE'];

/** Automatic retries (tamamo.Retry; backoff and maxBackoff in milliseconds). */
class Retry {
  constructor({ total = 3, backoff = 500, maxBackoff = 30000, methods = IDEMPOTENT_METHODS, statuses = [],
    respectRetryAfter = true } = {}) {
    if (!Number.isInteger(total) || total < 0) throw new SessionConfigurationError(`retries: total must be an integer >= 0, got ${repr(total)}`);
    for (const [name, value] of [['backoff', backoff], ['maxBackoff', maxBackoff]]) {
      if (typeof value !== 'number' || !(value >= 0)) throw new SessionConfigurationError(`retries: ${name} must be a number >= 0, got ${repr(value)}`);
    }
    let methodSet = null;
    if (methods !== null) {
      if (typeof methods === 'string' || typeof methods[Symbol.iterator] !== 'function') {
        throw new SessionConfigurationError(`retries: methods must be a collection of method names or null, got ${repr(methods)}`);
      }
      methodSet = new Set([...methods].map((m) => String(m).toUpperCase()));
    }
    if (typeof statuses === 'string' || typeof statuses === 'number' || !statuses || typeof statuses[Symbol.iterator] !== 'function') {
      throw new SessionConfigurationError(`retries: statuses must be a collection of codes, got ${repr(statuses)}`);
    }
    const statusSet = new Set(statuses);
    for (const code of statusSet) {
      if (!Number.isInteger(code) || code < 100 || code > 599) throw new SessionConfigurationError(`retries: status ${repr(code)} is not an HTTP status code`);
    }
    this.total = total;
    this.backoff = backoff;
    this.maxBackoff = maxBackoff;
    this.methods = methodSet;
    this.statuses = statusSet;
    this.respectRetryAfter = Boolean(respectRetryAfter);
    Object.freeze(this);
  }

  allows(method, keyed = false) {
    return keyed || this.methods === null || this.methods.has(method.toUpperCase());
  }

  pause(attempt) {
    const delay = Math.min(this.maxBackoff, this.backoff * 2 ** Math.min(attempt - 1, 62));
    return delay > 0 ? delay / 2 + Math.random() * (delay / 2) : 0;
  }

  /** Pause in ms before the next attempt after error, or null to give up. */
  afterError(method, error, attempt, keyed = false) {
    if (attempt > this.total || !error.retryable) return null;
    let sent = error._sent;
    if (sent === undefined || sent === null) sent = error.stage !== 'connect';
    if (sent && !this.allows(method, keyed)) return null;
    return this.pause(attempt);
  }

  afterResponse(method, response, attempt, keyed = false) {
    if (attempt > this.total || !this.statuses.has(response.status) || !this.allows(method, keyed)) return null;
    if (this.respectRetryAfter) {
      const wait = retryAfter(response);
      if (wait !== null) return wait <= this.maxBackoff ? wait : null;
    }
    return this.pause(attempt);
  }
}

/** Milliseconds from a Retry-After header (delay-seconds or an HTTP date), or null. */
function retryAfter(response) {
  const values = response.headers.getAll('Retry-After');
  if (!values.length) return null;
  const value = values[0].trim();
  if (/^[0-9]+$/.test(value)) return Number(value) * 1000;
  const when = Date.parse(value);
  if (Number.isNaN(when)) return null;
  return Math.max(0, when - Date.now());
}

function retryPolicy(value) {
  if (value === null || value === undefined) return new Retry({ total: 0 });
  if (value instanceof Retry) return value;
  if (Number.isInteger(value)) return new Retry({ total: value });
  if (typeof value === 'object' && !Array.isArray(value)) return new Retry(value);
  throw new SessionConfigurationError(`retries must be an integer, a tamamo Retry or its options, got ${repr(value)}`);
}

// ---- protocols ----

function version(value) {
  if (value === null || value === undefined || String(value).toLowerCase() === 'auto') return 'auto';
  if ([1, '1', '1.1', 'h1'].includes(value)) return '1.1';
  if ([2, '2', 'h2'].includes(value)) return '2';
  if ([3, '3', 'h3', 'quic'].includes(value)) return '3';
  throw new SessionConfigurationError(`invalid httpVersion: ${repr(value)}`);
}

/** Whether QUIC can take this route: direct, SOCKS5, or udpProxy. */
function carriesQuic(proxy, udpProxy) {
  return !proxy || Boolean(udpProxy) || /^socks5h?:\/\//i.test(proxy);
}

function tlsUrl(url) {
  try { return typeof url === 'string' && urlsplit(url).scheme.toLowerCase() === 'https'; } catch { return false; }
}

function transportFlags(httpVer, { forceHttp1, disableHttp3, headerStyle, quic }) {
  if (headerStyle === 'urlconnection') { forceHttp1 = true; disableHttp3 = true; }
  return {
    forceHttp1: Boolean(forceHttp1) || httpVer === '1.1',
    disableHttp3: Boolean(disableHttp3) || httpVer === '2' || (httpVer === '3' && !quic),
    withProtocolRacing: httpVer === '3' && quic,
  };
}

function checkProtocol({ httpVersion, forceHttp1, disableHttp3, keepAlpn, udpProxy, proxy, alpn }) {
  const httpVer = version(httpVersion);
  const forced = forceHttp1 || httpVer === '1.1';
  if (forceHttp1 && (httpVer === '2' || httpVer === '3')) {
    throw new SessionConfigurationError(`forceHttp1: true conflicts with httpVersion: ${repr(httpVer)}`);
  }
  if (disableHttp3 && httpVer === '3') throw new SessionConfigurationError("httpVersion: '3' conflicts with disableHttp3: true");
  if (keepAlpn && !forced) {
    throw new SessionConfigurationError("keepAlpn: true needs httpVersion: '1.1' (or forceHttp1: true); "
      + "with httpVersion: 'auto' the profile's ALPN is already sent unchanged");
  }
  if (keepAlpn && udpProxy) throw new SessionConfigurationError('keepAlpn cannot be combined with udpProxy');
  if (httpVer === '3' && proxy && !carriesQuic(proxy, udpProxy)) {
    throw new SessionConfigurationError(`HTTP/3 for an https:// URL through the ${proxy.split(':', 1)[0].toLowerCase()}:// proxy: QUIC `
      + "needs UDP, which only SOCKS5 tunnels. Use a socks5:// proxy, add udpProxy: 'socks5://...' for QUIC, or disable HTTP/3");
  }
  if (alpn === null || alpn === undefined) return;
  const offer = [...alpn];
  if (!offer.length || !offer.every((p) => typeof p === 'string' && p)) {
    throw new SessionConfigurationError('alpnProtocols must be a non-empty list of protocol names');
  }
  if (forced && !keepAlpn && !(offer.length === 1 && offer[0] === 'http/1.1')) {
    throw new SessionConfigurationError(`alpnProtocols: ${JSON.stringify(offer)} conflicts with forced HTTP/1.1: the ClientHello would offer `
      + "['http/1.1'] instead. Pass alpnProtocols: ['http/1.1'], or keepAlpn: true to offer this list and still speak HTTP/1.1");
  }
  if (keepAlpn && !offer.includes('http/1.1')) {
    throw new SessionConfigurationError(`keepAlpn: true with alpnProtocols: ${JSON.stringify(offer)}: the server cannot select http/1.1`);
  }
  if (httpVer === '2' && !offer.includes('h2')) {
    throw new SessionConfigurationError(`httpVersion: '2' with alpnProtocols: ${JSON.stringify(offer)}: h2 is not offered`);
  }
}

module.exports = {
  PROXY_SCHEMES, repr, typeName, shownProxy, ipText, ipv6Text, isAscii, resolveMap, dnsServer, proxyUrl, proxyAuth,
  caFile, certFile, verifyOption, proxyVerifyOption, urlProblem, TimeoutConfig, timeoutConfig, ms,
  IDEMPOTENT_METHODS, Retry, retryAfter, retryPolicy, version, carriesQuic, tlsUrl, transportFlags,
  checkProtocol, InvalidRequestError, SYN_OSES, SYN_PROXY, tcpSyn,
};
