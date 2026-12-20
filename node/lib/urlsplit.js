'use strict';
// urllib.parse.urlsplit of Python for the checks the session copies from tamamo/__init__.py:
// the WHATWG URL parser of Node normalizes and rejects differently (it drops default ports,
// percent-encodes, refuses some hosts urllib takes), so the option checks would not give the
// same answers with it.

const SCHEME = /^[A-Za-z][A-Za-z0-9+.-]*$/;

class SplitResult {
  constructor(scheme, netloc, path, query, fragment) {
    this.scheme = scheme;
    this.netloc = netloc;
    this.path = path;
    this.query = query;
    this.fragment = fragment;
  }

  get userinfo() {
    const at = this.netloc.lastIndexOf('@');
    return at < 0 ? null : this.netloc.slice(0, at);
  }

  get username() {
    const info = this.userinfo;
    if (info === null) return null;
    const colon = info.indexOf(':');
    return colon < 0 ? info : info.slice(0, colon);
  }

  get password() {
    const info = this.userinfo;
    if (info === null) return null;
    const colon = info.indexOf(':');
    return colon < 0 ? null : info.slice(colon + 1);
  }

  hostinfo() {
    // as urllib's _hostinfo: the first "[" of the host part, the port after the ":" that
    // follows its "]"
    const hostinfo = this.netloc.slice(this.netloc.lastIndexOf('@') + 1);
    const open = hostinfo.indexOf('[');
    let host;
    let port;
    if (open >= 0) {
      const bracketed = hostinfo.slice(open + 1);
      const close = bracketed.indexOf(']');
      host = close < 0 ? bracketed : bracketed.slice(0, close);
      const after = close < 0 ? '' : bracketed.slice(close + 1);
      const colon = after.indexOf(':');
      port = colon < 0 ? '' : after.slice(colon + 1);
    } else {
      const colon = hostinfo.indexOf(':');
      host = colon < 0 ? hostinfo : hostinfo.slice(0, colon);
      port = colon < 0 ? '' : hostinfo.slice(colon + 1);
    }
    return [host, port || null];
  }

  /** Lower-case host without brackets; null when there is none. */
  get hostname() {
    const [host] = this.hostinfo();
    if (!host) return null;
    // a zone of an IPv6 address keeps its case (urllib)
    const percent = host.indexOf('%');
    return percent < 0 ? host.toLowerCase() : host.slice(0, percent).toLowerCase() + host.slice(percent);
  }

  /** The port as a number, null without one; throws RangeError for an invalid port. */
  get port() {
    const [, port] = this.hostinfo();
    if (port === null || port === '') return null;
    if (!/^[0-9]+$/.test(port)) throw new RangeError(`Port could not be cast to integer value as '${port}'`);
    const value = Number(port);
    if (value > 65535) throw new RangeError('Port out of range 0-65535');
    return value;
  }

  geturl() {
    return urlunsplit([this.scheme, this.netloc, this.path, this.query, this.fragment]);
  }
}

/** Python's urlsplit (default scheme '', fragments allowed). */
function urlsplit(url) {
  // urllib strips leading C0 controls and spaces, and removes tab and newlines
  let rest = String(url).replace(/^[\x00-\x20]+/, '').replace(/[\t\r\n]/g, '');
  let scheme = '';
  const colon = rest.indexOf(':');
  if (colon > 0 && SCHEME.test(rest.slice(0, colon))) {
    scheme = rest.slice(0, colon).toLowerCase();
    rest = rest.slice(colon + 1);
  }
  let netloc = '';
  if (rest.startsWith('//')) {
    const end = rest.slice(2).search(/[/?#]/);
    netloc = end < 0 ? rest.slice(2) : rest.slice(2, 2 + end);
    rest = end < 0 ? '' : rest.slice(2 + end);
    if ((netloc.includes('[') && !netloc.includes(']')) || (netloc.includes(']') && !netloc.includes('['))) {
      throw new RangeError('Invalid IPv6 URL');
    }
    if (netloc.includes('[') && netloc.includes(']')) checkBracketedNetloc(netloc);
  }
  let fragment = '';
  const hash = rest.indexOf('#');
  if (hash >= 0) { fragment = rest.slice(hash + 1); rest = rest.slice(0, hash); }
  let query = '';
  const question = rest.indexOf('?');
  if (question >= 0) { query = rest.slice(question + 1); rest = rest.slice(0, question); }
  checkNetloc(netloc);
  return new SplitResult(scheme, netloc, rest, query, fragment);
}

// urllib's _check_bracketed_netloc: nothing before "[" or between "]" and ":", and in the
// brackets an IPv6 address or an IPvFuture
function checkBracketedNetloc(netloc) {
  const hostPort = netloc.slice(netloc.lastIndexOf('@') + 1);
  const open = hostPort.indexOf('[');
  let host;
  if (open >= 0) {
    if (open > 0) throw new RangeError('Invalid IPv6 URL');
    const bracketed = hostPort.slice(1);
    const close = bracketed.indexOf(']');
    host = close < 0 ? bracketed : bracketed.slice(0, close);
    const port = close < 0 ? '' : bracketed.slice(close + 1);
    if (port && !port.startsWith(':')) throw new RangeError('Invalid IPv6 URL');
  } else {
    const colon = hostPort.indexOf(':');
    host = colon < 0 ? hostPort : hostPort.slice(0, colon);
  }
  if (host.startsWith('v') || host.startsWith('V')) {
    if (!/^[vV][a-fA-F0-9]+\.[^\n]+$/.test(host)) throw new RangeError('IPvFuture address is invalid');
    return;
  }
  // lazily: lib/proxies.js (the ipaddress port) requires this module
  const address = require('./proxies').py.ipAddress(host);
  if (address.version === 4) throw new RangeError('An IPv4 address cannot be in brackets');
}

// urllib's _checknetloc: a netloc that NFKC maps to "/", "?", "#", "@" or ":" (such as
// "\u2100", "a/c") is refused
function checkNetloc(netloc) {
  if (!netloc || /^[\x00-\x7f]*$/.test(netloc)) return;
  const n = netloc.replace(/[@:#?]/g, '');
  const normalized = n.normalize('NFKC');
  if (n === normalized) return;
  for (const c of '/?#@:') {
    if (normalized.includes(c)) {
      throw new RangeError(`netloc '${netloc}' contains invalid characters under NFKC normalization`);
    }
  }
}

function urlunsplit([scheme, netloc, path, query, fragment]) {
  let url = path;
  if (netloc || (scheme && path.startsWith('//'))) {
    if (path && !path.startsWith('/')) url = `/${url}`;
    url = `//${netloc || ''}${url}`;
  }
  if (scheme) url = `${scheme}:${url}`;
  if (query) url = `${url}?${query}`;
  if (fragment) url = `${url}#${fragment}`;
  return url;
}

module.exports = { urlsplit, urlunsplit, SplitResult };
