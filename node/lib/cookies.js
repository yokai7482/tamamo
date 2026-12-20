'use strict';
// Port of tamamo/cookies.py: the session's cookie jar, with (name, domain, path) identity.
//
// The jar is the single source of truth of a session: every request sends snapshot() to the
// native layer, which selects cookies per hop by RFC 6265 (domain / host-only, path,
// Secure, expiry) and reports what the server set or deleted (result.jarDelta), merged
// with applyNative(). Files (save / loadFile) are byte-compatible with the Python jar.
//
// Not ported: the http.cookiejar interop (stdlib Cookie / CookieJar in update(),
// get_cookie() returning an http.cookiejar.Cookie: here a JarCookie), pickling, the lock.
// Python's ValueError is a RangeError, TypeError a TypeError.

const fs = require('node:fs');
const nodePath = require('node:path');
const crypto = require('node:crypto');
const { fileURLToPath } = require('node:url');
const { urlsplit } = require('./urlsplit');
const { browserUrl, host: urlHost, noProxyHost, py } = require('./proxies');
const { TLSClientError } = require('./errors');

const {
  isAscii, cpLength, strip, rstrip, splitWhitespace, partition, splitlines, isDigit, pyFloat, pyInt, repr,
  pyStr, typeName, truthy, isPlainObject, unquote, jsonDumps, jsonLoads, ipAddress, ipv6Address,
} = py;

// what no host name has: the forbidden domain code points of the WHATWG URL standard
const NOT_IN_NAME = new Set([...Array.from({ length: 0x21 }, (_, i) => String.fromCharCode(i)), ...'#%/:<>?@[\\]^|\x7f']);
// the spaces that Go's strings.TrimSpace removes (unicode.IsSpace), as the native jar trims a domain
const SPACES = '\t\n\v\f\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a'
  + '\u2028\u2029\u202f\u205f\u3000';
// the dots that IDNA (UTS #46) maps to "."
const DOTS = /[\u3002\uff0e\uff61]/g;

const hasBadChar = (name) => Array.from(name).some((c) => NOT_IN_NAME.has(c));

/**
 * A cookie domain as the jar stores it: no spaces at the ends, no port, no leading or
 * trailing dot; an IPv6 address without brackets (its zone unescaped); a name in the form
 * of asciiHost. A domain that names no host is a RangeError; "" is the domain of a cookie
 * for every host.
 */
function normalizeDomain(domain) {
  if (typeof domain !== 'string') throw new TypeError(`the cookie domain must be a str, not ${typeName(domain)}`);
  let name = strip(strip(domain, SPACES).replace(DOTS, '.'), '.');
  let port = '';
  if (name.startsWith('[')) { // [::1], [::1]:8080, [fe80::1%25eth0]
    const close = name.indexOf(']', 1);
    if (close < 0) throw new RangeError(`the cookie domain ${repr(domain)} has no closing bracket`);
    port = name.slice(close + 1);
    if (port) port = port[0] === ':' ? port.slice(1) : 'x';
    name = ipv6(name.slice(1, close), domain, true);
  } else if (name.split(':').length === 2) [name, port] = name.split(':'); // name:port
  else if (name.includes(':')) name = ipv6(rstrip(name, '.'), domain, false); // ::1, fe80::1%eth0
  if (port && !/^[0-9]+$/.test(port)) {
    throw new RangeError(`the cookie domain ${repr(domain)} has a port that is not a number`);
  }
  if (!name.includes(':')) {
    name = strip(name, '.');
    if (hasBadChar(name)) throw new RangeError(`the cookie domain ${repr(domain)} is not a host name`);
    if (isAscii(name)) name = name.toLowerCase();
    else {
      let mapped = null;
      try { mapped = idnaName(name); } catch (error) {
        if (!(error instanceof TLSClientError)) throw error; // no native library: the name as it is
      }
      if (mapped === null) name = name.toLowerCase();
      else {
        // what IDNA refuses or maps to a character that no host name has ("℀" is "a/c")
        if (!isAscii(mapped) || hasBadChar(mapped)) throw new RangeError(`the cookie domain ${repr(domain)} is not a host name`);
        name = mapped;
      }
    }
    if (name && (cpLength(name) > 253 || name.split('.').some((label) => !label || cpLength(label) > 63))) {
      throw new RangeError(`the cookie domain ${repr(domain)} is not a host name: a label is empty or `
        + 'longer than 63 bytes, or the name longer than 253');
    }
  }
  if (domain && !name) throw new RangeError(`the cookie domain ${repr(domain)} names no host`);
  return name;
}

/** The domain of a lookup in the form of the jar, or null for one that names no host. */
function lookupDomain(domain) {
  if (typeof domain !== 'string') return null;
  try { return normalizeDomain(domain); } catch (error) {
    if (error instanceof RangeError) return null;
    throw error;
  }
}

/**
 * An IPv6 address (with a zone) in its short form. In brackets (escaped) the zone is
 * escaped as in a URL ("[fe80::1%25eth0]", RFC 6874); without them it is as it is.
 */
function ipv6(address, domain, escaped) {
  const [head, sep, rawZone] = partition(address, '%');
  let zone = rawZone;
  if (escaped && zone.startsWith('25') && cpLength(zone) > 2) zone = unquote(zone.slice(2));
  try { return String(ipv6Address(head + sep + zone)); } catch (error) {
    if (error instanceof RangeError) throw new RangeError(`the cookie domain ${repr(domain)} is not an IPv6 address`);
    throw error;
  }
}

/**
 * A host name in lower case and in the form the connection uses: not ASCII → IDNA in the
 * native library; an IPv6 address in its short form. Without the library, as it is.
 */
function asciiHost(hostName) {
  if (hostName.includes(':')) {
    try { return String(ipv6Address(hostName)); } catch (error) { if (!(error instanceof RangeError)) throw error; }
  }
  if (!isAscii(hostName)) {
    try { return idnaName(hostName); } catch (error) {
      if (error instanceof TLSClientError) return hostName.toLowerCase();
      throw error;
    }
  }
  return hostName.toLowerCase();
}

const idnaCache = new Map(); // one native call per name, not per cookie (lru_cache(512))
function idnaName(hostName) {
  if (idnaCache.has(hostName)) {
    const value = idnaCache.get(hostName);
    idnaCache.delete(hostName);
    idnaCache.set(hostName, value);
    return value;
  }
  const value = noProxyHost(hostName).replace(/\.+$/, '');
  idnaCache.set(hostName, value);
  if (idnaCache.size > 512) idnaCache.delete(idnaCache.keys().next().value);
  return value;
}

function isIp(hostName) {
  try { ipAddress(hostName); return true; } catch (error) {
    if (error instanceof RangeError) return false;
    throw error;
  }
}

/** RFC 6265 5.1.3 (an IP address only matches itself). */
function domainMatch(hostName, domain) {
  return hostName === domain || (!isIp(hostName) && hostName.endsWith(`.${domain}`));
}

/** RFC 6265 5.1.4. */
function pathMatch(requestPath, cookiePath) {
  requestPath = requestPath || '/';
  if (requestPath === cookiePath) return true;
  if (requestPath.startsWith(cookiePath)) return cookiePath.endsWith('/') || requestPath[cookiePath.length] === '/';
  return false;
}

// sameSite spellings of browser exports -> the attribute values the native jar reports
const SAME_SITE = new Map([['lax', 'Lax'], ['strict', 'Strict'], ['none', 'None'], ['no_restriction', 'None']]);

function flag(value) {
  if (typeof value === 'string') return ['true', '1', 'yes'].includes(strip(value).toLowerCase());
  return truthy(value);
}

// ---- dates (email.utils.parsedate_to_datetime, datetime.fromisoformat) ----------------

const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec', 'january',
  'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december'];
const DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];
const ZONES = new Map([['UT', 0], ['UTC', 0], ['GMT', 0], ['Z', 0], ['AST', -400], ['ADT', -300], ['EST', -500],
  ['EDT', -400], ['CST', -600], ['CDT', -500], ['MST', -700], ['MDT', -600], ['PST', -800], ['PDT', -700]]);

function intOrNull(text) {
  if (typeof text === 'number') return text;
  try { return pyInt(text); } catch { return null; }
}

/** email._parseaddr._parsedate_tz: [y, m, d, H, M, S, offset seconds | null] or null. */
function parsedateTz(text) {
  if (!text) return null;
  let data = splitWhitespace(text);
  if (!data.length) return null;
  if (data[0].endsWith(',') || DAYS.includes(data[0].toLowerCase())) data.shift();
  else {
    const i = data[0].lastIndexOf(',');
    if (i >= 0) data[0] = data[0].slice(i + 1);
  }
  if (data.length === 3) { // RFC 850 date
    const stuff = data[0].split('-');
    if (stuff.length === 3) data = [...stuff, ...data.slice(1)];
  }
  if (data.length === 4) {
    const s = data[3];
    let i = s.indexOf('+');
    if (i === -1) i = s.indexOf('-');
    if (i > 0) data.splice(3, 1, s.slice(0, i), s.slice(i));
    else data.push('');
  }
  if (data.length < 5) return null;
  let [dd, mm, yy, tm, tz] = data.slice(0, 5);
  if (!(dd && mm && yy)) return null;
  mm = mm.toLowerCase();
  if (!MONTHS.includes(mm)) {
    [dd, mm] = [mm, dd.toLowerCase()];
    if (!MONTHS.includes(mm)) return null;
  }
  let month = MONTHS.indexOf(mm) + 1;
  if (month > 12) month -= 12;
  if (dd.endsWith(',')) dd = dd.slice(0, -1);
  if (yy.indexOf(':') > 0) [yy, tm] = [tm, yy];
  if (yy.endsWith(',')) {
    yy = yy.slice(0, -1);
    if (!yy) return null;
  }
  if (!isDigit(Array.from(yy)[0] || '')) [yy, tz] = [tz, yy];
  if (tm.endsWith(',')) tm = tm.slice(0, -1);
  let parts = tm.split(':');
  let thh;
  let tmm;
  let tss;
  if (parts.length === 2) { [thh, tmm] = parts; tss = '0'; } else if (parts.length === 3) [thh, tmm, tss] = parts;
  else if (parts.length === 1 && parts[0].includes('.')) {
    parts = parts[0].split('.');
    if (parts.length === 2) { [thh, tmm] = parts; tss = 0; } else if (parts.length === 3) [thh, tmm, tss] = parts;
    else return null;
  } else return null;
  const values = [yy, dd, thh, tmm, tss].map(intOrNull);
  if (values.includes(null)) return null;
  let [year, day, hour, minute, second] = values; // eslint-disable-line prefer-const
  if (year < 100) year += year > 68 ? 1900 : 2000;
  let offset = null;
  tz = tz.toUpperCase();
  if (ZONES.has(tz)) offset = ZONES.get(tz);
  else {
    offset = intOrNull(tz);
    if (offset === 0 && tz.startsWith('-')) offset = null;
  }
  if (offset) {
    const sign = offset < 0 ? -1 : 1;
    const abs = Math.abs(offset);
    offset = sign * (Math.floor(abs / 100) * 3600 + (abs % 100) * 60);
  }
  return [year, month, day, hour, minute, second, offset];
}

const isLeap = (y) => y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
const daysInMonth = (y, m) => [31, isLeap(y) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1];

/** Days from 1970-01-01 (proleptic Gregorian). */
function daysFromCivil(y, m, d) {
  y -= m <= 2 ? 1 : 0;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

function checkDatetime(y, mo, d, h, mi, s, us) {
  if (!(y >= 1 && y <= 9999)) throw new RangeError(`year ${y} is out of range`);
  if (!(mo >= 1 && mo <= 12)) throw new RangeError('month must be in 1..12');
  if (!(d >= 1 && d <= daysInMonth(y, mo))) throw new RangeError('day is out of range for month');
  if (!(h >= 0 && h <= 23)) throw new RangeError('hour must be in 0..23');
  if (!(mi >= 0 && mi <= 59)) throw new RangeError('minute must be in 0..59');
  if (!(s >= 0 && s <= 59)) throw new RangeError('second must be in 0..59');
  if (!(us >= 0 && us <= 999999)) throw new RangeError('microsecond must be in 0..999999');
}

/** datetime(...).timestamp() of an aware datetime: correctly rounded, as Python divides. */
function awareTimestamp(y, mo, d, h, mi, s, us, offsetMicros) {
  const micros = (BigInt(daysFromCivil(y, mo, d)) * 86400n + BigInt(h * 3600 + mi * 60 + s)) * 1000000n
    + BigInt(us) - BigInt(offsetMicros);
  const negative = micros < 0n;
  const abs = negative ? -micros : micros;
  return Number(`${negative ? '-' : ''}${abs / 1000000n}.${String(abs % 1000000n).padStart(6, '0')}`);
}

/** datetime._mktime of Python (fold=0) with the local time of the JS runtime. */
function naiveTimestamp(y, mo, d, h, mi, s, us) {
  const t = daysFromCivil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s;
  const local = (u) => {
    const date = new Date(u * 1000);
    return daysFromCivil(date.getFullYear(), date.getMonth() + 1, date.getDate()) * 86400
      + date.getHours() * 3600 + date.getMinutes() * 60 + date.getSeconds();
  };
  const a = local(t) - t;
  const u1 = t - a;
  const t1 = local(u1);
  let b;
  let result = null;
  if (t1 === t) {
    const u2 = u1 - 24 * 3600;
    b = local(u2) - u2;
    if (a === b) result = u1;
  } else b = t1 - u1;
  if (result === null) {
    const u2 = t - b;
    const t2 = local(u2);
    if (t2 === t) result = u2;
    else if (t1 === t) result = u1;
    else result = Math.max(u1, u2);
  }
  return result + us / 1e6;
}

function parsedateTimestamp(text) {
  const parsed = parsedateTz(text);
  if (parsed === null) throw new RangeError(`Invalid date value or format "${text}"`);
  const [y, mo, d, h, mi, s, offset] = parsed;
  checkDatetime(y, mo, d, h, mi, s, 0);
  if (offset === null) return naiveTimestamp(y, mo, d, h, mi, s, 0);
  if (Math.abs(offset) >= 86400) throw new RangeError('offset must be a timedelta strictly between -timedelta(hours=24) and timedelta(hours=24)');
  return awareTimestamp(y, mo, d, h, mi, s, 0, offset * 1000000);
}

const asciiDigit = (c) => c !== undefined && c >= '0' && c <= '9';
function digitsOf(points, start, count) {
  const text = points.slice(start, start + count).join('');
  if (text.length !== count || !/^[0-9]+$/.test(text)) throw new RangeError('Invalid isoformat string');
  return Number(text);
}

/** _find_isoformat_datetime_separator of Python. */
function isoSeparator(p) {
  const n = p.length;
  if (n === 7) return 7;
  if (p[4] === '-') {
    if (p[5] === 'W') {
      if (n > 8 && p[8] === '-') {
        if (n === 9) throw new RangeError('Invalid ISO string');
        if (n > 10 && asciiDigit(p[10])) return 8;
        return 10;
      }
      return 8;
    }
    return 10;
  }
  if (p[4] === 'W') {
    let idx = 7;
    while (idx < n && asciiDigit(p[idx])) idx++;
    if (idx < 9) return idx;
    return idx % 2 === 0 ? 7 : 8;
  }
  return 8;
}

function isoDate(p) {
  if (![7, 8, 10].includes(p.length)) throw new RangeError('Invalid isoformat string');
  const year = digitsOf(p, 0, 4);
  const sep = p[4] === '-' ? 1 : 0;
  let pos = 4 + sep;
  if (p[pos] === 'W') {
    pos += 1;
    const week = digitsOf(p, pos, 2);
    pos += 2;
    let day = 1;
    if (p.length > pos) {
      if ((p[pos] === '-') !== Boolean(sep)) throw new RangeError('Inconsistent use of dash separator');
      pos += sep;
      day = digitsOf(p, pos, 1);
    }
    return isoWeekToGregorian(year, week, day);
  }
  const month = digitsOf(p, pos, 2);
  pos += 2;
  if ((p[pos] === '-') !== Boolean(sep)) throw new RangeError('Inconsistent use of dash separator');
  pos += sep;
  return [year, month, digitsOf(p, pos, 2)];
}

function isoWeekToGregorian(year, week, day) {
  if (!(year >= 1 && year <= 9999)) throw new RangeError('year out of range');
  // weekday of January 1 (Monday = 1 ... Sunday = 7)
  const jan1 = ((daysFromCivil(year, 1, 1) % 7) + 7 + 3) % 7 + 1;
  if (!(week > 0 && week < 53)) {
    if (!(week === 53 && (jan1 === 4 || (jan1 === 3 && isLeap(year))))) throw new RangeError(`Invalid week: ${week}`);
  }
  if (!(day > 0 && day < 8)) throw new RangeError(`Invalid weekday: ${day}`);
  const firstMonday = daysFromCivil(year, 1, 1) - (jan1 - 1) + (jan1 > 4 ? 7 : 0);
  const date = new Date((firstMonday + (week - 1) * 7 + (day - 1)) * 86400000);
  return [date.getUTCFullYear(), date.getUTCMonth() + 1, date.getUTCDate()];
}

function hhmmssff(p) {
  const comps = [0, 0, 0, 0];
  let pos = 0;
  let sep = false;
  for (let comp = 0; comp < 3; comp++) {
    if (p.length - pos < 2) throw new RangeError('Incomplete time component');
    comps[comp] = digitsOf(p, pos, 2);
    pos += 2;
    const next = p[pos];
    if (comp === 0) sep = next === ':';
    if (next === undefined || comp >= 2) break;
    if (sep && next !== ':') throw new RangeError('Invalid time separator');
    if (sep) pos += 1;
  }
  if (pos < p.length) {
    if (p[pos] !== '.' && p[pos] !== ',') throw new RangeError('Invalid microsecond separator');
    pos += 1;
    const rest = p.slice(pos);
    if (!rest.every(asciiDigit)) throw new RangeError('Non-digit values in fraction');
    const take = Math.min(rest.length, 6);
    if (!take) throw new RangeError('Invalid isoformat string');
    comps[3] = Number(rest.slice(0, take).join('')) * 10 ** (6 - take);
  }
  return comps;
}

/** datetime.fromisoformat(text).timestamp(). */
function isoTimestamp(text) {
  const p = Array.from(text);
  if (p.length < 7) throw new RangeError(`Invalid isoformat string: ${repr(text)}`);
  const at = isoSeparator(p);
  let [y, mo, d] = isoDate(p.slice(0, at));
  const t = p.slice(at + 1);
  let time = [0, 0, 0, 0];
  let offset = null;
  if (t.length) {
    if (t.length < 2) throw new RangeError('Isoformat time too short');
    const tzPos = t.findIndex((c) => c === '-' || c === '+' || c === 'Z');
    time = hhmmssff(tzPos >= 0 ? t.slice(0, tzPos) : t);
    if (tzPos >= 0) {
      const tz = t.slice(tzPos + 1);
      if (t[tzPos] === 'Z') {
        if (tz.length) throw new RangeError('Malformed time zone string');
        offset = 0;
      } else {
        if ([0, 1, 3].includes(tz.length)) throw new RangeError('Malformed time zone string');
        const [th, tmin, ts, tus] = hhmmssff(tz);
        offset = (t[tzPos] === '-' ? -1 : 1) * (((th * 3600 + tmin * 60 + ts) * 1000000) + tus);
      }
    }
    if (time[0] === 24) {
      if (time.slice(1).some((v) => v !== 0)) throw new RangeError('minute, second, and microsecond must be 0 when hour is 24');
      time[0] = 0;
      if (mo >= 1 && mo <= 12 && d <= daysInMonth(y, mo)) {
        d += 1;
        if (d > daysInMonth(y, mo)) { d = 1; mo += 1; if (mo > 12) { mo = 1; y += 1; } }
      }
    }
  }
  checkDatetime(y, mo, d, time[0], time[1], time[2], time[3]);
  if (offset === null) return naiveTimestamp(y, mo, d, ...time);
  if (Math.abs(offset) >= 86400 * 1000000) throw new RangeError('offset out of range');
  return awareTimestamp(y, mo, d, ...time, offset);
}

/**
 * Unix time in seconds, or null for a session cookie. Accepts seconds, milliseconds
 * (Date.getTime()), numeric strings, HTTP / ISO 8601 dates and Date; 0 and negative values
 * (Netscape, Playwright -1) mean a session cookie.
 */
function expiry(value) {
  if (value === null || value === undefined || value === '' || typeof value === 'boolean') return null;
  if (value instanceof Date) return value.getTime() / 1000;
  if (typeof value === 'string') {
    const text = strip(value);
    try { value = pyFloat(text); } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      try { return parsedateTimestamp(text); } catch (e) { if (!(e instanceof RangeError || e instanceof TypeError)) throw e; }
      try { return isoTimestamp(text.replace(/Z/g, '+00:00')); } catch (e) {
        if (!(e instanceof RangeError)) throw e;
        throw new RangeError(`cookie expiry ${repr(value)} is neither a Unix time nor a date`);
      }
    }
  }
  if (typeof value === 'bigint') value = Number(value);
  if (typeof value !== 'number') {
    throw new TypeError(`float() argument must be a string or a real number, not '${typeName(value)}'`);
  }
  if (value <= 0) return null;
  // 1e12 s is the year 33658, 1e12 ms is 2001: larger values can only be milliseconds
  return value >= 1e12 ? value / 1000 : value;
}

function entriesOf(item) {
  return item instanceof Map ? [...item] : Object.entries(item);
}

/**
 * The fields of set() from one exported cookie, whatever the exporter: tamamo /
 * Cookie-Editor / EditThisCookie (expirationDate, hostOnly, session), Playwright and
 * Puppeteer (expires, -1 = session), Selenium (expiry), snake_case. Keys ignore case.
 */
function fromMapping(item, domain) {
  const keys = new Map();
  for (const [k, v] of entriesOf(item)) keys.set(pyStr(k).toLowerCase().replace(/[_-]/g, ''), v);
  const name = keys.get('name');
  if (!truthy(name)) throw new RangeError(`cookie without a name: ${repr(Object.fromEntries(entriesOf(item)))}`);
  let expires = null;
  for (const key of ['expirationdate', 'expires', 'expiry']) {
    const v = keys.get(key);
    if (v !== null && v !== undefined) { expires = expiry(v); break; }
  }
  if (keys.get('session') === true) expires = null;
  let hostOnly = keys.get('hostonly');
  if ((hostOnly === null || hostOnly === undefined) && keys.get('includesubdomains') !== null
    && keys.get('includesubdomains') !== undefined) hostOnly = !flag(keys.get('includesubdomains'));
  let sameSite = keys.get('samesite');
  sameSite = truthy(sameSite) ? SAME_SITE.get(pyStr(sameSite).toLowerCase()) ?? null : null;
  const value = keys.get('value');
  const d = keys.get('domain');
  const p = keys.get('path');
  return {
    name: pyStr(name), value: value === null || value === undefined ? '' : pyStr(value),
    domain: pyStr(truthy(d) ? d : (domain || '')), path: pyStr(truthy(p) ? p : '/'), expires,
    secure: flag(keys.has('secure') ? keys.get('secure') : false),
    httpOnly: flag(keys.has('httponly') ? keys.get('httponly') : false), sameSite,
    hostOnly: flag(truthy(hostOnly) ? hostOnly : false),
  };
}

const NETSCAPE_HEADER = '# Netscape HTTP Cookie File\n'
  + '# https://curl.se/docs/http-cookies.html\n'
  + '# Written by tamamo. Fields: domain, include subdomains, path, secure, expires, name, value\n\n';

/** cookies.txt of curl, wget, yt-dlp and the "Get cookies.txt" extensions. */
function parseNetscape(text) {
  const items = [];
  splitlines(text.replace(/^\ufeff+/, '')).forEach((raw, index) => {
    const number = index + 1;
    let line = raw.replace(/[\r\n]+$/, '');
    let httpOnly = false;
    if (line.startsWith('#HttpOnly_')) { line = line.slice('#HttpOnly_'.length); httpOnly = true; } else if (!strip(line) || strip(line, null, true, false).startsWith('#')) return;
    let parts = line.split('\t');
    if (parts.length !== 6 && parts.length !== 7) parts = splitWhitespace(line, 6); // space-separated files
    if (parts.length === 6) parts.push(''); // empty value
    if (parts.length !== 7) {
      throw new RangeError(`line ${number}: not a Netscape cookie line (7 tab-separated fields): ${repr(raw)}`);
    }
    const [domain, subdomains, path, secure, expires, name, value] = parts;
    const exp = strip(expires);
    if (exp && !isDigit(exp.replace(/^-+/, ''))) {
      throw new RangeError(`line ${number}: expires must be a Unix time, got ${repr(expires)}`);
    }
    items.push({
      name, value, domain: strip(domain), path: path || '/', expires: expiry(exp || null), secure: flag(secure),
      httpOnly, sameSite: null, hostOnly: !flag(subdomains),
    });
  });
  return items;
}

function pathText(target) {
  if (typeof target === 'string') return target;
  if (target instanceof URL) return fileURLToPath(target);
  if (Buffer.isBuffer(target)) return target.toString();
  return null;
}

function formatFor(target, format) {
  if (format !== null && format !== undefined) {
    if (format !== 'json' && format !== 'netscape') throw new RangeError(`format must be 'json' or 'netscape', got ${repr(format)}`);
    return format;
  }
  const text = pathText(target);
  if (text !== null) return text.toLowerCase().endsWith('.txt') ? 'netscape' : 'json';
  return null;
}

/** A cookie: name, value, domain, path, expires (Unix seconds | null), flags. */
class JarCookie {
  constructor({ name, value, domain = '', path = '/', expires = null, secure = false, httpOnly = false,
    sameSite = null, hostOnly = false } = {}) {
    this.name = name;
    this.value = value;
    this.domain = domain;
    this.path = path;
    this.expires = expires;
    this.secure = secure;
    this.httpOnly = httpOnly;
    this.sameSite = sameSite;
    // host-only (no Domain attribute): sent to exactly domain, not to its subdomains
    this.hostOnly = hostOnly;
  }

  matches(hostName) {
    if (!this.domain) return true; // set without a domain: every host (requests semantics)
    if (this.hostOnly) return hostName === this.domain;
    return domainMatch(hostName, this.domain);
  }

  /** A frozen copy (what the jar hands out: the jar's own cookies change only through it). */
  frozen() {
    return Object.freeze(new JarCookie(this));
  }
}

const COOKIE_DEFAULTS = {
  domain: '', path: '/', expires: null, secure: false, httpOnly: false, sameSite: null, hostOnly: false,
};
const FIELDS = ['name', 'value', 'domain', 'path', 'expires', 'secure', 'httpOnly', 'sameSite', 'hostOnly'];
const fieldsOf = (c) => Object.fromEntries(FIELDS.map((k) => [k, c[k]]));
const nowSeconds = () => Date.now() / 1000;
const defined = (v) => v !== null && v !== undefined;
// an own property, also for a cookie named "__proto__"
const setOwn = (obj, key, value) => Object.defineProperty(obj, key, { value, enumerable: true, writable: true, configurable: true });

/**
 * Browser-export-compatible cookie store with (name, domain, path) identity. A cookie set
 * without a domain (jar.set('sid', 'x')) is sent to every host, as in requests, unless a
 * host- or domain-scoped cookie of the same name applies.
 */
class CookieJar {
  constructor(initial = null) {
    this._items = [];
    if (defined(initial)) this.update(initial);
  }

  set(name, value, { domain = '', path = '/', expires = null, secure = false, httpOnly = false, sameSite = null,
    hostOnly = false } = {}) {
    this.setItem(name, value, domain ?? '', path, expires ?? null, secure, httpOnly, sameSite ?? null, hostOnly, false);
  }

  setItem(name, value, domain, path, expires, secure, httpOnly, sameSite, hostOnly, normalized) {
    path = truthy(path) ? path : '/'; // as it is stored: path "" is the cookie of "/"
    if (!truthy(domain)) {
      // update the most specific same-name cookie in place instead of shadowing it with a
      // domainless duplicate (jar["sid"] = "x" semantics)
      let target = null;
      for (const c of this._items) {
        if (c.name === name && c.path === path && (target === null || cpLength(c.domain) > cpLength(target.domain))) target = c;
      }
      if (target !== null) {
        target.value = pyStr(value);
        if (defined(expires)) target.expires = expires;
        return;
      }
    }
    if (!normalized) domain = normalizeDomain(domain);
    this._items = this._items.filter((c) => !(c.name === name && c.domain === domain && c.path === path));
    this._items.push(new JarCookie({
      name: pyStr(name), value: pyStr(value), domain, path, expires, secure, httpOnly, sameSite,
      hostOnly: Boolean(truthy(hostOnly) && truthy(domain)),
    }));
  }

  /**
   * Add cookies with all their attributes. values: a plain object or Map name -> value
   * (each cookie gets domain), another CookieJar, or an iterable of JarCookie, cookie
   * objects in a browser / Playwright / Selenium export format, or [name, value] pairs
   * (a JS addition). Every cookie without a domain gets domain. A domain that names no
   * host throws RangeError, and then no cookie is added.
   */
  update(values, { domain = '' } = {}) {
    if (typeof values === 'string' || values instanceof Uint8Array) {
      throw new TypeError('CookieJar.update() takes cookies, not text: use load() for a Cookie header '
        + 'or loadFile() for a cookies.json / cookies.txt file');
    }
    domain = domain ?? '';
    let items;
    if (values instanceof CookieJar) items = values._items.map(fieldsOf);
    else if (values instanceof Map || isPlainObject(values)) {
      items = entriesOf(values).map(([name, value]) => ({ name, value, domain }));
    } else {
      if (values === null || values === undefined || typeof values[Symbol.iterator] !== 'function') {
        throw new TypeError(`'${typeName(values)}' object is not iterable`);
      }
      items = [];
      for (const item of values) {
        if (item instanceof JarCookie) items.push(fieldsOf(item));
        else if (item instanceof Map || isPlainObject(item)) items.push(fromMapping(item, domain));
        else if (Array.isArray(item) && item.length === 2) items.push({ name: item[0], value: item[1], domain });
        else throw new TypeError(`cannot read a cookie from ${typeName(item)}`);
      }
    }
    for (const item of items) { // every domain first: a domain that names no host adds no cookie
      if (item.domain === null || item.domain === undefined || item.domain === '') item.domain = domain || '';
      if (item.domain || typeof item.domain !== 'string') {
        try { item.domain = normalizeDomain(item.domain); } catch (error) {
          if (error instanceof RangeError) throw new RangeError(`the cookie ${repr(item.name)}: ${error.message}`);
          if (error instanceof TypeError) throw new TypeError(`the cookie ${repr(item.name)}: ${error.message}`);
          throw error;
        }
      }
    }
    for (const item of items) {
      const c = { ...COOKIE_DEFAULTS, ...item };
      this.setItem(c.name, c.value, c.domain, c.path, c.expires, c.secure, c.httpOnly, c.sameSite, c.hostOnly, true);
    }
  }

  /**
   * What the server set and deleted during one request (result.jarDelta of the native
   * jar). Not a list: nothing; items without a name are skipped (Python's _applyJarDelta).
   * A domain that Python refuses is left out, so every cookie can be found and saved.
   */
  applyNative(delta) {
    if (!Array.isArray(delta)) return;
    for (const item of delta) {
      if (item === null || typeof item !== 'object' || Array.isArray(item) || !truthy(item.name)) continue;
      const domain = lookupDomain(truthy(item.domain) ? item.domain : '');
      const path = truthy(item.path) ? item.path : '/';
      if (domain === null) continue;
      if (truthy(item.deleted)) {
        this._items = this._items.filter((c) => !(c.name === item.name && c.domain === domain && c.path === path));
        continue;
      }
      const exp = item.expires;
      this.setItem(item.name, pyStr('value' in item ? item.value : ''), domain, path, truthy(exp) ? Number(exp) : null,
        truthy(item.secure), truthy(item.httpOnly), item.sameSite ?? null, truthy(item.hostOnly), true);
    }
  }

  // -- files ------------------------------------------------------------------------------

  /**
   * Write the cookies to a file (or an object with write(text)) with every attribute.
   * format: 'json' (the export() list) or 'netscape' (cookies.txt); by default *.txt is
   * Netscape, anything else JSON. Expired cookies are left out; a path is replaced atomically.
   */
  save(target, { format = null } = {}) {
    const kind = formatFor(target, format) || 'json';
    let text = this.export({ format: kind, expired: false });
    if (kind === 'json') text = `${jsonDumps(text, { indent: 1 })}\n`;
    if (target && typeof target.write === 'function' && pathText(target) === null) { target.write(text); return; }
    const file = pathText(target);
    if (file === null) throw new TypeError(`expected a path or an object with write(), not ${typeName(target)}`);
    const dir = nodePath.dirname(nodePath.resolve(file));
    let temp;
    let fd;
    for (;;) {
      temp = nodePath.join(dir, `.cookies-${crypto.randomBytes(6).toString('hex')}`);
      try { fd = fs.openSync(temp, 'wx', 0o600); break; } catch (error) { if (error.code !== 'EEXIST') throw error; }
    }
    try {
      try { fs.writeSync(fd, Buffer.from(text, 'utf8')); } finally { fs.closeSync(fd); }
      fs.renameSync(temp, file);
    } catch (error) {
      try { fs.unlinkSync(temp); } catch { /* already gone */ }
      throw error;
    }
  }

  /**
   * Add the cookies of a file (or an object with read()) written by save(), a browser
   * extension, Playwright, Selenium, curl or yt-dlp. The format is recognized by the
   * content: JSON (a list, {"cookies": [...]} or a name -> value object) or Netscape.
   */
  loadFile(source, { format = null } = {}) {
    let text;
    if (source && typeof source.read === 'function' && pathText(source) === null) text = source.read();
    else {
      const file = pathText(source);
      if (file === null) throw new TypeError(`expected a path or an object with read(), not ${typeName(source)}`);
      // open(..., encoding="utf-8-sig"): one BOM dropped, universal newlines
      text = decodeUtf8Sig(fs.readFileSync(file)).replace(/\r\n?/g, '\n');
    }
    if (text instanceof Uint8Array) text = decodeUtf8Sig(text);
    if (format === null || format === undefined) {
      format = ['[', '{'].includes(text.replace(/^[\ufeff \t\r\n]+/, '').slice(0, 1)) ? 'json' : 'netscape';
    } else if (format !== 'json' && format !== 'netscape') {
      throw new RangeError(`format must be 'json' or 'netscape', got ${repr(format)}`);
    }
    if (format === 'netscape') { this.update(parseNetscape(text)); return; }
    let data = jsonLoads(text.replace(/^\ufeff+/, ''));
    if (isPlainObject(data) && Array.isArray(data.cookies)) data = data.cookies;
    if (!(Array.isArray(data) || isPlainObject(data))) throw new RangeError('a cookie JSON file holds a list of cookies or an object');
    this.update(data);
  }

  /** A new jar with the cookies of a file (see loadFile). */
  static fromFile(source, { format = null } = {}) {
    const jar = new this();
    jar.loadFile(source, { format });
    return jar;
  }

  /** The cookies of a Cookie header ("a=1; b=2"). */
  load(header, { domain = '' } = {}) {
    for (const pair of header.split(';')) {
      const [name, sep, value] = partition(strip(pair), '=');
      if (sep && name) this.set(name, value, { domain });
    }
  }

  find(name, domain, path) {
    if (path === '') path = '/';
    if (defined(domain)) {
      domain = lookupDomain(domain);
      if (domain === null) return null;
    }
    let best = null;
    for (const c of this._items) {
      if (c.name !== name || (defined(domain) && c.domain !== domain) || (defined(path) && c.path !== path)) continue;
      if (best === null || cpLength(c.domain) > cpLength(best.domain)) best = c;
    }
    return best;
  }

  /**
   * The cookie name (of domain and path when given) as a frozen JarCookie, or null; of
   * several, the one with the longest domain.
   */
  getCookie(name, { domain = null, path = null } = {}) {
    const found = this.find(name, domain, path);
    return found === null ? null : found.frozen();
  }

  /** The value of the cookie name, as RequestsCookieJar.get takes it. */
  get(name, defaultValue = null, { domain = null, path = null } = {}) {
    const found = this.find(name, domain, path);
    return found === null ? defaultValue : found.value;
  }

  remove(name, { domain = null, path = null } = {}) {
    if (path === '') path = '/';
    if (defined(domain)) {
      domain = lookupDomain(domain);
      if (domain === null) return;
    }
    this._items = this._items.filter((c) => !(c.name === name && (!defined(domain) || c.domain === domain)
      && (!defined(path) || c.path === path)));
  }

  clearDomain(domain) {
    const normalized = lookupDomain(domain);
    if (normalized === null) return;
    this._items = this._items.filter((c) => c.domain !== normalized);
  }

  /** Every cookie removed (not in the Python jar). */
  clear() {
    this._items = [];
  }

  /**
   * name -> value. url applies full RFC 6265 selection (forUrl; the first cookie per name
   * wins); domain filters by host only (host-only cookies match exactly that host).
   */
  toDict({ domain = null, url = null } = {}) {
    const out = {};
    if (defined(url)) {
      for (const c of this.forUrl(url)) if (!Object.prototype.hasOwnProperty.call(out, c.name)) setOwn(out, c.name, c.value);
      return out;
    }
    const hostName = truthy(domain) ? lookupDomain(domain) : '';
    if (hostName === null) return out;
    const chosen = new Map();
    const now = nowSeconds();
    for (const c of this._items) {
      if (hostName && !c.matches(hostName)) continue;
      if (defined(c.expires) && c.expires < now) continue;
      if (!chosen.has(c.name) || cpLength(c.domain) > cpLength(chosen.get(c.name).domain)) chosen.set(c.name, c);
    }
    for (const [name, c] of chosen) setOwn(out, name, c.value);
    return out;
  }

  /**
   * The cookies a request to url sends, in RFC 6265 order (longer path first, then older):
   * domain / host-only, path, Secure only over https / wss, not expired. The URL is read as
   * the request reads it (backslashes, tabs, dot segments).
   */
  forUrl(url) {
    if (typeof url !== 'string') throw new TypeError(`url must be a str, not ${typeName(url)}`);
    const parts = urlsplit(browserUrl(url));
    let hostName = parts.hostname || '';
    if (!isAscii(hostName) || hostName.includes('%') || hostName.includes(':')) hostName = asciiHost(urlHost(parts.netloc));
    hostName = hostName.replace(/\.+$/, '');
    const path = parts.path || '/';
    const secure = ['https', 'wss'].includes(parts.scheme.toLowerCase());
    const now = nowSeconds();
    let chosen = [];
    this._items.forEach((c, index) => {
      if (defined(c.expires) && c.expires <= now) return;
      if (truthy(c.secure) && !secure) return;
      if (!c.matches(hostName) || !pathMatch(path, c.path || '/')) return;
      chosen.push([index, c]);
    });
    const scoped = new Set(chosen.filter(([, c]) => c.domain).map(([, c]) => c.name));
    chosen = chosen.filter(([, c]) => c.domain || !scoped.has(c.name));
    chosen.sort((a, b) => (cpLength(b[1].path || '/') - cpLength(a[1].path || '/')) || (a[0] - b[0]));
    return chosen.map(([, c]) => c.frozen());
  }

  /** The wire form of the native per-request jar (payload.jar), expired cookies left out. */
  snapshot() {
    const now = nowSeconds();
    return this._items.filter((c) => truthy(c.name) && !(defined(c.expires) && c.expires <= now)).map((c) => ({
      name: c.name, value: c.value, domain: c.domain, path: c.path || '/', expires: truthy(c.expires) ? c.expires : 0,
      secure: c.secure, httpOnly: c.httpOnly, hostOnly: c.hostOnly, sameSite: c.sameSite || '',
    }));
  }

  /**
   * Every cookie with its attributes. format 'json': a list of objects in the browser
   * extension format (name, value, domain, path, expirationDate, secure, httpOnly,
   * sameSite, hostOnly); 'netscape': cookies.txt text (cookies without a domain, or with a
   * tab or line break, are left out). expired false leaves out expired cookies.
   */
  export({ format = 'json', expired = true } = {}) {
    if (format !== 'json' && format !== 'netscape') throw new RangeError(`format must be 'json' or 'netscape', got ${repr(format)}`);
    const now = nowSeconds();
    const cookies = this._items.filter((c) => expired || !defined(c.expires) || c.expires > now);
    if (format === 'json') {
      return cookies.map((c) => ({
        name: c.name, value: c.value, domain: c.domain, path: c.path, expirationDate: c.expires, secure: c.secure,
        httpOnly: c.httpOnly, sameSite: c.sameSite, hostOnly: c.hostOnly,
      }));
    }
    const lines = [];
    for (const c of cookies) {
      if (!c.domain || !c.name || /[\t\r\n]/.test(c.name + c.value + c.path)) continue;
      // curl writes domain cookies with a leading dot, host-only ones without
      const domain = truthy(c.hostOnly) || isIp(c.domain) ? c.domain : `.${c.domain}`;
      const exp = truthy(c.expires) ? BigInt(Math.trunc(c.expires)).toString() : '0';
      lines.push([(truthy(c.httpOnly) ? '#HttpOnly_' : '') + domain, truthy(c.hostOnly) ? 'FALSE' : 'TRUE', c.path || '/',
        truthy(c.secure) ? 'TRUE' : 'FALSE', exp, c.name, c.value].join('\t'));
    }
    return NETSCAPE_HEADER + lines.map((line) => `${line}\n`).join('');
  }

  /** `name in jar` of Python. */
  has(name) {
    return typeof name === 'string' && this.get(name) !== null;
  }

  get size() {
    return this._items.length;
  }

  * [Symbol.iterator]() {
    for (const c of [...this._items]) yield c.frozen();
  }
}

function decodeUtf8Sig(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes); // drops one BOM
  } catch (error) {
    throw new RangeError(`'utf-8' codec can't decode the cookie file: ${error.message}`);
  }
}

module.exports = {
  JarCookie, CookieJar, normalizeDomain, lookupDomain, asciiHost, domainMatch, pathMatch, expiry, fromMapping,
  parseNetscape, NETSCAPE_HEADER,
};
