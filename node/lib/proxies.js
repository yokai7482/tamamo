'use strict';
// Port of tamamo/_proxies.py: proxy settings from the environment and no_proxy rules.
//
// environProxies reads the variables as curl and urllib do: http_proxy, https_proxy,
// all_proxy and no_proxy, lowercase names first, then the uppercase ones; HTTP_PROXY
// (uppercase) is skipped when REQUEST_METHOD is set, since in a CGI program it can come
// from a request header (httpoxy). Like the Python code, it reads only the environment
// (never urllib.request.getproxies, so no Windows registry either).
//
// Python's ValueError is a RangeError here (as in lib/urlsplit.js), TypeError a TypeError.
// The module also holds the small ports of Python behaviors (ipaddress, str methods,
// unquote, repr, float repr, json) that lib/cookies.js and lib/multipart.js share: `py`.

const { urlsplit } = require('./urlsplit');

// ---- Python str helpers ----------------------------------------------------------------

// str.isspace() characters: what str.split() and str.strip() without arguments remove
const PY_SPACE = '\t\n\v\f\r\x1c\x1d\x1e\x1f \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006'
  + '\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000';
const PY_SPACE_SET = new Set(PY_SPACE);

function isAscii(text) {
  return /^[\x00-\x7f]*$/.test(text);
}

/** len() of Python: code points. */
function cpLength(text) {
  let n = 0;
  for (const _ of text) n++; // eslint-disable-line no-unused-vars
  return n;
}

/** str.strip(chars) / lstrip / rstrip; chars null: whitespace. */
function strip(text, chars = null, left = true, right = true) {
  const set = chars === null ? PY_SPACE_SET : new Set(chars);
  const points = Array.from(text);
  let start = 0;
  let end = points.length;
  if (left) while (start < end && set.has(points[start])) start++;
  if (right) while (end > start && set.has(points[end - 1])) end--;
  return points.slice(start, end).join('');
}
const lstrip = (text, chars = null) => strip(text, chars, true, false);
const rstrip = (text, chars = null) => strip(text, chars, false, true);

/** str.split() without a separator (runs of whitespace), with maxsplit as Python. */
function splitWhitespace(text, maxsplit = -1) {
  const points = Array.from(text);
  const out = [];
  let i = 0;
  const n = points.length;
  while (true) {
    while (i < n && PY_SPACE_SET.has(points[i])) i++;
    if (i >= n) break;
    if (maxsplit >= 0 && out.length === maxsplit) {
      out.push(points.slice(i).join('')); // the rest, its trailing whitespace kept
      break;
    }
    const start = i;
    while (i < n && !PY_SPACE_SET.has(points[i])) i++;
    out.push(points.slice(start, i).join(''));
  }
  return out;
}

/** str.split(sep, maxsplit). */
function splitMax(text, sep, maxsplit) {
  const parts = text.split(sep);
  if (parts.length <= maxsplit + 1) return parts;
  return [...parts.slice(0, maxsplit), parts.slice(maxsplit).join(sep)];
}

/** str.partition(sep): [head, sep or '', tail]. */
function partition(text, sep) {
  const i = text.indexOf(sep);
  return i < 0 ? [text, '', ''] : [text.slice(0, i), sep, text.slice(i + sep.length)];
}

/** str.rpartition(sep). */
function rpartition(text, sep) {
  const i = text.lastIndexOf(sep);
  return i < 0 ? ['', '', text] : [text.slice(0, i), sep, text.slice(i + sep.length)];
}

/** str.splitlines(): \n, \r, \r\n, \v, \f, \x1c-\x1e, \x85, \u2028, \u2029. */
function splitlines(text) {
  const out = text.split(/\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]/);
  if (out.length && out[out.length - 1] === '') out.pop();
  return out;
}

/** The value of a decimal digit (Unicode Nd): Nd digits come in aligned runs of ten. */
function digitValue(char) {
  if (char >= '0' && char <= '9') return char.charCodeAt(0) - 48;
  let cp = char.codePointAt(0);
  let run = 0;
  while (run < 100 && /\p{Nd}/u.test(String.fromCodePoint(cp - 1))) { cp--; run++; }
  return run % 10;
}

/** str.isdigit() for the decimal digits (Unicode Nd). */
function isDigit(text) {
  return text.length > 0 && /^\p{Nd}+$/u.test(text);
}

/** Decimal digits (any script) as ASCII. */
function asciiDigits(text) {
  return text.replace(/\p{Nd}/gu, (c) => String(digitValue(c)));
}

/** int(text) of Python for a str: whitespace, a sign, digits (any script), single underscores. */
function pyInt(text) {
  const s = asciiDigits(strip(String(text)));
  if (!/^[+-]?[0-9](?:_?[0-9])*$/.test(s)) {
    throw new RangeError(`invalid literal for int() with base 10: ${repr(text)}`);
  }
  return Number(s.replace(/_/g, ''));
}

/** float(text) of Python for a str. */
function pyFloat(text) {
  const s = asciiDigits(strip(String(text)));
  const special = /^([+-]?)(inf|infinity|nan)$/i.exec(s);
  if (special) {
    if (special[2].toLowerCase() === 'nan') return NaN;
    return special[1] === '-' ? -Infinity : Infinity;
  }
  const digits = '[0-9](?:_?[0-9])*';
  const pattern = new RegExp(`^[+-]?(?:${digits}(?:\\.(?:${digits})?)?|\\.${digits})(?:[eE][+-]?${digits})?$`);
  if (!pattern.test(s)) throw new RangeError(`could not convert string to float: ${repr(text)}`);
  return Number(s.replace(/_/g, ''));
}

/** repr(float) of Python: shortest digits, exponent below 1e-4 and from 1e16. */
function floatRepr(x) {
  if (Number.isNaN(x)) return 'nan';
  if (x === Infinity) return 'inf';
  if (x === -Infinity) return '-inf';
  if (x === 0) return Object.is(x, -0) ? '-0.0' : '0.0';
  const sign = x < 0 ? '-' : '';
  const [mantissa, expText] = Math.abs(x).toExponential().split('e');
  const digits = mantissa.replace('.', '');
  const exp = Number(expText);
  if (exp >= -4 && exp < 16) {
    if (exp < 0) return `${sign}0.${'0'.repeat(-exp - 1)}${digits}`;
    const intPart = digits.slice(0, exp + 1).padEnd(exp + 1, '0');
    const frac = digits.slice(exp + 1) || '0';
    return `${sign}${intPart}.${frac}`;
  }
  const head = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
  return `${sign}${head}e${exp < 0 ? '-' : '+'}${String(Math.abs(exp)).padStart(2, '0')}`;
}

function isBytes(value) {
  return value instanceof Uint8Array;
}

/** type(value).__name__ as Python would name the JS value. */
function typeName(value) {
  if (value === null || value === undefined) return 'NoneType';
  if (typeof value === 'string') return 'str';
  if (typeof value === 'boolean') return 'bool';
  if (typeof value === 'bigint') return 'int';
  if (typeof value === 'number') return Number.isInteger(value) ? 'int' : 'float';
  if (isBytes(value)) return 'bytes';
  if (Array.isArray(value)) return 'list';
  if (isPlainObject(value)) return 'dict';
  return (value.constructor && value.constructor.name) || typeof value;
}

function isPlainObject(value) {
  if (value === null || typeof value !== 'object') return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** repr() of Python, for messages. */
function repr(value) {
  if (typeof value === 'string') return strRepr(value);
  if (isBytes(value)) {
    let body = '';
    let quote = "'";
    const text = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
    if (text.includes(0x27) && !text.includes(0x22)) quote = '"';
    for (const b of text) {
      if (b === 0x5c) body += '\\\\';
      else if (b === quote.charCodeAt(0)) body += `\\${quote}`;
      else if (b === 9) body += '\\t';
      else if (b === 10) body += '\\n';
      else if (b === 13) body += '\\r';
      else if (b < 0x20 || b >= 0x7f) body += `\\x${b.toString(16).padStart(2, '0')}`;
      else body += String.fromCharCode(b);
    }
    return `b${quote}${body}${quote}`;
  }
  if (Array.isArray(value)) return `[${value.map(repr).join(', ')}]`;
  if (value instanceof Map) return `{${[...value].map(([k, v]) => `${repr(k)}: ${repr(v)}`).join(', ')}}`;
  if (isPlainObject(value)) return `{${Object.entries(value).map(([k, v]) => `${repr(k)}: ${repr(v)}`).join(', ')}}`;
  return pyStr(value);
}

function strRepr(text) {
  const quote = text.includes("'") && !text.includes('"') ? '"' : "'";
  let out = '';
  for (const c of text) {
    const cp = c.codePointAt(0);
    if (c === '\\') out += '\\\\';
    else if (c === quote) out += `\\${quote}`;
    else if (c === '\t') out += '\\t';
    else if (c === '\n') out += '\\n';
    else if (c === '\r') out += '\\r';
    else if (c !== ' ' && /[\p{C}\p{Z}]/u.test(c)) {
      if (cp < 0x100) out += `\\x${cp.toString(16).padStart(2, '0')}`;
      else if (cp < 0x10000) out += `\\u${cp.toString(16).padStart(4, '0')}`;
      else out += `\\U${cp.toString(16).padStart(8, '0')}`;
    } else out += c;
  }
  return quote + out + quote;
}

/** str() of Python for a JS value (a number is an int when it is integral). */
function pyStr(value) {
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) return 'None';
  if (typeof value === 'boolean') return value ? 'True' : 'False';
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'number') {
    if (Number.isInteger(value)) return BigInt(value).toString();
    return floatRepr(value);
  }
  if (isBytes(value) || Array.isArray(value) || value instanceof Map || isPlainObject(value)) return repr(value);
  return String(value);
}

/** bool() of Python for a JS value. */
function truthy(value) {
  if (value === null || value === undefined) return false;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return value !== 0; // NaN is true, as in Python
  if (typeof value === 'bigint') return value !== 0n;
  if (typeof value === 'string' || Array.isArray(value)) return value.length !== 0;
  if (ArrayBuffer.isView(value)) return value.byteLength !== 0;
  if (value instanceof Map || value instanceof Set) return value.size !== 0;
  if (isPlainObject(value)) return Object.keys(value).length !== 0;
  return true;
}

/**
 * urllib.parse.unquote (UTF-8, errors="replace"): %XX sequences decoded as UTF-8, the
 * characters that are not ASCII kept as they are.
 */
function unquote(text) {
  if (!text.includes('%')) return text;
  const decoder = new TextDecoder('utf-8', { ignoreBOM: true });
  return text.replace(/[\x00-\x7f]+/g, (chunk) => {
    if (!chunk.includes('%')) return chunk;
    const bytes = [];
    const pieces = chunk.split('%');
    for (const c of pieces[0]) bytes.push(c.charCodeAt(0));
    for (const item of pieces.slice(1)) {
      if (/^[0-9a-fA-F]{2}/.test(item)) {
        bytes.push(parseInt(item.slice(0, 2), 16));
        for (const c of item.slice(2)) bytes.push(c.charCodeAt(0));
      } else {
        bytes.push(0x25);
        for (const c of item) bytes.push(c.charCodeAt(0));
      }
    }
    return decoder.decode(Uint8Array.from(bytes));
  });
}

// ---- json.dumps / json.loads ------------------------------------------------------------

function jsonString(text) {
  let out = '"';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const code = text.charCodeAt(i);
    if (c === '"') out += '\\"';
    else if (c === '\\') out += '\\\\';
    else if (c === '\n') out += '\\n';
    else if (c === '\r') out += '\\r';
    else if (c === '\t') out += '\\t';
    else if (c === '\b') out += '\\b';
    else if (c === '\f') out += '\\f';
    else if (code < 0x20) out += `\\u${code.toString(16).padStart(4, '0')}`;
    else out += c;
  }
  return `${out}"`;
}

/**
 * json.dumps(value, ensure_ascii=False, indent=indent) of Python. Every number is written
 * as a float (repr) unless integers holds it as one: JS has one number type.
 */
function jsonDumps(value, { indent = null, integers = false } = {}, level = 0) {
  if (value === null || value === undefined) return 'null';
  if (value === true) return 'true';
  if (value === false) return 'false';
  if (typeof value === 'string') return jsonString(value);
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'number') {
    if (Number.isNaN(value)) return 'NaN';
    if (value === Infinity) return 'Infinity';
    if (value === -Infinity) return '-Infinity';
    return integers && Number.isInteger(value) ? BigInt(value).toString() : floatRepr(value);
  }
  const open = indent === null ? '' : `\n${' '.repeat(indent * (level + 1))}`;
  const close = indent === null ? '' : `\n${' '.repeat(indent * level)}`;
  const itemSep = indent === null ? ', ' : `,${open}`;
  if (Array.isArray(value)) {
    if (!value.length) return '[]';
    return `[${open}${value.map((v) => jsonDumps(v, { indent, integers }, level + 1)).join(itemSep)}${close}]`;
  }
  const entries = value instanceof Map ? [...value] : Object.entries(value);
  if (!entries.length) return '{}';
  return `{${open}${entries.map(([k, v]) => `${jsonString(String(k))}: ${jsonDumps(v, { indent, integers }, level + 1)}`)
    .join(itemSep)}${close}}`;
}

/** json.loads of Python: JSON with NaN, Infinity and -Infinity; ValueError is RangeError. */
function jsonLoads(text) {
  let i = 0;
  const fail = (what) => {
    const before = text.slice(0, i);
    const line = before.split('\n').length;
    const column = i - before.lastIndexOf('\n');
    throw new RangeError(`${what}: line ${line} column ${column} (char ${i})`);
  };
  const ws = () => { while (i < text.length && ' \t\n\r'.includes(text[i])) i++; };
  const value = () => {
    ws();
    const c = text[i];
    if (c === '{') {
      i++;
      const out = {};
      ws();
      if (text[i] === '}') { i++; return out; }
      while (true) {
        ws();
        if (text[i] !== '"') fail('Expecting property name enclosed in double quotes');
        const key = string();
        ws();
        if (text[i] !== ':') fail("Expecting ':' delimiter");
        i++;
        Object.defineProperty(out, key, { value: value(), enumerable: true, writable: true, configurable: true });
        ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === '}') { i++; return out; }
        fail("Expecting ',' delimiter");
      }
    }
    if (c === '[') {
      i++;
      const out = [];
      ws();
      if (text[i] === ']') { i++; return out; }
      while (true) {
        out.push(value());
        ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === ']') { i++; return out; }
        fail("Expecting ',' delimiter");
      }
    }
    if (c === '"') return string();
    for (const [word, result] of [['null', null], ['true', true], ['false', false], ['NaN', NaN],
      ['Infinity', Infinity], ['-Infinity', -Infinity]]) {
      if (text.startsWith(word, i)) { i += word.length; return result; }
    }
    const number = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?/.exec(text.slice(i));
    if (!number) fail('Expecting value');
    i += number[0].length;
    return Number(number[0]);
  };
  const string = () => {
    i++;
    let out = '';
    while (true) {
      if (i >= text.length) fail('Unterminated string starting at');
      const c = text[i];
      if (c === '"') { i++; return out; }
      if (c.charCodeAt(0) < 0x20) fail('Invalid control character at');
      if (c === '\\') {
        const e = text[i + 1];
        const simple = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
        if (e in simple) { out += simple[e]; i += 2; continue; }
        if (e === 'u' && /^[0-9a-fA-F]{4}$/.test(text.slice(i + 2, i + 6))) {
          out += String.fromCharCode(parseInt(text.slice(i + 2, i + 6), 16));
          i += 6;
          continue;
        }
        fail('Invalid \\escape');
      }
      out += c;
      i++;
    }
  };
  const result = value();
  ws();
  if (i !== text.length) fail('Extra data');
  return result;
}

// ---- ipaddress ---------------------------------------------------------------------------

const ALL_ONES = { 4: (1n << 32n) - 1n, 6: (1n << 128n) - 1n };
const MAX_PREFIX = { 4: 32, 6: 128 };

function ipv4Int(text) {
  if (!text) throw new RangeError('Address cannot be empty');
  const octets = text.split('.');
  if (octets.length !== 4) throw new RangeError(`Expected 4 octets in ${repr(text)}`);
  let n = 0n;
  for (const octet of octets) {
    if (!octet) throw new RangeError(`Empty octet not permitted in ${repr(text)}`);
    if (!/^[0-9]+$/.test(octet)) throw new RangeError(`Only decimal digits permitted in ${repr(octet)} in ${repr(text)}`);
    if (octet.length > 3) throw new RangeError(`At most 3 characters permitted in ${repr(octet)} in ${repr(text)}`);
    if (octet !== '0' && octet[0] === '0') throw new RangeError(`Leading zeros are not permitted in ${repr(octet)} in ${repr(text)}`);
    const value = Number(octet);
    if (value > 255) throw new RangeError(`Octet ${value} (> 255) not permitted in ${repr(text)}`);
    n = (n << 8n) | BigInt(value);
  }
  return n;
}

function ipv6Int(text) {
  if (!text) throw new RangeError('Address cannot be empty');
  if (cpLength(text) > 45) throw new RangeError(`At most 45 characters expected in ${repr(text)}`);
  const parts = splitMax(text, ':', 9);
  if (parts.length < 3) throw new RangeError(`At least 3 parts expected in ${repr(text)}`);
  if (parts[parts.length - 1].includes('.')) {
    const v4 = ipv4Int(parts.pop());
    parts.push(((v4 >> 16n) & 0xffffn).toString(16), (v4 & 0xffffn).toString(16));
  }
  if (parts.length > 9) throw new RangeError(`At most 8 colons permitted in ${repr(text)}`);
  let skip = null;
  for (let i = 1; i < parts.length - 1; i++) {
    if (!parts[i]) {
      if (skip !== null) throw new RangeError(`At most one '::' permitted in ${repr(text)}`);
      skip = i;
    }
  }
  let hi;
  let lo;
  let skipped;
  if (skip !== null) {
    hi = skip;
    lo = parts.length - skip - 1;
    if (!parts[0]) {
      hi -= 1;
      if (hi) throw new RangeError(`Leading ':' only permitted as part of '::' in ${repr(text)}`);
    }
    if (!parts[parts.length - 1]) {
      lo -= 1;
      if (lo) throw new RangeError(`Trailing ':' only permitted as part of '::' in ${repr(text)}`);
    }
    skipped = 8 - (hi + lo);
    if (skipped < 1) throw new RangeError(`Expected at most 7 other parts with '::' in ${repr(text)}`);
  } else {
    if (parts.length !== 8) throw new RangeError(`Exactly 8 parts expected without '::' in ${repr(text)}`);
    if (!parts[0]) throw new RangeError(`Leading ':' only permitted as part of '::' in ${repr(text)}`);
    if (!parts[7]) throw new RangeError(`Trailing ':' only permitted as part of '::' in ${repr(text)}`);
    hi = 8;
    lo = 0;
    skipped = 0;
  }
  const hextet = (h) => {
    if (!/^[0-9A-Fa-f]*$/.test(h)) throw new RangeError(`Only hex digits permitted in ${repr(h)} in ${repr(text)}`);
    if (h.length > 4) throw new RangeError(`At most 4 characters permitted in ${repr(h)} in ${repr(text)}`);
    if (!h) throw new RangeError(`invalid literal for int() with base 16: '' in ${repr(text)}`);
    return BigInt(`0x${h}`);
  };
  let n = 0n;
  for (let i = 0; i < hi; i++) n = (n << 16n) | hextet(parts[i]);
  n <<= 16n * BigInt(skipped);
  for (let i = parts.length - lo; i < parts.length; i++) n = (n << 16n) | hextet(parts[i]);
  return n;
}

function ipv4Text(n) {
  return [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 0xffn)).join('.');
}

function ipv6Compressed(n) {
  let hextets = [];
  for (let s = 112n; s >= 0n; s -= 16n) hextets.push(((n >> s) & 0xffffn).toString(16));
  let bestStart = -1;
  let bestLen = 0;
  let start = -1;
  let len = 0;
  hextets.forEach((h, index) => {
    if (h === '0') {
      len += 1;
      if (start === -1) start = index;
      if (len > bestLen) { bestLen = len; bestStart = start; }
    } else { len = 0; start = -1; }
  });
  if (bestLen > 1) {
    const end = bestStart + bestLen;
    if (end === hextets.length) hextets.push('');
    hextets.splice(bestStart, bestLen, '');
    if (bestStart === 0) hextets = ['', ...hextets];
  }
  return hextets.join(':');
}

/** An IP address of the ipaddress module: { version, ip (BigInt), scopeId }. */
class IPAddress {
  constructor(version, ip, scopeId = null) {
    this.version = version;
    this.ip = ip;
    this.scopeId = scopeId;
  }

  /** IPv6Address.ipv4_mapped: the IPv4 address of ::ffff:a.b.c.d, else null. */
  get ipv4Mapped() {
    if (this.version !== 6 || (this.ip >> 32n) !== 0xffffn) return null;
    return new IPAddress(4, this.ip & 0xffffffffn);
  }

  /** str(): an IPv4-mapped address in dotted form, as Python from 3.13 writes it. */
  toString() {
    if (this.version === 4) return ipv4Text(this.ip);
    const mapped = this.ipv4Mapped;
    const text = mapped ? `::ffff:${mapped}` : ipv6Compressed(this.ip);
    return this.scopeId ? `${text}%${this.scopeId}` : text;
  }
}

function ipv4Address(text) {
  text = String(text);
  if (text.includes('/')) throw new RangeError(`Unexpected '/' in ${repr(text)}`);
  return new IPAddress(4, ipv4Int(text));
}

function ipv6Address(text) {
  text = String(text);
  if (text.includes('/')) throw new RangeError(`Unexpected '/' in ${repr(text)}`);
  const [addr, sep, scope] = partition(text, '%');
  if (sep && (!scope || scope.includes('%'))) throw new RangeError(`Invalid IPv6 address: "${repr(text)}"`);
  return new IPAddress(6, ipv6Int(addr), sep ? scope : null);
}

/** ipaddress.ip_address for a str. */
function ipAddress(text) {
  try { return ipv4Address(text); } catch (error) { if (!(error instanceof RangeError)) throw error; }
  try { return ipv6Address(text); } catch (error) { if (!(error instanceof RangeError)) throw error; }
  throw new RangeError(`${repr(text)} does not appear to be an IPv4 or IPv6 address`);
}

class IPNetwork {
  constructor(address, prefixlen) {
    this.networkAddress = address;
    this.prefixlen = prefixlen;
    this.version = address.version;
    this.mask = ALL_ONES[this.version] ^ ((1n << BigInt(MAX_PREFIX[this.version] - prefixlen)) - 1n);
  }

  /** `address in network`. */
  contains(address) {
    return address.version === this.version && (address.ip & this.mask) === this.networkAddress.ip;
  }

  toString() {
    return `${this.networkAddress}/${this.prefixlen}`;
  }
}

function prefixFromIpInt(n, version) {
  const bits = MAX_PREFIX[version];
  let trailing = 0;
  while (trailing < bits && ((n >> BigInt(trailing)) & 1n) === 0n) trailing++;
  const prefixlen = bits - trailing;
  if ((n >> BigInt(trailing)) !== (1n << BigInt(prefixlen)) - 1n) throw new RangeError('mixed netmask');
  return prefixlen;
}

function makeNetmask(mask, version) {
  if (typeof mask === 'number') return mask;
  const invalid = () => new RangeError(`${repr(mask)} is not a valid netmask`);
  if (/^[0-9]+$/.test(mask)) {
    const prefix = Number(mask);
    if (prefix <= MAX_PREFIX[version]) return prefix;
    if (version === 6) throw invalid();
  } else if (version === 6) throw invalid();
  let n;
  try { n = ipv4Int(mask); } catch { throw invalid(); }
  try { return prefixFromIpInt(n, 4); } catch { /* a hostmask, then */ }
  try { return prefixFromIpInt(n ^ ALL_ONES[4], 4); } catch { throw invalid(); }
}

function network(text, version, strict) {
  const parts = String(text).split('/');
  if (parts.length > 2) throw new RangeError(`Only one '/' permitted in ${repr(text)}`);
  const address = version === 4 ? ipv4Address(parts[0]) : ipv6Address(parts[0]);
  const prefixlen = makeNetmask(parts.length > 1 ? parts[1] : MAX_PREFIX[version], version);
  const net = new IPNetwork(address, prefixlen);
  if ((address.ip & net.mask) !== address.ip) {
    if (strict) throw new RangeError(`${text} has host bits set`);
    net.networkAddress = new IPAddress(version, address.ip & net.mask); // the zone goes too
  }
  return net;
}

/** ipaddress.ip_network(text, strict). */
function ipNetwork(text, strict = true) {
  try { return network(text, 4, strict); } catch (error) { if (!(error instanceof RangeError)) throw error; }
  try { return network(text, 6, strict); } catch (error) { if (!(error instanceof RangeError)) throw error; }
  throw new RangeError(`${repr(text)} does not appear to be an IPv4 or IPv6 network`);
}

// ---- _proxies.py ------------------------------------------------------------------------

const DEFAULT_PORTS = new Map([['http', 80], ['https', 443], ['ws', 80], ['wss', 443]]);

function envEntries(environ) {
  if (environ === undefined || environ === null) {
    const entries = Object.entries(process.env);
    if (process.platform !== 'win32') return entries;
    // os.environ of Python on Windows holds every name in upper case (the lowercase
    // names below then never apply)
    const upper = new Map();
    for (const [name, value] of entries) upper.set(name.toUpperCase(), value);
    return [...upper];
  }
  if (environ instanceof Map) return [...environ];
  return Object.entries(environ);
}

/** {http | https | all | no: [value, variable name]} from the environment (or env). */
function environProxies(environ = undefined) {
  const entries = envEntries(environ);
  const found = new Map();
  for (const [name, value] of entries) {
    if (value && name.toLowerCase().endsWith('_proxy')) found.set(name.toLowerCase().slice(0, -6), [value, name]);
  }
  if (entries.some(([name]) => name === 'REQUEST_METHOD')) found.delete('http');
  for (const [name, value] of entries) {
    if (name.endsWith('_proxy') && name === name.toLowerCase()) { // lowercase names win
      if (value) found.set(name.slice(0, -6), [value, name]);
      else found.delete(name.slice(0, -6));
    }
  }
  const out = {};
  for (const key of ['http', 'https', 'all', 'no']) if (found.has(key)) out[key] = found.get(key);
  return out;
}

const DOT_SEGMENTS = new Map([['.', '.'], ['%2e', '.'], ['..', '..'], ['.%2e', '..'], ['%2e.', '..'], ['%2e%2e', '..']]);

/** A path (starting with "/") without dot segments, escaped ones too, as browsers remove them. */
function removeDots(path) {
  const low = path.toLowerCase();
  if (!low.includes('/.') && !low.includes('/%2e')) return path;
  const segments = path.slice(1).split('/');
  const out = [];
  segments.forEach((segment, i) => {
    const dots = DOT_SEGMENTS.get(segment.toLowerCase());
    if (dots === undefined) { out.push(segment); return; }
    if (dots === '..' && out.length) out.pop();
    if (i === segments.length - 1) out.push('');
  });
  return `/${out.join('/')}`;
}

/**
 * The URL of a request as browsers (WHATWG) and okhttp read it: no spaces or controls at
 * the ends, no tabs; in an http(s)/ws(s) URL a backslash before the query or fragment is a
 * slash and the path has no dot segments. So the host and path that the proxy rules and
 * the jar see are those the request goes to.
 */
function browserUrl(url) {
  url = url.replace(/^[\x00-\x20]+|[\x00-\x20]+$/g, '').replace(/\t/g, '');
  const [scheme, colon, rest] = partition(url, ':');
  if (colon && ['http', 'https', 'ws', 'wss'].includes(scheme.toLowerCase())) {
    const marks = [rest.indexOf('?'), rest.indexOf('#')].filter((i) => i >= 0);
    const end = marks.length ? Math.min(...marks) : rest.length;
    let head = rest.slice(0, end).replace(/\\/g, '/');
    const slash = head.startsWith('//') ? head.indexOf('/', 2) : -1;
    if (head.startsWith('//') && slash >= 0) head = head.slice(0, slash) + removeDots(head.slice(slash));
    else if (head.startsWith('//')) head += '/'; // "http://h?q": the path "/", as browsers write it
    url = scheme + colon + head + rest.slice(end);
  }
  return url;
}

/**
 * url as okhttp's HttpUrl holds it: an IPv4-mapped address ([::ffff:7f00:1]) is its IPv4
 * address (127.0.0.1); a zone keeps the address as it is.
 */
function httpUrl(url) {
  let parts;
  try { parts = urlsplit(url); } catch (error) { if (error instanceof RangeError) return url; throw error; }
  const { netloc } = parts;
  const at = netloc.lastIndexOf('@') + 1;
  const close = netloc.indexOf(']', at);
  if (!netloc.startsWith('[', at) || close < 0 || netloc.slice(at, close).includes('%')) return url;
  let mapped;
  try { mapped = ipv6Address(netloc.slice(at + 1, close)).ipv4Mapped; } catch (error) {
    if (error instanceof RangeError) return url;
    throw error;
  }
  const start = url.indexOf('//') + 2;
  if (mapped === null || !url.startsWith(netloc, start)) return url;
  return url.slice(0, start) + netloc.slice(0, at) + String(mapped) + netloc.slice(close + 1) + url.slice(start + netloc.length);
}

const DOTS = /[\u3002\uff0e\uff61]/g; // the dots that IDNA reads as label separators

/**
 * A host name as no_proxy compares it: lower case, no trailing dots; a name that is not
 * ASCII is mapped and encoded by IDNA (UTS #46) in the native library (route.go
 * noProxyHost), which also matches the redirect hops. Throws TLSClientError without it.
 */
function noProxyHost(host) {
  if (isAscii(host)) return host.toLowerCase().replace(/\.+$/, '');
  return require('./native').host(host);
}

/** The host of a netloc as Go's url.Parse reads it: neither lowered nor percent-encoded. */
function host(netloc) {
  const hostinfo = rpartition(netloc, '@')[2];
  const [, bracket, bracketed] = partition(hostinfo, '[');
  const name = bracket ? partition(bracketed, ']')[0] : partition(hostinfo, ':')[0];
  return unquote(name);
}

/** A proxy variable without a scheme names an HTTP proxy, as curl reads it. */
function withScheme(value) {
  return value.includes('://') ? value : `http://${value}`;
}

function port(entry, text) {
  if (!text) return null; // "localhost:" as curl reads it: any port
  if (!isDigit(text) || !(pyInt(text) > 0 && pyInt(text) < 65536)) {
    throw new RangeError(`no_proxy entry ${repr(entry)}: invalid port`);
  }
  return pyInt(text);
}

/**
 * Hosts that bypass the proxy: a comma- or space-separated string or a list. "*" matches
 * every host; "example.com" (also ".example.com", "*.example.com") the domain and its
 * subdomains, in Unicode or xn-- form; an IP address or CIDR block addresses inside it;
 * ":port" after an entry limits it to that port. Invalid entries throw RangeError.
 */
class NoProxy {
  constructor(rules = null) {
    let entries = [];
    if (rules === null || rules === undefined) entries = [];
    else if (typeof rules === 'string') entries = splitWhitespace(rules.replace(/,/g, ' '));
    else {
      for (const rule of rules) {
        if (typeof rule !== 'string') throw new RangeError(`no_proxy entries must be strings, got ${typeName(rule)}`);
        entries.push(...splitWhitespace(rule.replace(/,/g, ' ')));
      }
    }
    this.everything = false;
    this.rules = []; // [kind ('net' | 'domain'), IPNetwork | domain, port | null]
    for (const entry of entries) {
      if (entry === '*') { this.everything = true; continue; }
      this.rules.push(NoProxy.parse(entry));
    }
  }

  /** bool(NoProxy) of Python: any rule. */
  bool() {
    return this.everything || this.rules.length > 0;
  }

  /** The rules for the native side, which routes redirect hops (native/route.go). */
  payload() {
    // without a zone: matches() ignores it, Go cannot parse it
    const net = (value) => `${String(value.networkAddress).split('%')[0]}/${value.prefixlen}`;
    const rules = this.rules.map(([kind, value, rulePort]) => (kind === 'net'
      ? { net: net(value), port: rulePort || 0 } : { domain: value, port: rulePort || 0 }));
    return { everything: this.everything, rules };
  }

  static parse(entry) {
    let name = entry;
    let rulePort = null;
    if (name.startsWith('[')) { // [::1] or [::1]:8080 or [fe80::]/10
      const end = name.indexOf(']');
      if (end < 0) throw new RangeError(`no_proxy entry ${repr(entry)}: missing ]`);
      const rest = name.slice(end + 1);
      name = name.slice(1, end) + (rest.startsWith('/') ? rest : '');
      if (rest.startsWith(':')) rulePort = port(entry, rest.slice(1));
    } else if (name.split(':').length === 2) { // host:port (one colon: not an IPv6 address)
      const [head, , portText] = partition(name, ':');
      name = head;
      rulePort = port(entry, portText);
    }
    try { return ['net', ipNetwork(name, false), rulePort]; } catch (error) { if (!(error instanceof RangeError)) throw error; }
    if (!isAscii(name)) { // full-width digits read as a URL's host is: １２７.0.0.1 is 127.0.0.1
      const [address, slash, bits] = partition(name, '/');
      try {
        return ['net', ipNetwork(noProxyHost(address.replace(DOTS, '.')) + slash + bits.normalize('NFKC'), false), rulePort];
      } catch (error) { if (!(error instanceof RangeError)) throw error; }
    }
    if (name.includes('/')) { // no host name has one: a network that does not parse
      throw new RangeError(`no_proxy entry ${repr(entry)}: invalid network; write it as address/prefix, such as 10.0.0.0/8`);
    }
    const domain = noProxyHost(lstrip(lstrip(name.replace(DOTS, '.'), '*'), '.'));
    if (!domain) throw new RangeError(`no_proxy entry ${repr(entry)}: no host`);
    return ['domain', domain, rulePort];
  }

  /** Whether a request to url bypasses the proxy. */
  matches(url) {
    if (this.everything) return true;
    if (!this.rules.length) return false;
    let parts;
    let name;
    let hostName;
    try {
      parts = urlsplit(url);
      name = host(parts.netloc);
      hostName = noProxyHost(name);
    } catch (error) {
      if (error instanceof RangeError) return false; // not a URL: the request itself fails
      throw error;
    }
    let urlPort;
    try {
      urlPort = parts.port || DEFAULT_PORTS.get(parts.scheme.toLowerCase()) || null;
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      urlPort = null;
    }
    let address = null;
    try { // the zone apart first: it may hold any characters, and the address none of them
      address = ipAddress(noProxyHost(name.split('%')[0]));
    } catch (error) { if (!(error instanceof RangeError)) throw error; }
    for (const [kind, value, rulePort] of this.rules) {
      if (rulePort !== null && rulePort !== urlPort) continue;
      if (kind === 'net') {
        if (address !== null && value.contains(address)) return true;
      } else if (address === null && (hostName === value || hostName.endsWith(`.${value}`))) return true;
    }
    return false;
  }
}

const py = {
  PY_SPACE, isAscii, cpLength, strip, lstrip, rstrip, splitWhitespace, splitMax, partition, rpartition,
  splitlines, isDigit, asciiDigits, pyInt, pyFloat, floatRepr, repr, pyStr, typeName, truthy, isPlainObject,
  isBytes, unquote, jsonDumps, jsonLoads, ipAddress, ipv4Address, ipv6Address, ipNetwork, IPAddress, IPNetwork,
};

module.exports = {
  NoProxy, environProxies, withScheme, browserUrl, httpUrl, host, noProxyHost, removeDots,
  DEFAULT_PORTS, py,
};
