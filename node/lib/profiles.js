'use strict';

// Port of tamamo/profiles.py: profile names, default headers, header order slots and
// the other per-profile logic the Python package computes before it sends its JSON to
// the native library. The Node package must send the same header values and order, so
// every function here mirrors its Python counterpart (snake_case -> camelCase); where
// Python raises ValueError this throws an Error with the identical message.

const { Headers } = require('./headers');

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

const frozenSets = new WeakSet();

// a Set that cannot be changed once built (Python's frozenset)
class FrozenSet extends Set {
  constructor(items) {
    super(items);
    frozenSets.add(this);
    Object.freeze(this);
  }

  add(value) {
    if (frozenSets.has(this)) throw new TypeError('cannot add to a frozen set');
    return super.add(value);
  }

  delete() { throw new TypeError('cannot delete from a frozen set'); }

  clear() { throw new TypeError('cannot clear a frozen set'); }
}

function range(start, stop) {
  const out = [];
  for (let i = start; i < stop; i++) out.push(i);
  return out;
}

function freezeDeep(value) {
  if (Array.isArray(value)) value.forEach(freezeDeep);
  return Object.freeze(value);
}

// str.isdigit() for the ASCII names used here ('' is not a digit string)
function isDigits(s) { return /^[0-9]+$/.test(s); }

function startsWithAny(s, prefixes) { return prefixes.some((p) => s.startsWith(p)); }

// Python tuple comparison of (major, minor)
function cmpRelease(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return a.length - b.length;
}

// Python's repr() of the values that appear in error messages
function pyRepr(value) {
  if (value === null || value === undefined) return 'None';
  if (value === true) return 'True';
  if (value === false) return 'False';
  if (typeof value === 'number') {
    if (Number.isInteger(value)) return String(value);
    if (Number.isNaN(value)) return 'nan';
    if (!Number.isFinite(value)) return value > 0 ? 'inf' : '-inf';
    return String(value);
  }
  if (typeof value !== 'string') return String(value);
  const quote = value.includes('\'') && !value.includes('"') ? '"' : '\'';
  let out = quote;
  for (const ch of value) {
    const cp = ch.codePointAt(0);
    if (ch === '\\') out += '\\\\';
    else if (ch === quote) out += '\\' + quote;
    else if (ch === '\t') out += '\\t';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (cp < 0x20 || (cp >= 0x7f && cp < 0xa0)) out += '\\x' + cp.toString(16).padStart(2, '0');
    else if (cp === 0xad) out += '\\xad';
    else if ((cp >= 0xd800 && cp <= 0xdfff) || cp === 0x2028 || cp === 0x2029 || (cp >= 0xfff9 && cp <= 0xfffb)
      || (cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2060 && cp <= 0x2064)
      || cp === 0xfeff) {
      out += cp > 0xffff ? '\\U' + cp.toString(16).padStart(8, '0') : '\\u' + cp.toString(16).padStart(4, '0');
    } else out += ch;
  }
  return out + quote;
}

// header names of a list, Headers, Map or plain object (Python iterates a mapping's keys)
function namesOf(names) {
  if (names instanceof Headers || names instanceof Map) return Array.from(names.keys());
  if (typeof names[Symbol.iterator] === 'function' && typeof names !== 'string') return Array.from(names);
  return Object.keys(names);
}

// items of a header mapping: Headers, Map, plain object or iterable of [name, value]
function headerItems(headers) {
  if (headers === null || headers === undefined) return [];
  if (headers instanceof Headers || headers instanceof Map) return Array.from(headers.entries());
  if (typeof headers[Symbol.iterator] === 'function') return Array.from(headers);
  return Object.entries(headers);
}

// ---------------------------------------------------------------------------
// difflib: SequenceMatcher.ratio() and get_close_matches(), as in CPython
// (isjunk=None, autojunk=True), for validate()'s "did you mean" suggestions
// ---------------------------------------------------------------------------

class SequenceMatcher {
  constructor(a = '', b = '') {
    this.a = null;
    this.b = null;
    this.setSeqs(a, b);
  }

  setSeqs(a, b) {
    this.setSeq1(a);
    this.setSeq2(b);
  }

  setSeq1(a) {
    const seq = Array.from(a); // code points, as Python iterates a str
    this.a = seq;
    this.matchingBlocks = null;
  }

  setSeq2(b) {
    this.b = Array.from(b);
    this.matchingBlocks = null;
    this.fullbcount = null;
    this._chainB();
  }

  _chainB() {
    const b = this.b;
    const b2j = new Map();
    b.forEach((elt, i) => {
      if (!b2j.has(elt)) b2j.set(elt, []);
      b2j.get(elt).push(i);
    });
    // no isjunk; purge popular elements (autojunk) of long sequences
    const n = b.length;
    if (n >= 200) {
      const ntest = Math.floor(n / 100) + 1;
      const popular = [];
      for (const [elt, idxs] of b2j) if (idxs.length > ntest) popular.push(elt);
      for (const elt of popular) b2j.delete(elt);
    }
    this.b2j = b2j;
  }

  findLongestMatch(alo, ahi, blo, bhi) {
    const { a, b, b2j } = this;
    let besti = alo;
    let bestj = blo;
    let bestsize = 0;
    let j2len = new Map();
    const nothing = [];
    for (let i = alo; i < ahi; i++) {
      const newj2len = new Map();
      for (const j of b2j.get(a[i]) || nothing) {
        if (j < blo) continue;
        if (j >= bhi) break;
        const k = (j2len.get(j - 1) || 0) + 1;
        newj2len.set(j, k);
        if (k > bestsize) {
          besti = i - k + 1;
          bestj = j - k + 1;
          bestsize = k;
        }
      }
      j2len = newj2len;
    }
    // extend by (popular) non-junk elements on each end; there is no junk
    while (besti > alo && bestj > blo && a[besti - 1] === b[bestj - 1]) {
      besti--;
      bestj--;
      bestsize++;
    }
    while (besti + bestsize < ahi && bestj + bestsize < bhi && a[besti + bestsize] === b[bestj + bestsize]) {
      bestsize++;
    }
    return [besti, bestj, bestsize];
  }

  getMatchingBlocks() {
    if (this.matchingBlocks) return this.matchingBlocks;
    const la = this.a.length;
    const lb = this.b.length;
    const queue = [[0, la, 0, lb]];
    const blocks = [];
    while (queue.length) {
      const [alo, ahi, blo, bhi] = queue.pop();
      const x = this.findLongestMatch(alo, ahi, blo, bhi);
      const [i, j, k] = x;
      if (k) {
        blocks.push(x);
        if (alo < i && blo < j) queue.push([alo, i, blo, j]);
        if (i + k < ahi && j + k < bhi) queue.push([i + k, ahi, j + k, bhi]);
      }
    }
    blocks.sort((x, y) => x[0] - y[0] || x[1] - y[1] || x[2] - y[2]);
    // collapse adjacent blocks
    let i1 = 0;
    let j1 = 0;
    let k1 = 0;
    const nonAdjacent = [];
    for (const [i2, j2, k2] of blocks) {
      if (i1 + k1 === i2 && j1 + k1 === j2) {
        k1 += k2;
      } else {
        if (k1) nonAdjacent.push([i1, j1, k1]);
        i1 = i2;
        j1 = j2;
        k1 = k2;
      }
    }
    if (k1) nonAdjacent.push([i1, j1, k1]);
    nonAdjacent.push([la, lb, 0]);
    this.matchingBlocks = nonAdjacent;
    return nonAdjacent;
  }

  ratio() {
    const matches = this.getMatchingBlocks().reduce((sum, block) => sum + block[2], 0);
    return calculateRatio(matches, this.a.length + this.b.length);
  }

  quickRatio() {
    if (!this.fullbcount) {
      this.fullbcount = new Map();
      for (const elt of this.b) this.fullbcount.set(elt, (this.fullbcount.get(elt) || 0) + 1);
    }
    const avail = new Map();
    let matches = 0;
    for (const elt of this.a) {
      const numb = avail.has(elt) ? avail.get(elt) : (this.fullbcount.get(elt) || 0);
      avail.set(elt, numb - 1);
      if (numb > 0) matches++;
    }
    return calculateRatio(matches, this.a.length + this.b.length);
  }

  realQuickRatio() {
    const la = this.a.length;
    const lb = this.b.length;
    return calculateRatio(Math.min(la, lb), la + lb);
  }
}

function calculateRatio(matches, length) {
  return length ? 2.0 * matches / length : 1.0;
}

// Python's str comparison: by code point
function comparePyStr(x, y) {
  const a = Array.from(x, (c) => c.codePointAt(0));
  const b = Array.from(y, (c) => c.codePointAt(0));
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

function getCloseMatches(word, possibilities, n = 3, cutoff = 0.6) {
  if (!(n > 0)) throw new Error(`n must be > 0: ${pyRepr(n)}`);
  if (!(cutoff >= 0.0 && cutoff <= 1.0)) throw new Error(`cutoff must be in [0.0, 1.0]: ${pyRepr(cutoff)}`);
  const result = [];
  const s = new SequenceMatcher();
  s.setSeq2(word);
  for (const x of possibilities) {
    s.setSeq1(x);
    if (s.realQuickRatio() >= cutoff && s.quickRatio() >= cutoff && s.ratio() >= cutoff) {
      result.push([s.ratio(), x]);
    }
  }
  // heapq.nlargest over (score, x) tuples: score, then the string, both descending
  result.sort((p, q) => (q[0] - p[0]) || comparePyStr(q[1], p[1]));
  return result.slice(0, n).map((pair) => pair[1]);
}

// ---------------------------------------------------------------------------
// profile names
// ---------------------------------------------------------------------------

// every profile name
const ALL_IDENTIFIERS = Object.freeze([
  'chrome_103', 'chrome_104', 'chrome_105', 'chrome_106', 'chrome_107', 'chrome_108', 'chrome_109', 'chrome_110',
  'chrome_111', 'chrome_112', 'chrome_116_PSK', 'chrome_116_PSK_PQ', 'chrome_117', 'chrome_120', 'chrome_124',
  'chrome_130_PSK', 'chrome_131', 'chrome_131_PSK', 'chrome_133', 'chrome_133_PSK', 'chrome_144', 'chrome_144_PSK',
  'chrome_146', 'chrome_146_PSK', 'chrome_150', 'chrome_150_PSK', 'chrome_152', 'chrome_152_PSK', 'brave_146',
  'brave_146_PSK', 'safari_15_6_1', 'safari_16_0', 'safari_ipad_15_6', 'safari_ios_15_5', 'safari_ios_15_6',
  'safari_ios_16_0', 'safari_ios_17_0', 'safari_ios_18_0', 'safari_ios_18_5', 'safari_ios_26_0', 'firefox_102',
  'firefox_104', 'firefox_105', 'firefox_106', 'firefox_108', 'firefox_110', 'firefox_117', 'firefox_120',
  'firefox_123', 'firefox_132', 'firefox_133', 'firefox_135', 'firefox_146_PSK', 'firefox_147', 'firefox_147_PSK',
  'firefox_148', 'opera_89', 'opera_90', 'opera_91', 'zalando_android_mobile', 'zalando_ios_mobile',
  'nike_ios_mobile', 'nike_android_mobile', 'cloudscraper', 'mms_ios', 'mms_ios_1', 'mms_ios_2', 'mms_ios_3',
  'mesh_ios', 'mesh_ios_1', 'mesh_ios_2', 'mesh_android', 'mesh_android_1', 'mesh_android_2', 'confirmed_ios',
  'confirmed_android', 'okhttp4_android_7', 'okhttp4_android_8', 'okhttp4_android_9', 'okhttp4_android_10',
  'okhttp4_android_11', 'okhttp4_android_12', 'okhttp4_android_13',
  // extra profiles implemented in the native adapter (not upstream v1.16.0)
  'edge_99', 'edge_101', 'edge_131', 'edge_latest',
  // Chrome on Android emulators (native/chrome_hellos.json): Chrome 113, and Chrome 69 to
  // 91 with the TLS and HTTP/2 of Android
  'chrome_113', 'chrome_69_android', 'chrome_74_android', 'chrome_83_android', 'chrome_91_android',
  // --- captured releases begin --- (scripts/browser_update.py: Chrome, Firefox, Edge,
  // Brave and Opera releases after upstream's newest, from native/chrome_hellos.json and
  // firefox_hellos.json)
  'chrome_160', 'chrome_160_PSK',
  'firefox_159', 'firefox_161', 'firefox_162',
  'edge_159',
  'brave_159', 'brave_159_PSK',
  'opera_142',
  // --- captured releases end ---
  'tor_145',
  'safari_macos_17_0', 'safari_macos_18_0', 'safari_macos_26_0', 'safari_macos_26_6', 'safari_macos_27_2',
  'safari_macos_26_6_on_15',
  'safari_ios_16_7', 'safari_ios_26_7', 'safari_ios_27_2',
  'chrome_ios_26_7', 'chrome_ios_27_2',
  'cfnetwork_ios_16_7', 'cfnetwork_ios_26_7', 'cfnetwork_ios_27_2',
  'okhttp4_android_14', 'okhttp4_android_15', 'okhttp4_android_16',
  'conscrypt_android_latest', 'okhttp4_conscrypt',
  'urlconnection_android_7', 'urlconnection_android_8', 'urlconnection_android_9', 'urlconnection_android_10',
  'urlconnection_android_11', 'urlconnection_android_12', 'urlconnection_android_13', 'urlconnection_android_14',
  'urlconnection_android_15', 'urlconnection_android_16',
]);

const ALL_CLIENT_OS = Object.freeze(['windows', 'android', 'ios', 'macos']);

// HTTP layer of a session: "okhttp" = okhttp 4.x BridgeInterceptor semantics
// (header order/case, Host, Connection: Keep-Alive, Accept-Encoding: gzip, Cookie,
// User-Agent: okhttp/4.12.0, 5 idle connections x 5 min), "urlconnection" = Android's
// HttpURLConnection (the platform's okhttp 2.7.5 fork: Canonical-Case headers, the
// Dalvik User-Agent, Host, Connection: Keep-Alive, Accept-Encoding: gzip, Cookie,
// a form Content-Type for bodies; no 307/308 after POST, no http <-> https redirects),
// "raw" = the headers exactly as given plus whatever the Go transport adds.
const ALL_HEADER_STYLES = Object.freeze(['okhttp', 'urlconnection', 'raw']);
// profiles whose HTTP client is okhttp: header_style defaults to "okhttp"
const OKHTTP_IDENTIFIERS = new FrozenSet(
  ['okhttp4_conscrypt', 'conscrypt_android_latest', ...range(7, 17).map((v) => `okhttp4_android_${v}`)]);
// Android's HttpURLConnection (URL.openConnection): header_style defaults to "urlconnection".
// mesh_android_2 (upstream) has the ClientHello of HttpURLConnection on Android 9: the
// same JA3, extension order and http/1.1-only ALPN as the API 28 emulator
const URLCONNECTION_IDENTIFIERS = new FrozenSet(
  [...range(7, 17).map((v) => `urlconnection_android_${v}`), 'mesh_android_2']);
// Android release of the HttpURLConnection profiles whose name does not carry it
const URLCONNECTION_RELEASE = Object.freeze({ mesh_android_2: 9 });

// Dalvik User-Agent (System.getProperty("http.agent")) of HttpURLConnection, per Android
// release: a Pixel of that release on its last security build
const DALVIK_DEVICES = Object.freeze({
  7: '7.0; Nexus 5X Build/NRD90M', 8: '8.0.0; Pixel Build/OPD1.170816.004',
  9: '9; Pixel 2 Build/PQ3A.190801.002', 10: '10; Pixel 3 Build/QQ3A.200805.001',
  11: '11; Pixel 4a Build/RQ3A.211001.001', 12: '12; Pixel 5 Build/SQ3A.220705.003.A1',
  13: '13; Pixel 6 Build/TQ3A.230901.001', 14: '14; Pixel 7 Build/AP2A.240805.005',
  15: '15; Pixel 8 Build/BP1A.250505.005', 16: '16; Pixel 9 Build/BP2A.250605.031.A2',
});

// HttpURLConnection's User-Agent for the Android release of `identifier`
// (`*_android_<N>`); the newest release for other profiles.
function dalvikUserAgent(identifier) {
  const match = /_android_(\d+)$/.exec(identifier);
  let version = (Object.prototype.hasOwnProperty.call(URLCONNECTION_RELEASE, identifier)
    && URLCONNECTION_RELEASE[identifier]) || (match ? parseInt(match[1], 10) : 0);
  if (!Object.prototype.hasOwnProperty.call(DALVIK_DEVICES, version)) {
    version = Math.max(...Object.keys(DALVIK_DEVICES).map(Number));
  }
  return `Dalvik/2.1.0 (Linux; U; Android ${DALVIK_DEVICES[version]})`;
}

// HTTP/3: profiles whose QUIC handshake and HTTP/3 layer come from captures of the
// real browser (native/h3profiles.json; Edge/Brave use the Chromium of the same major
// version). Generated by scripts/h3_profiles.py - do not edit by hand.
// --- HTTP3_FINGERPRINTS begin ---
const HTTP3_FINGERPRINTS = new FrozenSet([
  'brave_146', 'brave_146_PSK', 'brave_159', 'brave_159_PSK', 'cfnetwork_ios_16_7',
  'cfnetwork_ios_26_7', 'cfnetwork_ios_27_2', 'chrome_103', 'chrome_104', 'chrome_105',
  'chrome_106', 'chrome_107', 'chrome_108', 'chrome_109', 'chrome_110', 'chrome_111',
  'chrome_112', 'chrome_113', 'chrome_116_PSK', 'chrome_116_PSK_PQ', 'chrome_117', 'chrome_120',
  'chrome_124', 'chrome_130_PSK', 'chrome_131', 'chrome_131_PSK', 'chrome_133', 'chrome_133_PSK',
  'chrome_144', 'chrome_144_PSK', 'chrome_146', 'chrome_146_PSK', 'chrome_150', 'chrome_150_PSK',
  'chrome_152', 'chrome_152_PSK', 'chrome_160', 'chrome_160_PSK', 'chrome_ios_26_7',
  'chrome_ios_27_2', 'edge_101', 'edge_131', 'edge_159', 'edge_99', 'edge_latest', 'firefox_102',
  'firefox_104', 'firefox_105', 'firefox_106', 'firefox_108', 'firefox_110', 'firefox_117',
  'firefox_120', 'firefox_123', 'firefox_132', 'firefox_133', 'firefox_135', 'firefox_146_PSK',
  'firefox_147', 'firefox_147_PSK', 'firefox_148', 'firefox_159', 'firefox_161', 'firefox_162',
  'opera_142', 'opera_89', 'opera_90', 'opera_91', 'safari_ios_16_0', 'safari_ios_16_7',
  'safari_ios_17_0', 'safari_ios_18_0', 'safari_ios_18_5', 'safari_ios_26_0', 'safari_ios_26_7',
  'safari_ios_27_2', 'safari_macos_18_0', 'safari_macos_26_0', 'safari_macos_26_6',
  'safari_macos_26_6_on_15', 'safari_macos_27_2',
]);
// --- HTTP3_FINGERPRINTS end ---

// Clients that never speak HTTP/3: http_version="3" is rejected for them.
// (Python builds the HttpURLConnection part from a frozenset, so its key order there
// varies per process; here it is the order of URLCONNECTION_IDENTIFIERS.)
const NO_HTTP3 = Object.freeze({
  ...Object.fromEntries(range(7, 17).map((v) => [`okhttp4_android_${v}`, 'OkHttp 4 has no HTTP/3'])),
  okhttp4_conscrypt: 'OkHttp 4 has no HTTP/3',
  conscrypt_android_latest: 'OkHttp 4 has no HTTP/3',
  cloudscraper: 'cloudscraper (Python requests) has no HTTP/3',
  tor_145: 'Tor Browser turns HTTP/3 off (network.http.http3.enable=false) and Tor carries no UDP',
  ...Object.fromEntries([69, 74, 83].map((v) => [`chrome_${v}_android`, `Chrome ${v} speaks Google QUIC, not HTTP/3`])),
  chrome_91_android: 'Chrome 91 speaks draft HTTP/3 (h3-29) and Google QUIC, not HTTP/3 (RFC 9114)',
  ...Object.fromEntries([...URLCONNECTION_IDENTIFIERS].map((name) => [name, 'HttpURLConnection speaks HTTP/1.1 only'])),
});
// Clients that never speak HTTP/2: http_version="2" is rejected for them.
const NO_HTTP2 = Object.freeze(Object.fromEntries([...URLCONNECTION_IDENTIFIERS].map(
  (name) => [name, 'HttpURLConnection offers only http/1.1 in ALPN (HttpsHandler)'])));

// TLS session resumption by default (Session(tls_resumption=None)): what the real client does
// on its second connection to a host. Chrome, Edge, Brave, Opera and Firefox resume TLS 1.3
// sessions (pre_shared_key, captured on Chrome 160 and Firefox 162); so do Android's Conscrypt
// and OkHttp on it (Android 16 emulator, Chrome 133 and Conscrypt). Safari, WKWebView and
// CFNetwork offered no session in any capture (iPhone on iOS 16.7, 26.7 and 27.2, macOS 26,
// the iOS Simulator): Chrome on iOS and the iOS apps go through them. Tor Browser turns
// resumption off (security.ssl.disable_session_identifiers), and Python requests (cloudscraper)
// never hands a session back to OpenSSL.
const RESUMING_PREFIXES = Object.freeze(['chrome_', 'brave_', 'opera_', 'edge_', 'firefox_', 'okhttp4_', 'conscrypt_']);

// Whether the profile resumes TLS sessions unless `tls_resumption=` says otherwise.
function resumesByDefault(identifier) {
  if (startsWithAny(identifier, ['chrome_ios_', 'safari_', 'cfnetwork_', 'tor_', 'mms_'])
    || identifier === 'cloudscraper') {
    return false;
  }
  // okhttp and HttpURLConnection on Android 8.0 (API 26 emulator) never offered a
  // session, though the server issued tickets; Android 7.0 and 9 did
  if (identifier === 'okhttp4_android_8' || identifier === 'urlconnection_android_8') return false;
  return startsWithAny(identifier, RESUMING_PREFIXES) || identifier.includes('_android');
}

// null/undefined/'' -> "okhttp" for okhttp profiles, "urlconnection" for
// HttpURLConnection profiles, "raw" otherwise.
function resolveHeaderStyle(identifier, headerStyle = null) {
  if (headerStyle === null || headerStyle === undefined || headerStyle === '') {
    if (URLCONNECTION_IDENTIFIERS.has(identifier)) return 'urlconnection';
    return OKHTTP_IDENTIFIERS.has(identifier) ? 'okhttp' : 'raw';
  }
  const normalized = String(headerStyle).toLowerCase();
  if (ALL_HEADER_STYLES.includes(normalized)) return normalized;
  throw new Error(`unknown header_style ${pyRepr(headerStyle)}; expected one of: ${ALL_HEADER_STYLES.join(', ')}`);
}

const Profiles = (() => {
  const out = {
    LATEST_CHROME: 'chrome_160',
    CHROME_160: 'chrome_160',
    CHROME_152: 'chrome_152',
    CHROME_150: 'chrome_150',
    CHROME_144: 'chrome_144',
    LATEST_FIREFOX: 'firefox_162',
    FIREFOX_162: 'firefox_162',
    FIREFOX_161: 'firefox_161',
    FIREFOX_159: 'firefox_159',
    FIREFOX_148: 'firefox_148',
    LATEST_SAFARI_MACOS: 'safari_macos_27_2',
    LATEST_SAFARI_IOS: 'safari_ios_27_2',
    SAFARI_IOS_27_2: 'safari_ios_27_2',
    SAFARI_IOS_26_7: 'safari_ios_26_7',
    SAFARI_IOS_26_0: 'safari_ios_26_0',
    LATEST_CHROME_IOS: 'chrome_ios_27_2',
    LATEST_CFNETWORK_IOS: 'cfnetwork_ios_27_2',
  };
  for (const name of ALL_IDENTIFIERS) out[name.toUpperCase()] = name;
  return Object.freeze(out);
})();

function find(value) {
  const lowered = String(value).toLowerCase();
  return ALL_IDENTIFIERS.filter((item) => item.toLowerCase().includes(lowered));
}

function validate(value) {
  if (value === null || value === undefined || value === '') return Profiles.LATEST_CHROME;
  if (ALL_IDENTIFIERS.includes(value)) return value;
  if (typeof value !== 'string') throw new TypeError(`client_identifier must be a string, not ${typeof value}`);
  const matches = getCloseMatches(value, ALL_IDENTIFIERS, 3, 0.35);
  throw new Error(`unknown client_identifier ${pyRepr(value)}; did you mean: ${matches.join(', ')}`);
}

// chrome_*_android: Chrome versions captured on Android emulators only.
function androidOnly(identifier) {
  return identifier.startsWith('chrome_') && identifier.endsWith('_android');
}

// Resolve client OS; null derives a sensible default from the identifier family.
function validateOs(value, identifier) {
  if (value === null || value === undefined || value === '') {
    if (identifier.includes('_ios') || identifier.endsWith('_ios') || identifier.includes('ipad')) return 'ios';
    if (identifier.includes('_android') || identifier.includes('conscrypt')) return 'android';
    if (identifier === 'safari_15_6_1' || identifier === 'safari_16_0' || identifier.startsWith('safari_macos')) {
      return 'macos';
    }
    return 'windows';
  }
  const normalized = String(value).toLowerCase();
  if (ALL_CLIENT_OS.includes(normalized) && normalized !== 'android' && androidOnly(identifier)) {
    throw new Error(`client_os=${pyRepr(value)} with ${pyRepr(identifier)}: its ClientHello is that of Chrome on `
      + 'Android, captured on Android only; use client_os=\'android\' or a desktop chrome_* profile');
  }
  if (ALL_CLIENT_OS.includes(normalized)) return normalized;
  throw new Error(`unknown client_os ${pyRepr(value)}; expected one of: ${ALL_CLIENT_OS.join(', ')}`);
}

// the major version (a string) after `family`; "120" when the name has none
function major_(identifier, family) {
  const rest = identifier.slice(family.length).replace(/^_+/, '');
  const parts = rest.split('_').filter(isDigits);
  return parts.length ? parts[0] : '120';
}

function androidPlatform(major) {
  // Chromium's UA reduction froze the Android version and device model at "Android 10; K"
  // in Chrome 110 (phase 6, shipped through field trials: Chrome 113 on an emulator
  // without a trial seed still sent "Android 14; sdk_gphone64_x86_64", Chrome 120 and
  // later reduce it by default). Chrome 101-109 sent the real version and model, with
  // the minor version already "0.0.0" (emulator capture of Chrome 109). Older versions:
  // a phone of their time; up to Chrome 69 the UA also had the build ID (emulator
  // captures: Chrome 69 "Build/NYC", Chrome 74 none).
  if (major >= 110) return 'Android 10; K';
  if (major >= 105) return 'Android 13; Pixel 7';
  if (major >= 101) return 'Android 12; Pixel 6';
  if (major >= 87) return 'Android 11; Pixel 5';
  if (major >= 78) return 'Android 10; Pixel 4';
  if (major >= 70) return 'Android 9; Pixel 3';
  return 'Android 9; Pixel 2 Build/PPR2.180905.005';
}

// the full version in the UA before Chromium 101 froze it at <major>.0.0.0: the builds
// of the chrome_*_android captures
const CHROME_BUILDS = Object.freeze({ 69: '69.0.3497.100', 74: '74.0.3729.185', 83: '83.0.4103.106', 91: '91.0.4472.114' });

function chromeVersion(major) {
  return Object.prototype.hasOwnProperty.call(CHROME_BUILDS, major) ? CHROME_BUILDS[major] : `${major}.0.0.0`;
}

// client_os="android" also changes the TLS layer of these profiles: Chrome 124 on
// Android offered no X25519Kyber768 key share, over TCP and QUIC (Android 15 emulator),
// and pads small hellos; the native side builds that hello as "chrome_124_android"
const ANDROID_TLS = Object.freeze({ chrome_124: 'chrome_124_android' });

// The profile name the native side builds for `identifier` on `clientOs` (_native_identifier).
function nativeIdentifier(identifier, clientOs) {
  if (clientOs !== 'android') return identifier;
  return Object.prototype.hasOwnProperty.call(ANDROID_TLS, identifier) ? ANDROID_TLS[identifier] : identifier;
}

function chromeUa(identifier, osName) {
  const major = major_(identifier, identifier.startsWith('brave') ? 'brave' : 'chrome');
  const m = parseInt(major, 10);
  if (osName === 'ios') {
    return `Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/${major}.0.0.0 Mobile/15E148 Safari/604.1`;
  }
  if (osName === 'android') {
    return `Mozilla/5.0 (Linux; ${androidPlatform(m)}) AppleWebKit/537.36 (KHTML, like Gecko) `
      + `Chrome/${chromeVersion(m)} Mobile Safari/537.36`;
  }
  if (osName === 'macos') {
    return 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) '
      + `Chrome/${chromeVersion(m)} Safari/537.36`;
  }
  return 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) '
    + `Chrome/${chromeVersion(m)} Safari/537.36`;
}

// Sec-CH-UA: Chromium's GenerateBrandVersionList (components/embedder_support/
// user_agent_utils.cc). The GREASE brand, its version and the order of the three
// brands are fixed per major version (the seed) - deterministic, nothing random.
// Checked against captures of Chromium 99-152 and Opera 89-91 (2026-11-20) and real Chrome 157:
//   91: ' Not;A Brand' v99, the browser, Chromium (Chrome 91 on an Android emulator);
//   89-90 and 92-95 are not captured and follow the 96-102 rule below;
//   <= 102: constant ' Not A;Brand' v99 first, then Chromium, then the browser
//   103: '<c>Not<c>A<c>Brand' v99; 104: the older permuted ' Not A;Brand' (as Chrome 104
//   and Opera 90 = Chromium 104 shipped); 105+: 'Not<c>A<c>Brand' with v 8/99/24.
const GREASE_CHARS = Object.freeze([' ', '(', ':', '-', '.', '/', ')', ';', '=', '?', '_']);
const GREASE_VERSIONS = Object.freeze(['8', '99', '24']);
const BRAND_ORDERS = freezeDeep([[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]]);

function pyMod(a, n) { return ((a % n) + n) % n; }

// The Sec-CH-UA header Chromium `major` sends (`brand` null: a plain Chromium build;
// omitted: "Google Chrome").
function secChUa(major, brand = 'Google Chrome', brandVersion = null) {
  const version = String(major);
  const chromium = ['Chromium', version];
  const branded = brand ? [brand, brandVersion || version] : null;
  let items;
  if (major === 91) {
    // Chrome 91 on the Android 12 emulator
    items = [[' Not;A Brand', '99'], ...(branded ? [branded] : []), chromium];
  } else if (major <= 102) {
    items = [[' Not A;Brand', '99'], chromium, ...(branded ? [branded] : [])];
  } else {
    const order = BRAND_ORDERS[pyMod(major, 6)];
    const c = (i) => GREASE_CHARS[pyMod(major + i, GREASE_CHARS.length)];
    let grease;
    if (major === 103) {
      grease = [`${c(0)}Not${c(1)}A${c(2)}Brand`, '99'];
    } else if (major === 104) {
      const old = [' ', ' ', ';'];
      grease = [`${old[order[0]]}Not${old[order[1]]}A${old[order[2]]}Brand`, '99'];
    } else {
      grease = [`Not${c(0)}A${c(1)}Brand`, GREASE_VERSIONS[pyMod(major, 3)]];
    }
    items = branded ? [grease, chromium, branded] : [grease, chromium];
    const placed = new Array(items.length).fill(null);
    if (branded) {
      items.forEach((item, idx) => { placed[order[idx]] = item; });
    } else {
      placed[pyMod(major, 2)] = grease;
      placed[pyMod(major + 1, 2)] = chromium;
    }
    items = placed;
  }
  return items.map(([name, ver]) => `"${name}";v="${ver}"`).join(', ');
}

function chromiumAccept(major) {
  // signed-exchange q=0.9 until Chromium 109, image/jxl from Chromium 155 (captures:
  // 154 without, 155, 156 and 160 with). Older (Android emulator captures): Chrome 69
  // without signed-exchange, 74 with it and no q, 83 with q=0.9 and no image/avif, 91 with it
  if (major < 73) return 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8';
  if (major < 79) {
    return 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,'
      + 'application/signed-exchange;v=b3';
  }
  const q = major >= 110 ? '0.7' : '0.9';
  const jxl = major >= 155 ? 'image/jxl,' : '';
  const avif = major >= 85 ? 'image/avif,' : '';
  return `text/html,application/xhtml+xml,application/xml;q=0.9,${jxl}${avif}image/webp,image/apng,*/*;q=0.8,`
    + `application/signed-exchange;v=b3;q=${q}`;
}

function chromiumEncoding(major) {
  // zstd from Chrome 123 (captures: 120 without, 124 with)
  return major >= 123 ? 'gzip, deflate, br, zstd' : 'gzip, deflate, br';
}

function chromeHeaders(identifier, osName) {
  const major = major_(identifier, identifier.startsWith('brave') ? 'brave' : 'chrome');
  const m = parseInt(major, 10);
  const brand = secChUa(m);
  const platforms = { windows: '"Windows"', android: '"Android"', macos: '"macOS"' };
  const headers = {
    // HTTP/1.1 only (the HTTP/2 and HTTP/3 transports leave it out): Chrome sends it
    // right after Host
    'connection': 'keep-alive',
    'sec-ch-ua': brand,
    'sec-ch-ua-mobile': osName === 'android' ? '?1' : '?0',
    'sec-ch-ua-platform': Object.prototype.hasOwnProperty.call(platforms, osName) ? platforms[osName] : '"Windows"',
    'upgrade-insecure-requests': '1',
    'user-agent': chromeUa(identifier, osName),
    'accept': chromiumAccept(m),
    'sec-fetch-site': 'none',
    'sec-fetch-mode': 'navigate',
    'sec-fetch-user': '?1',
    'sec-fetch-dest': 'document',
    'accept-encoding': chromiumEncoding(m),
    'accept-language': 'en-US,en;q=0.9',
  };
  if (osName === 'ios') {
    // Chrome on iOS is WebKit-based: no client hints, CriOS UA, WebKit's Fetch
    // Metadata and order (iPhone captures of CriOS 159; chrome_ios_* also match
    // its TLS, HTTP/2 and HTTP/3); "connection" goes out over HTTP/1.1 only
    return {
      'sec-fetch-dest': 'document',
      'user-agent': chromeUa(identifier, osName),
      'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'sec-fetch-site': 'none',
      'sec-fetch-mode': 'navigate',
      'accept-language': 'en-US,en;q=0.9',
      'priority': 'u=0, i',
      'accept-encoding': 'gzip, deflate, br',
      'connection': 'keep-alive',
    };
  }
  // before Chrome 89 no client hints, before 93 no sec-ch-ua-platform, before 76 no Fetch
  // Metadata, before 80 no sec-fetch-dest (emulator captures of Chrome 69, 74, 83, 91)
  const drop = [
    ...(m < 89 ? ['sec-ch-ua', 'sec-ch-ua-mobile'] : []),
    ...(m < 93 ? ['sec-ch-ua-platform'] : []),
    ...(m < 76 ? ['sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-user'] : []),
    ...(m < 80 ? ['sec-fetch-dest'] : []),
  ];
  for (const name of drop) delete headers[name];
  // Android keeps upgrade-insecure-requests and, for a typed navigation, sec-fetch-user
  // (real Chrome 99 and 131 on phones, curl-impersonate signatures; the emulator captures
  // of Chrome 109-133 have upgrade-insecure-requests in the same place, their intent
  // navigations are cross-site and without a user gesture, so no sec-fetch-user)
  return headers;
}

function braveHeaders(identifier, osName) {
  const headers = chromeHeaders(identifier, osName);
  const major = major_(identifier, 'brave');
  if ('sec-ch-ua' in headers) headers['sec-ch-ua'] = secChUa(parseInt(major, 10), 'Brave');
  // Brave turns signed exchanges off and sends Global Privacy Control after Accept
  // (Brave 1.101.67 = Chromium 159; both Brave defaults since 2021). Its Accept-Language
  // carries a q for the second language drawn per site and session (0.5 and 0.9 in
  // the same build); Chrome's 0.9 is one of them.
  const out = {};
  for (const [name, value] of Object.entries(headers)) {
    if (name === 'accept') {
      out[name] = value.replace(/,application\/signed-exchange;v=b3(;q=0\.\d)?/g, '');
      out['sec-gpc'] = '1';
    } else {
      out[name] = value;
    }
  }
  return out;
}

// Opera: (Chromium version, Opera version, Sec-CH-UA) of the release builds (captures,
// 2026-11-20; Opera 142: 2026-12-19). Opera seeds the brand list with its own major
// version; the User-Agent has the versions of the capture (Opera 89 and 90 the full ones,
// Opera 91 Chromium's reduced to <major>.0.0.0, Opera 142 both reduced). A version missing
// here falls back to an approximation (Chromium's list seeded with the Chromium major,
// Opera 142 = Chromium 159); scripts/browser_update.py writes the entry of a captured release.
const OPERA_BUILDS = freezeDeep({
  89: ['103.0.5060.134', '89.0.4447.83', '"Opera";v="89", "Chromium";v="103", "_Not:A-Brand";v="24"'],
  90: ['104.0.5112.102', '90.0.4480.84', '" Not A;Brand";v="99", "Chromium";v="104", "Opera";v="90"'],
  91: ['105.0.0.0', '91.0.4516.77', '"Not-A.Brand";v="99", "Opera";v="91", "Chromium";v="105"'],
  142: ['159.0.0.0', '142.0.0.0', '"Opera";v="142", "Not/A)Brand";v="8", "Chromium";v="159"'],
});

function operaChromium(major) {
  const m = parseInt(major, 10);
  return `${m + (m >= 142 ? 17 : 14)}.0.0.0`;
}

function operaBuild(major) {
  if (Object.prototype.hasOwnProperty.call(OPERA_BUILDS, major)) return OPERA_BUILDS[major];
  return [operaChromium(major), `${major}.0.0.0`, null];
}

function operaHeaders(identifier, osName) {
  const major = major_(identifier, 'opera');
  const [chromium, opera, brands] = operaBuild(major);
  const chromiumMajorStr = chromium.split('.')[0];
  const cm = parseInt(chromiumMajorStr, 10);
  const headers = chromeHeaders(`chrome_${chromiumMajorStr}`, osName);
  if ('sec-ch-ua' in headers) headers['sec-ch-ua'] = brands || secChUa(cm, 'Opera', major);
  const ua = chromeUa(`chrome_${chromiumMajorStr}`, osName)
    .split(`Chrome/${chromeVersion(cm)}`).join(`Chrome/${chromium}`);
  headers['user-agent'] = ua + ` OPR/${opera}`;
  return headers;
}

function firefoxUa(identifier, osName) {
  const version = major_(identifier, 'firefox');
  const v = parseInt(version, 10);
  // Firefox 110-119 froze the rv: token at 109.0 (captures of 110 and 117)
  const rv = v >= 110 && v <= 119 ? '109.0' : `${version}.0`;
  if (osName === 'android') return `Mozilla/5.0 (Android 10; Mobile; rv:${rv}) Gecko/${version}.0 Firefox/${version}.0`;
  if (osName === 'ios') {
    return `Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/${version}.0 Mobile/15E148 Safari/605.1.15`;
  }
  if (osName === 'macos') return `Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:${rv}) Gecko/20100101 Firefox/${version}.0`;
  return `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:${rv}) Gecko/20100101 Firefox/${version}.0`;
}

function firefoxHeaders(identifier, osName) {
  // captures of Firefox 102-161 over HTTP/1.1 and HTTP/2 (2026-11-20, 2026-12-03); "te: trailers"
  // goes out over HTTP/2 only (the session adds it there, see FIREFOX_H2_EXTRA)
  const version = parseInt(major_(identifier, 'firefox'), 10);
  let accept;
  if (version >= 132) {
    accept = 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8';
  } else if (version >= 128) {
    accept = 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/png,image/svg+xml,*/*;q=0.8';
  } else {
    accept = 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8';
  }
  const headers = {
    'user-agent': firefoxUa(identifier, osName),
    'accept': accept,
    'accept-language': version >= 147 ? 'en-US,en;q=0.9' : 'en-US,en;q=0.5',
    'accept-encoding': version >= 128 ? 'gzip, deflate, br, zstd' : 'gzip, deflate, br',
    'connection': 'keep-alive', // HTTP/1.1 only
    'upgrade-insecure-requests': '1',
    'sec-fetch-dest': 'document',
    'sec-fetch-mode': 'navigate',
    'sec-fetch-site': 'none',
    'sec-fetch-user': '?1',
  };
  if (version >= 128) headers.priority = 'u=0, i';
  return headers;
}

// Safari on iOS 26 and later: the UA freezes the OS version ("iPhone OS 18_6" on 26.0,
// "18_7" from 26.0.1 on), and Safari has its own version: iOS 26.7.x, the security
// branch after iOS 27, ships Safari 26.6.x, iOS 27.2.1 ships Safari 27.2. Captured on an
// iPhone (26.6.1, 26.7.3, 27.2.1); the 26.0 UA from real traffic (top-user-agents).
const SAFARI_IOS_UA = freezeDeep({
  safari_ios_16_7: ['16_7_16', '16.6.2'], // iPhone 8: before iOS 26 the UA has the OS version; 16.7.8 had 16.6
  safari_ios_26_0: ['18_6', '26.0'],
  safari_ios_26_7: ['18_7', '26.6.3'],
  safari_ios_27_2: ['18_7', '27.2'],
});

// [uaToken, pretty] e.g. ['18_5', '18.5']; desktop safaris map to their own. For iOS 26
// and later uaToken is the frozen OS version and pretty Safari's own.
function safariVersion(identifier) {
  if (Object.prototype.hasOwnProperty.call(SAFARI_IOS_UA, identifier)) return SAFARI_IOS_UA[identifier];
  if (identifier.startsWith('safari_macos_')) {
    const digits = identifier.split('safari_macos_').join('').split('_').filter(isDigits);
    if (digits.length) return [digits.slice(0, 2).join('_'), digits.slice(0, 2).join('.')];
    return ['17_5', '17.5'];
  }
  const known = {
    safari_15_6_1: ['15_6_1', '15.6.1'], safari_16_0: ['16_0', '16.0'], safari_ipad_15_6: ['15_6', '15.6'],
  };
  if (Object.prototype.hasOwnProperty.call(known, identifier)) return known[identifier];
  const digits = identifier.split('_').filter(isDigits);
  if (digits.length >= 2) return [digits.slice(0, 2).join('_'), digits.slice(0, 2).join('.')];
  return ['17_5', '17.5'];
}

function safariUa(identifier, osName) {
  const [token, pretty] = safariVersion(identifier);
  let uaToken = token;
  if (osName === 'ios' || identifier.includes('_ios') || identifier.includes('ipad')) {
    const device = identifier.includes('ipad') ? 'iPad' : 'iPhone';
    const release = safariRelease(identifier);
    if (!Object.prototype.hasOwnProperty.call(SAFARI_IOS_UA, identifier) && cmpRelease(release, [26, 0]) >= 0) {
      // Safari 26 and later on iOS: the frozen OS version, as in SAFARI_IOS_UA
      uaToken = cmpRelease(release, [26, 0]) === 0 ? '18_6' : '18_7';
    }
    return `Mozilla/5.0 (${device}; CPU ${device === 'iPad' ? 'iPad' : 'iPhone'} OS ${uaToken} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/${pretty} Mobile/15E148 Safari/604.1`;
  }
  if (osName === 'windows') {
    return `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/${pretty} Safari/605.1.15`;
  }
  return `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/${pretty} Safari/605.1.15`;
}

function safariMajor(identifier) {
  return safariRelease(identifier)[0];
}

// [major, minor] of the Safari a profile is, e.g. [26, 6]; Chrome on iOS: its WebKit's.
function safariRelease(identifier) {
  const target = Object.prototype.hasOwnProperty.call(CHROME_IOS_SAFARI, identifier) ? CHROME_IOS_SAFARI[identifier] : identifier;
  const pretty = safariVersion(target)[1];
  const parts = pretty.split('.').slice(0, 2).map((p) => parseInt(p, 10));
  return [parts[0], parts.length > 1 ? parts[1] : 0];
}

// Safari 18 and later send Fetch Metadata and "priority" (over HTTP/1.1 too: the iOS
// Simulator and macOS captures of Safari 18.5 to 27.2).
const SAFARI_FETCH_METADATA = new FrozenSet([
  'safari_ios_18_0', 'safari_ios_18_5', 'safari_ios_26_0', 'safari_ios_26_7', 'safari_ios_27_2',
  'safari_macos_18_0', 'safari_macos_26_0', 'safari_macos_26_6', 'safari_macos_27_2',
  'safari_macos_26_6_on_15', 'chrome_ios_26_7', 'chrome_ios_27_2']);

// zstd in Accept-Encoding: the system decides, from iOS 26.4 (the iOS Simulator: 26.0.1
// to 26.2 send "gzip, deflate, br", 26.4 and 26.5 add zstd) and macOS 26 (Safari 26.6
// goes without on macOS 15.7.9, with it on macOS 26.6.1). A profile's Safari version
// stands for the system it ships with (safari_macos_18_0: macOS 15), so the profile's
// Safari release is compared, except for the profiles of a newer Safari on an older
// system in SAFARI_ON_OLDER_SYSTEM.
const SAFARI_ZSTD = Object.freeze([26, 4]);

// Safari 26.6 on macOS 15.7.9 (GitHub's macos-15-intel runner): macOS 15's network stack
// (the TLS, HTTP/2 and HTTP/3 of safari_macos_18_0) and no zstd, under Safari 26.6's UA.
const SAFARI_ON_OLDER_SYSTEM = new FrozenSet(['safari_macos_26_6_on_15']);

// Safari 16.4 to 17 sends Fetch Metadata, but no "priority" over HTTP/2 (iPhone 8
// capture of Safari 16.6, iOS 16.7.8; Safari 17.0 in the iOS 17.0 Simulator).
const SAFARI_16_FETCH_METADATA = new FrozenSet(['safari_ios_16_7', 'safari_ios_17_0']);

function safariHeaders(identifier, osName) {
  const accept = 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8';
  if (SAFARI_16_FETCH_METADATA.has(identifier)) {
    // a navigation typed into the address bar, in the captured order
    return {
      'accept': accept,
      'sec-fetch-site': 'none',
      'accept-encoding': 'gzip, deflate, br',
      'sec-fetch-mode': 'navigate',
      'user-agent': safariUa(identifier, osName),
      'accept-language': 'en-US,en;q=0.9',
      'sec-fetch-dest': 'document',
      'connection': 'keep-alive',
    };
  }
  if (!SAFARI_FETCH_METADATA.has(identifier)) {
    return {
      'user-agent': safariUa(identifier, osName),
      'accept': accept,
      'accept-language': 'en-US,en;q=0.9',
      'accept-encoding': 'gzip, deflate, br',
      'connection': 'keep-alive',
    };
  }
  // a navigation typed into the address bar; WebKit's order (iPhone captures of
  // iOS 26.6.1-27.2.1 over HTTP/2 and HTTP/3; the iOS Simulator and macOS captures
  // the same over HTTP/1.1, see SAFARI_HEADER_ORDER); "connection" goes out over
  // HTTP/1.1 only
  const ua = identifier.startsWith('chrome_ios_') ? chromeIosUa(identifier) : safariUa(identifier, osName);
  const zstd = cmpRelease(safariRelease(identifier), SAFARI_ZSTD) >= 0 && !SAFARI_ON_OLDER_SYSTEM.has(identifier);
  return {
    'sec-fetch-dest': 'document',
    'user-agent': ua,
    'accept': accept,
    'sec-fetch-site': 'none',
    'sec-fetch-mode': 'navigate',
    'accept-language': 'en-US,en;q=0.9',
    'priority': 'u=0, i',
    'accept-encoding': zstd ? 'gzip, deflate, br, zstd' : 'gzip, deflate, br',
    'connection': 'keep-alive',
  };
}

// Chrome on iOS loads pages with WebKit over the system network stack: Safari's TLS,
// HTTP/2, HTTP/3 and headers of the same iOS version. Its UA carries the real iOS
// version and the CriOS build (iPhone captures, Chrome 159 on iOS 26.6.1-27.2.1).
const CRIOS_VERSION = '159.0.8154.57';
const CHROME_IOS_SAFARI = Object.freeze({ chrome_ios_26_7: 'safari_ios_26_7', chrome_ios_27_2: 'safari_ios_27_2' });
const CHROME_IOS_OS = Object.freeze({ chrome_ios_26_7: '26_7_3', chrome_ios_27_2: '27_2_1' });

function chromeIosUa(identifier) {
  if (!Object.prototype.hasOwnProperty.call(CHROME_IOS_OS, identifier)) throw new Error(`KeyError: ${pyRepr(identifier)}`);
  return `Mozilla/5.0 (iPhone; CPU iPhone OS ${CHROME_IOS_OS[identifier]} like Mac OS X) AppleWebKit/605.1.15 `
    + `(KHTML, like Gecko) CriOS/${CRIOS_VERSION} Mobile/15E148 Safari/604.1`;
}

// URLSession (CFNetwork) in an iOS app: Safari's TLS, its own HTTP/2 preface and
// headers. The UA is "<app>/<build> CFNetwork/<version> Darwin/<kernel>"; set your
// app's name. Versions from iPhone captures (iOS 26.7.3, 27.2.1).
const CFNETWORK_IOS = freezeDeep({
  cfnetwork_ios_16_7: ['1410.1', '22.6.0'],
  cfnetwork_ios_26_7: ['3860.700.2', '25.6.0'],
  cfnetwork_ios_27_2: ['3896.200.61', '27.2.0'],
});

function cfnetworkHeaders(identifier) {
  if (!Object.prototype.hasOwnProperty.call(CFNETWORK_IOS, identifier)) throw new Error(`KeyError: ${pyRepr(identifier)}`);
  const [cfnetwork, darwin] = CFNETWORK_IOS[identifier];
  return {
    'accept': '*/*',
    'user-agent': `App/1 CFNetwork/${cfnetwork} Darwin/${darwin}`,
    'accept-language': 'en-US,en;q=0.9',
    'accept-encoding': 'gzip, deflate, br',
  };
}

function okhttpHeaders() {
  return { 'user-agent': 'okhttp/4.12.0', 'accept': '*/*', 'accept-encoding': 'gzip' };
}

function iosWebviewUa() {
  return 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148';
}

function appHeaders(identifier, osName) {
  if (osName === 'ios') {
    return {
      'user-agent': iosWebviewUa(), 'accept': '*/*', 'accept-encoding': 'gzip, deflate, br',
      'accept-language': 'en-US,en;q=0.9',
    };
  }
  return { 'user-agent': 'okhttp/4.12.0', 'accept': '*/*', 'accept-encoding': 'gzip' };
}

// Edge = Chromium TLS/headers + Edg/ UA suffix; sec-ch-ua brand replaced.
function edgeHeaders(identifier, osName) {
  // edge_latest is Chromium 131 on the wire (native profile)
  const edgeMajor = identifier === 'edge_latest' ? 131 : parseInt(major_(identifier, 'edge'), 10);
  const headers = chromeHeaders(`chrome_${Math.max(edgeMajor, 120)}`, osName);
  // Edge leaves JPEG XL out (Edge 159.0.4402.55)
  headers.accept = chromiumAccept(edgeMajor).split('image/jxl,').join('');
  headers['accept-encoding'] = chromiumEncoding(edgeMajor);
  if ('sec-ch-ua' in headers) headers['sec-ch-ua'] = secChUa(edgeMajor, 'Microsoft Edge');
  let ua = headers['user-agent'];
  // replace Chrome/<v> brand in UA with Edge triplet
  if (ua.includes(' Chrome/')) ua = ua.replace(/Chrome\/\d+\.0\.0\.0/g, `Chrome/${edgeMajor}.0.0.0`);
  headers['user-agent'] = ua + ` Edg/${edgeMajor}.0.0.0`;
  return headers;
}

// Tor Browser 14+ = Firefox ESR 128 TLS stack; standard Tor UA style.
function torHeaders(identifier, osName) {
  const headers = firefoxHeaders('firefox_128', osName);
  let ua = 'Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0';
  if (osName === 'macos') ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Firefox/128.0';
  headers['user-agent'] = ua;
  return headers;
}

function wireName(name) {
  // Chromium sends its client hints in lowercase; everything else is Canonical-Case
  // (Brave's Global Privacy Control as Sec-GPC)
  if (name.startsWith('sec-ch-')) return name;
  if (name === 'sec-gpc') return 'Sec-GPC';
  return name.split('-').map((part) => part.slice(0, 1).toUpperCase() + part.slice(1)).join('-');
}

const BROWSER_PREFIXES = Object.freeze(['chrome_', 'brave_', 'opera_', 'edge_', 'firefox_', 'tor_', 'cloudscraper']);
// WebKit and CFNetwork write Canonical-Case names over HTTP/1.1 (the iOS Simulator and
// macOS captures of Safari 18.5-27.2; URLSession, not captured over HTTP/1.1, takes
// the names Apple's API spells so)
const APPLE_PREFIXES = Object.freeze(['safari_', 'cfnetwork_', 'mms_']);

// Firefox sends "te: trailers" last, over HTTP/2 only (captures of Firefox 102-148);
// Tor Browser's baseline goes without it.
const FIREFOX_H2_EXTRA = freezeDeep([['te', 'trailers']]);

// Where Firefox puts each header of a request: the slots of the headers a page or the
// network stack adds (Content-Type, Content-Length, Origin, Alt-Used, Referer, Cookie)
// between the profile's defaults. Measured with stock Firefox 102-161 over HTTP/1.1 and
// HTTP/2 (a navigation with Referer and cookies, a form POST, an Alt-Svc mapping);
// HTTP/2 drops host and connection and splits the cookie into one field per pair.
// Headers not listed follow, in the order they were set.
const FIREFOX_HEADER_ORDER = Object.freeze([
  'host', 'user-agent', 'accept', 'accept-language', 'accept-encoding', 'content-type', 'content-length',
  'origin', 'alt-used', 'connection', 'referer', 'cookie', 'upgrade-insecure-requests', 'sec-fetch-dest',
  'sec-fetch-mode', 'sec-fetch-site', 'sec-fetch-user', 'priority', 'te']);

// Where Safari 18+ (and Chrome on iOS, which loads pages with WebKit) puts each
// header of a navigation: iPhone captures of iOS 26.6.1-27.2.1 over HTTP/2 and
// HTTP/3, the iOS Simulator (18.5-26.5) and macOS (Safari 26.6, 27.2) over HTTP/1.1
// too, where Host comes first and Connection last. Headers not listed follow, in the
// order they were set.
const SAFARI_HEADER_ORDER = Object.freeze([
  'sec-fetch-dest', 'user-agent', 'accept', 'referer', 'sec-fetch-site', 'sec-fetch-mode',
  'accept-language', 'priority', 'accept-encoding', 'cookie', 'connection']);

// A reload (Cache-Control: max-age=0) orders the headers otherwise: Safari 18.5-26.5 in
// the iOS Simulator over HTTP/1.1, HTTP/2 and HTTP/3. Safari 18.0 in the iOS 18.0
// Simulator and Safari 26.6 and 27.2 on macOS 15 and 26 put Sec-Fetch-Site first.
const SAFARI_RELOAD_HEADER_ORDER = Object.freeze([
  'accept', 'sec-fetch-site', 'sec-fetch-mode', 'user-agent', 'referer', 'sec-fetch-dest', 'cache-control',
  'accept-language', 'priority', 'accept-encoding', 'cookie', 'connection']);
const SAFARI_MACOS_RELOAD_HEADER_ORDER = Object.freeze([
  'sec-fetch-site', 'accept', 'sec-fetch-mode', 'user-agent', 'referer', 'sec-fetch-dest', 'cache-control',
  'accept-language', 'priority', 'accept-encoding', 'cookie', 'connection']);
const SAFARI_RELOAD_SITE_FIRST = new FrozenSet(['safari_ios_18_0']);

// The "priority" Safari 18+ gives a request by its destination (Sec-Fetch-Dest), the
// same over HTTP/1.1, HTTP/2 and HTTP/3: Safari 18.0-27.2 in the iOS Simulator, on
// iPhones (26.6.1-27.2.1) and on macOS 15 and 26. A favicon goes out at "u=3, i"
// (Sec-Fetch-Dest: image); other destinations are not recorded and keep "u=0, i".
const SAFARI_PRIORITY_BY_DEST = Object.freeze({
  document: 'u=0, i', style: 'u=1, i', script: 'u=1, i', empty: 'u=3, i', image: 'u=5, i',
});

// Python's str.strip() whitespace
const PY_SPACE = '[\\t\\n\\x0b\\x0c\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]';
const PY_STRIP = new RegExp(`^${PY_SPACE}+|${PY_SPACE}+$`, 'g');

function pyStrip(s) {
  return s.replace(PY_STRIP, '');
}

// The "priority" of a Safari 16+ or Chrome on iOS request with these headers, by its
// Sec-Fetch-Dest (SAFARI_PRIORITY_BY_DEST); null for other profiles and destinations.
// Safari 16 and 17 send it over HTTP/3 only (iPhone 8, iOS 16.7.8; the iOS 17.0
// Simulator). `headers`: Headers, Map, plain object or [name, value] pairs.
function webkitPriority(identifier, osName, headers) {
  if (!SAFARI_FETCH_METADATA.has(identifier) && !SAFARI_16.has(identifier)
    && !(osName === 'ios' && identifier.startsWith('chrome_'))) {
    return null;
  }
  let dest = null;
  for (const [k, v] of headerItems(headers)) {
    if (String(k).toLowerCase() === 'sec-fetch-dest') {
      dest = v;
      break;
    }
  }
  if (typeof dest !== 'string') return null;
  const key = pyStrip(dest).toLowerCase();
  return Object.prototype.hasOwnProperty.call(SAFARI_PRIORITY_BY_DEST, key) ? SAFARI_PRIORITY_BY_DEST[key] : null;
}

// Apple's network stack before iOS 18 takes the header order from a hash table: it
// depends on the set of headers (a Referer reorders the rest). The orders of Safari
// 16.6 over HTTP/2 (iPhone 8 capture, iOS 16.7.8), which Safari 17.0 sends too (the
// iOS 17.0 Simulator): a navigation typed into the address bar, a request with a
// Referer, a fetch() POST; and of Safari 17.0 with cookies: a request with a Referer,
// a POST, a reload. A request takes the order with exactly its headers, else the
// shortest one that has them all (an order not recorded: their order in it); over
// HTTP/3 the profile's fingerprint does the same with the HTTP/3 orders, which have
// "priority".
const SAFARI_16_HEADER_ORDERS = freezeDeep([
  ['accept', 'sec-fetch-site', 'accept-encoding', 'sec-fetch-mode', 'user-agent', 'accept-language',
    'sec-fetch-dest'],
  ['accept', 'sec-fetch-site', 'sec-fetch-dest', 'accept-language', 'sec-fetch-mode', 'user-agent', 'referer',
    'accept-encoding'],
  ['content-type', 'accept', 'sec-fetch-site', 'accept-language', 'accept-encoding', 'sec-fetch-mode', 'origin',
    'user-agent', 'referer', 'content-length', 'sec-fetch-dest'],
  ['accept', 'sec-fetch-site', 'cookie', 'sec-fetch-dest', 'accept-language', 'sec-fetch-mode', 'user-agent',
    'referer', 'accept-encoding'],
  ['content-type', 'accept', 'sec-fetch-site', 'accept-language', 'accept-encoding', 'sec-fetch-mode', 'origin',
    'user-agent', 'referer', 'content-length', 'sec-fetch-dest', 'cookie'],
  ['accept', 'sec-fetch-site', 'accept-language', 'accept-encoding', 'sec-fetch-mode', 'cache-control',
    'user-agent', 'referer', 'cookie', 'sec-fetch-dest'],
]);

// Over HTTP/1.1 the set takes in Host and Connection, and the orders change: Safari
// 17.0 in the iOS 17.0 Simulator (with cookies): a request with a Referer, a POST, a
// reload. Safari 16.6 is not recorded over HTTP/1.1; its HTTP/2 orders are 17.0's.
const SAFARI_16_H1_HEADER_ORDERS = freezeDeep([
  ['host', 'sec-fetch-site', 'accept-encoding', 'cookie', 'connection', 'sec-fetch-mode', 'accept', 'user-agent',
    'referer', 'sec-fetch-dest', 'accept-language'],
  ['host', 'accept', 'sec-fetch-site', 'accept-language', 'accept-encoding', 'sec-fetch-mode', 'content-type',
    'origin', 'user-agent', 'referer', 'content-length', 'connection', 'sec-fetch-dest', 'cookie'],
  ['host', 'sec-fetch-site', 'accept-language', 'accept-encoding', 'sec-fetch-mode', 'cache-control', 'accept',
    'user-agent', 'connection', 'referer', 'cookie', 'sec-fetch-dest'],
]);
const SAFARI_16 = new FrozenSet(['safari_ios_16_7', 'safari_ios_17_0', 'safari_ios_16_0']);

// Whether the profile's header order depends on the set of headers (Safari 16 and 17,
// SAFARI_16_HEADER_ORDERS), a Cookie from the jar included.
function ordersByHeaderSet(identifier) {
  return SAFARI_16.has(identifier);
}

// URLSession (CFNetwork) on iOS 16.7.8 over HTTP/2 (Shortcuts).
const CFNETWORK_16_HEADER_ORDER = Object.freeze(['user-agent', 'accept', 'accept-language', 'accept-encoding']);

// The order with exactly these (known) header names, else the shortest that has them
// all, as their order in it; null if no order has them all.
function pickHeaderOrder(orders, names) {
  const known = new Set();
  for (const o of orders) for (const n of o) known.add(n);
  const have = new Set();
  for (const n of namesOf(names)) {
    const lowered = String(n).toLowerCase();
    if (known.has(lowered)) have.add(lowered);
  }
  let best = null;
  for (const order of orders) {
    const inOrder = new Set(order);
    let all = true;
    for (const n of have) {
      if (!inOrder.has(n)) {
        all = false;
        break;
      }
    }
    if (!all) continue;
    if (order.length === have.size) return order;
    if (best === null || order.length < best.length) best = order;
  }
  return best === null ? null : best.filter((n) => have.has(n));
}

// URLSession (CFNetwork) over HTTP/2; over HTTP/3 "priority" moves right after
// "accept" (the profile's HTTP/3 fingerprint does that).
const CFNETWORK_HEADER_ORDER = Object.freeze(['accept', 'user-agent', 'priority', 'accept-language', 'accept-encoding']);

// Safari's fetch() with a body (iPhone captures of POST from Safari and Chrome on iOS
// 26.6.1-27.2.1): another order than a navigation, content-length after sec-fetch-dest.
const SAFARI_BODY_HEADER_ORDER = Object.freeze([
  'accept', 'content-type', 'sec-fetch-site', 'origin', 'sec-fetch-mode', 'user-agent', 'referer',
  'sec-fetch-dest', 'content-length', 'accept-language', 'priority', 'accept-encoding', 'cookie', 'connection']);

// Safari on macOS puts Origin before Sec-Fetch-Site (Safari 26.6 on macOS 15.7.9 and
// 26.6.1, 27.2 on macOS 26.7.2; HTTP/1.1, HTTP/2 and HTTP/3); its navigation order is iOS's.
const SAFARI_MACOS_BODY_HEADER_ORDER = Object.freeze([
  'accept', 'content-type', 'origin', 'sec-fetch-site', 'sec-fetch-mode', 'user-agent', 'referer',
  'sec-fetch-dest', 'content-length', 'accept-language', 'priority', 'accept-encoding', 'cookie', 'connection']);

// Where Chromium puts the headers a request adds between its default headers (the
// rest keep their order). Measured on form POSTs and navigations with a Referer and
// cookies: Chrome 69-113 on Android emulators, Chrome for Testing 120-152 and Chrome
// 158 on Windows (2026-12-10), over HTTP/1.1 and HTTP/2. Content-Length and the
// Cache-Control of a form POST follow Host and Connection; Referer goes before
// Accept-Encoding; Cookie goes last (then HTTP/2's priority). Origin and Content-Type
// moved twice: before Chrome 83 Origin went before Upgrade-Insecure-Requests and
// Content-Type before User-Agent; Chrome 83-128 sent both before User-Agent; Chrome
// 129-147 before Upgrade-Insecure-Requests; Chrome 148 and later Content-Type before
// User-Agent and Origin after it.
const CHROMIUM_SLOTTED = Object.freeze([
  'host', 'connection', 'content-length', 'cache-control', 'origin', 'content-type', 'referer', 'cookie']);

// The Chromium major version of a Chromium-family profile (Chrome, Brave, Edge, Opera),
// null for other profiles and for Chrome on iOS (WebKit).
function chromiumMajor(identifier) {
  if (identifier.startsWith('chrome_ios_')) return null;
  if (startsWithAny(identifier, ['chrome_', 'brave_'])) {
    return parseInt(major_(identifier, identifier.split('_')[0]), 10);
  }
  if (identifier.startsWith('edge_')) {
    return identifier === 'edge_latest' ? 131 : parseInt(major_(identifier, 'edge'), 10);
  }
  if (identifier.startsWith('opera_')) {
    return parseInt(operaBuild(major_(identifier, 'opera'))[0].split('.')[0], 10);
  }
  return null;
}

// The wire order of a Chromium request with the headers `names` (in the order they
// were set): see CHROMIUM_SLOTTED.
function chromiumHeaderOrder(major, names) {
  const out = namesOf(names).map((n) => String(n).toLowerCase()).filter((n) => !CHROMIUM_SLOTTED.includes(n));

  const put = (added, anchor, after = false, fallback = null) => {
    for (const a of [anchor, fallback]) {
      if (a !== null && out.includes(a)) {
        const i = out.indexOf(a) + (after ? 1 : 0);
        out.splice(i, 0, ...added);
        return;
      }
    }
    out.push(...added);
  };

  if (major < 83) {
    put(['origin'], 'upgrade-insecure-requests', false, 'user-agent');
    put(['content-type'], 'user-agent');
  } else if (major < 129) {
    put(['origin', 'content-type'], 'user-agent');
  } else if (major < 148) {
    put(['origin', 'content-type'], 'upgrade-insecure-requests', false, 'user-agent');
  } else {
    put(['content-type'], 'user-agent');
    put(['origin'], 'user-agent', true);
  }
  put(['referer'], 'accept-encoding');
  return ['host', 'connection', 'content-length', 'cache-control', ...out, 'cookie'];
}

// The browser's own header order of a profile (its default headers and the ones pages
// and the network stack add), null where the order the headers were set is kept.
// Safari orders a request with a method other than GET and HEAD like its fetch() POST.
// A chrome_* profile with osName="ios" is Chrome on iOS: WebKit, so Safari's order.
// Chromium profiles place the headers a request adds (names: those of the request),
// see CHROMIUM_SLOTTED.
// Safari 16 and 17 (safari_ios_16_7, safari_ios_17_0, and safari_ios_16_0 by inference)
// order by the set of headers: names (those of the request) picks the order, see
// SAFARI_16_HEADER_ORDERS. Returns a (frozen for constants) array or null.
function headerSlots(identifier, method = 'GET', osName = null, names = null, dest = null) {
  const m = String(method).toUpperCase();
  if (startsWithAny(identifier, ['firefox_', 'tor_'])) return FIREFOX_HEADER_ORDER;
  if (SAFARI_16.has(identifier)) {
    const have = (names !== null && names !== undefined ? namesOf(names) : Object.keys(safariHeaders(identifier, osName || 'ios')))
      .map((n) => String(n).toLowerCase());
    if (m !== 'GET' && m !== 'HEAD') have.push('content-length');
    return pickHeaderOrder(SAFARI_16_HEADER_ORDERS, have);
  }
  if (identifier === 'cfnetwork_ios_16_7') return CFNETWORK_16_HEADER_ORDER;
  if (SAFARI_FETCH_METADATA.has(identifier) || (osName === 'ios' && identifier.startsWith('chrome_'))) {
    const macos = identifier.startsWith('safari_') && validateOs(osName, identifier) === 'macos';
    if (m === 'GET' || m === 'HEAD') {
      // a reload: a page (dest: its Sec-Fetch-Dest) with Cache-Control; only page
      // reloads (max-age=0) were recorded
      if (names !== null && names !== undefined
        && namesOf(names).some((n) => String(n).toLowerCase() === 'cache-control')
        && (dest === null || dest === undefined || pyStrip(String(dest)).toLowerCase() === 'document')) {
        const siteFirst = macos || SAFARI_RELOAD_SITE_FIRST.has(identifier);
        return siteFirst ? SAFARI_MACOS_RELOAD_HEADER_ORDER : SAFARI_RELOAD_HEADER_ORDER;
      }
      return SAFARI_HEADER_ORDER;
    }
    return macos ? SAFARI_MACOS_BODY_HEADER_ORDER : SAFARI_BODY_HEADER_ORDER;
  }
  if (identifier.startsWith('cfnetwork_')) return CFNETWORK_HEADER_ORDER;
  const major = chromiumMajor(identifier);
  if (major !== null && names !== null && names !== undefined) return chromiumHeaderOrder(major, namesOf(names));
  return null;
}

// The header order over HTTP/1.1 (with "host" and "connection") of a profile whose
// order there is not its headerSlots() one with Host first: Safari 16 and 17, see
// SAFARI_16_H1_HEADER_ORDERS. null for the other profiles.
function h1HeaderSlots(identifier, method = 'GET', osName = null, names = null) {
  if (!SAFARI_16.has(identifier)) return null;
  const m = String(method).toUpperCase();
  const have = (names !== null && names !== undefined ? namesOf(names) : Object.keys(safariHeaders(identifier, osName || 'ios')))
    .map((n) => String(n).toLowerCase());
  have.push('host', 'connection');
  if (m !== 'GET' && m !== 'HEAD') have.push('content-length');
  return pickHeaderOrder(SAFARI_16_H1_HEADER_ORDERS, have);
}

// The "priority" header (RFC 9218) a request carries over HTTP/2 when its headers have
// none (HTTP/3 adds it from the profile's captured fingerprint): Safari 18+ (whose
// default headers have it, for HTTP/1.1 too) and URLSession on iOS 26+.
const APPLE_H2_PRIORITY = Object.freeze({
  ...Object.fromEntries([...SAFARI_FETCH_METADATA].map((name) => [name, 'u=0, i'])),
  cfnetwork_ios_26_7: 'u=3',
  cfnetwork_ios_27_2: 'u=3',
});

// Browser-plausible baseline headers for a profile; any key can be overridden.
// Always a Headers mapping (every operation ignores case and keeps the spelling).
// Browser and Apple profiles (Safari, Chrome on iOS, URLSession) spell the names as
// the client does over HTTP/1.1 (Canonical-Case; HTTP/2 and HTTP/3 lowercase them);
// other app profiles use lowercase names.
// headerStyle="okhttp" (the default for okhttp profiles) starts empty: okhttp has no
// application-level default headers, its bridge adds Accept-Encoding and User-Agent at
// the network layer, in their own slots. So does headerStyle="urlconnection"
// (HttpURLConnection profiles).
function defaultHeaders(identifier, osName = null, headerStyle = null) {
  const style = resolveHeaderStyle(identifier, headerStyle);
  if (style === 'okhttp' || style === 'urlconnection') return new Headers();
  const headers = defaultHeadersFor(identifier, osName);
  if (startsWithAny(identifier, [...BROWSER_PREFIXES, ...APPLE_PREFIXES])) {
    return new Headers(Object.entries(headers).map(([k, v]) => [wireName(k), v]));
  }
  return new Headers(Object.entries(headers)); // apps: names as the library writes them
}

function defaultHeadersFor(identifier, osName) {
  const os = validateOs(osName, identifier);
  if (identifier.startsWith('chrome_ios_')) return safariHeaders(identifier, os);
  if (identifier.startsWith('cfnetwork_')) return cfnetworkHeaders(identifier);
  if (identifier.startsWith('chrome_') || identifier === 'cloudscraper') {
    return chromeHeaders(identifier !== 'cloudscraper' ? identifier : 'chrome_131', os);
  }
  if (identifier.startsWith('brave_')) return braveHeaders(identifier, os);
  if (identifier.startsWith('opera_')) return operaHeaders(identifier, os);
  if (identifier.startsWith('firefox_')) return firefoxHeaders(identifier, os);
  if (identifier.startsWith('safari_macos')) return safariHeaders(identifier, os);
  if (startsWithAny(identifier, ['safari_', 'mms_'])) return safariHeaders(identifier, os);
  if (identifier.startsWith('edge_')) return edgeHeaders(identifier, os);
  if (identifier.startsWith('tor_')) return torHeaders(identifier, os);
  if (startsWithAny(identifier, ['okhttp4', 'conscrypt_android', 'okhttp4_conscrypt'])) return okhttpHeaders(identifier);
  if (URLCONNECTION_IDENTIFIERS.has(identifier)) { // header_style="raw": what the layer would add
    return { 'User-Agent': dalvikUserAgent(identifier), 'Connection': 'Keep-Alive', 'Accept-Encoding': 'gzip' };
  }
  return appHeaders(identifier, os);
}

// urllib.parse.urlsplit(url).hostname (lowercased, without userinfo, port and IPv6
// brackets; the zone of a scoped IPv6 address keeps its case), '' when there is none.
function urlHostname(url) {
  // WHATWG C0 control or space stripped on the left, tabs and newlines removed
  let rest = String(url).replace(/^[\x00-\x20]+/, '').replace(/[\t\r\n]/g, '');
  const colon = rest.indexOf(':');
  if (colon > 0 && /^[A-Za-z]$/.test(rest[0]) && /^[A-Za-z0-9+\-.]+$/.test(rest.slice(0, colon))) {
    rest = rest.slice(colon + 1);
  }
  let netloc = '';
  if (rest.slice(0, 2) === '//') {
    let delim = rest.length;
    for (const c of '/?#') {
      const w = rest.indexOf(c, 2);
      if (w >= 0) delim = Math.min(delim, w);
    }
    netloc = rest.slice(2, delim);
    if ((netloc.includes('[') && !netloc.includes(']')) || (netloc.includes(']') && !netloc.includes('['))) {
      throw new Error('Invalid IPv6 URL');
    }
    if (netloc.includes('[') && netloc.includes(']')) checkBracketedNetloc(netloc);
  }
  const hostinfo = netloc.slice(netloc.lastIndexOf('@') + 1);
  let hostname;
  const open = hostinfo.indexOf('[');
  if (open >= 0) {
    const bracketed = hostinfo.slice(open + 1);
    const close = bracketed.indexOf(']');
    hostname = close >= 0 ? bracketed.slice(0, close) : bracketed;
  } else {
    const c = hostinfo.indexOf(':');
    hostname = c >= 0 ? hostinfo.slice(0, c) : hostinfo;
  }
  if (!hostname) return '';
  const pct = hostname.indexOf('%');
  return pct >= 0 ? hostname.slice(0, pct).toLowerCase() + hostname.slice(pct) : hostname.toLowerCase();
}

function checkBracketedNetloc(netloc) {
  const hostAndPort = netloc.slice(netloc.lastIndexOf('@') + 1);
  const open = hostAndPort.indexOf('[');
  let hostname;
  if (open >= 0) {
    if (open > 0) throw new Error('Invalid IPv6 URL'); // no data is allowed before a bracket
    const bracketed = hostAndPort.slice(open + 1);
    const close = bracketed.indexOf(']');
    hostname = close >= 0 ? bracketed.slice(0, close) : bracketed;
    const port = close >= 0 ? bracketed.slice(close + 1) : '';
    if (port && !port.startsWith(':')) throw new Error('Invalid IPv6 URL');
  } else {
    const c = hostAndPort.indexOf(':');
    hostname = c >= 0 ? hostAndPort.slice(0, c) : hostAndPort;
  }
  if (hostname.startsWith('v')) {
    if (!/^v[a-fA-F0-9]+\.[\s\S]+$/.test(hostname)) throw new Error('IPvFuture address is invalid');
    return;
  }
  // eslint-disable-next-line global-require
  const net = require('node:net');
  if (net.isIPv4(hostname)) throw new Error('An IPv4 address cannot be in brackets');
  if (!net.isIPv6(hostname)) {
    throw new Error(`${pyRepr(hostname)} does not appear to be an IPv4 or IPv6 address`);
  }
}

// Heuristic helper used by docs/tests: http(s) URL -> host token (unused by core).
function guessOsFromUrl(url) {
  return urlHostname(url);
}

module.exports = {
  // constants
  ALL_IDENTIFIERS,
  ALL_CLIENT_OS,
  ALL_HEADER_STYLES,
  OKHTTP_IDENTIFIERS,
  URLCONNECTION_IDENTIFIERS,
  DALVIK_DEVICES,
  HTTP3_FINGERPRINTS,
  NO_HTTP3,
  NO_HTTP2,
  Profiles,
  SAFARI_FETCH_METADATA,
  SAFARI_ON_OLDER_SYSTEM,
  SAFARI_16_FETCH_METADATA,
  CRIOS_VERSION,
  FIREFOX_H2_EXTRA,
  FIREFOX_HEADER_ORDER,
  SAFARI_HEADER_ORDER,
  SAFARI_RELOAD_HEADER_ORDER,
  SAFARI_MACOS_RELOAD_HEADER_ORDER,
  SAFARI_PRIORITY_BY_DEST,
  SAFARI_16_HEADER_ORDERS,
  SAFARI_16_H1_HEADER_ORDERS,
  CFNETWORK_16_HEADER_ORDER,
  CFNETWORK_HEADER_ORDER,
  SAFARI_BODY_HEADER_ORDER,
  SAFARI_MACOS_BODY_HEADER_ORDER,
  CHROMIUM_SLOTTED,
  APPLE_H2_PRIORITY,
  // functions
  dalvikUserAgent,
  resumesByDefault,
  resolveHeaderStyle,
  find,
  validate,
  validateOs,
  secChUa,
  webkitPriority,
  ordersByHeaderSet,
  pickHeaderOrder,
  chromiumMajor,
  chromiumHeaderOrder,
  headerSlots,
  h1HeaderSlots,
  defaultHeaders,
  guessOsFromUrl,
  nativeIdentifier,
  // helpers (Python-private), exported for the session and the tests
  _private: Object.freeze({
    pyRepr, getCloseMatches, SequenceMatcher, safariMajor, safariRelease, safariVersion, wireName, major: major_,
    OPERA_BUILDS, SAFARI_16, FrozenSet,
  }),
};
