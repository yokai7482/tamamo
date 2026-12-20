'use strict';

// Parity test: node/lib/profiles.js and node/lib/headers.js against tamamo/profiles.py
// and tamamo/_headers.py. Python runs once (cwd = repo root, so `import tamamo` picks up
// the checkout), generates the inputs and dumps its results as JSON; every case is then
// replayed through the JS port and compared exactly (names, values, order, error text).
//
// Nondeterminism: profiles.py has no randomness (Sec-CH-UA GREASE is seeded by the major
// version). The only process-dependent thing is the iteration order of frozensets, so the
// sets are compared sorted, and NO_HTTP3 / NO_HTTP2 / APPLE_H2_PRIORITY (dicts built
// partly from frozensets) are compared as sorted entries.

const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const profiles = require('../lib/profiles');
const { Headers } = require('../lib/headers');

const REPO = path.resolve(__dirname, '..', '..');

const PY_DUMP = String.raw`
import json, sys
import tamamo.profiles as p
from tamamo._headers import Headers

def norm(r):
    if isinstance(r, dict):
        return [[k, v] for k, v in r.items()]
    if isinstance(r, (tuple, list)):
        return [norm(x) if isinstance(x, (tuple, list)) else x for x in r]
    return r

def call(fn, *args):
    try:
        return {"ok": norm(fn(*args))}
    except ValueError as e:
        return {"error": str(e)}

cases = []
def case(name, *args, py_args=None):
    fn = getattr(p, name)
    cases.append([name, list(args), call(fn, *(py_args if py_args is not None else args))])

IDS = p.ALL_IDENTIFIERS
OSES = [None, *p.ALL_CLIENT_OS]
STYLES = [None, *p.ALL_HEADER_STYLES]

for ident in IDS:
    for os_name in OSES + ["MacOS", "linux", ""]:
        for style in STYLES + ["OKHTTP", "bogus"]:
            case("default_headers", ident, os_name, style)

EXTRA = ["Referer", "Cookie", "Origin", "Content-Type", "Content-Length"]
for ident in IDS:
    for os_name in OSES:
        try:
            defaults = list(p.default_headers(ident, os_name, "raw"))
        except ValueError:
            defaults = ["User-Agent", "Accept", "Accept-Encoding"]
        variants = [
            (None, None), (defaults, None), (defaults + EXTRA, None), (EXTRA + defaults, None),
            (defaults + ["Cache-Control"], None), (defaults + ["Cache-Control", "Referer", "Cookie"], "document"),
            (defaults + ["cache-control"], "image"), (defaults + ["Cache-Control"], " Document "),
            (["referer", "user-agent", "accept", "accept-encoding", "cookie", "content-type", "origin"], None),
            (["Host", "Connection", "Upgrade-Insecure-Requests", "User-Agent", "X-Custom", "Accept-Encoding"], None),
            ([], None),
        ]
        for method in ["GET", "POST", "HEAD", "PUT", "get"]:
            for names, dest in variants:
                case("header_slots", ident, method, os_name, names, dest)
                case("h1_header_slots", ident, method, os_name, names)
    case("header_slots", ident)
    case("h1_header_slots", ident)

DESTS = ["document", "image", "style", "script", "empty", " IMAGE ", "font", "", None, 5]
for ident in IDS:
    for os_name in [None, "ios", "macos", "windows", "android"]:
        for dest in DESTS:
            pairs = [["Accept", "*/*"]] + ([] if dest is None else [["sec-FETCH-dest", dest]])
            case("webkit_priority", ident, os_name, pairs, py_args=[ident, os_name, dict(pairs)])
    case("chromium_major", ident)
    case("resumes_by_default", ident)
    case("dalvik_user_agent", ident)
    case("orders_by_header_set", ident)
    case("validate_os", None, ident)
    for os_name in OSES:
        case("_native_identifier", ident, os_name)
    for style in [None, "", "okhttp", "OkHttp", "raw", "urlconnection", "URLConnection", "bogus"]:
        case("resolve_header_style", ident, style)
    for bad in [ident.upper(), ident + "x", ident[:-1], ident.replace("_", ""), ident]:
        case("validate", bad)
case("dalvik_user_agent", "foo_android_99")
case("dalvik_user_agent", "foo_android_12")

for value in ["chrome", "Safari", "ios", "_PSK", "android", "xyz", "", "EDGE"]:
    case("find", value)
for value in ["chrome160", "firefx_162", "safari", "Chrome_160", "okhttp", "edge", "chrom", "xyz", "safari_ios_27",
              "opera_143", "brave", "tor", "", None, "chrome_160_psk", "urlconnection_android_17", "safari_macos_26",
              "okhttp4_android", "cfnetwork", "a", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "chrome_" * 40]:
    case("validate", value)
for ident in ["chrome_160", "chrome_69_android", "chrome_91_android", "safari_ios_27_2", "safari_macos_27_2", "foo"]:
    for value in [None, "", "Windows", "ANDROID", "ios", "macos", "linux", "Mac OS", "it's"]:
        case("validate_os", value, ident)

for major in range(60, 176):
    case("sec_ch_ua", major)
    case("sec_ch_ua", major, None)
    case("sec_ch_ua", major, "Brave")
    case("sec_ch_ua", major, "Opera", "95")
    case("sec_ch_ua", major, "Opera", "")
    case("sec_ch_ua", major, "Microsoft Edge", None)
    case("sec_ch_ua", major, "")

for url in ["https://Example.COM/path?q=1", "http://user:pw@Host.example:8080/", "https://[::1]:443/",
            "https://[FE80::1%25ETH0]/", "example.com/path", "//cdn.Example.org/x", "", "https://",
            "localhost:8080", "  https://Spaces.example/  ", "https://a.example#frag", "ftp://FTP.example",
            "https://[::1", "https://[1.2.3.4]/", "https://x[::1]/", "https://[v1.fe]/", "https://[::1]x/",
            "https://h\tost.example/"]:
    case("guess_os_from_url", url)

NAME_LISTS = [
    [], ["accept"], ["Accept", "Sec-Fetch-Site", "Accept-Encoding", "Sec-Fetch-Mode", "User-Agent",
                     "Accept-Language", "Sec-Fetch-Dest"],
    ["accept", "referer", "user-agent"], ["content-type", "content-length", "origin", "accept"],
    ["cookie", "cache-control", "accept"], ["host", "connection", "cookie", "accept", "referer"],
    ["host", "connection", "content-length", "content-type"], ["x-unknown"], ["accept", "x-unknown", "priority"],
    ["host", "connection", "cache-control", "accept", "sec-fetch-site"],
]
for which in ["SAFARI_16_HEADER_ORDERS", "SAFARI_16_H1_HEADER_ORDERS"]:
    for names in NAME_LISTS:
        cases.append(["pick_header_order", [which, names], call(p.pick_header_order, getattr(p, which), names)])

CHROME_NAMES = [
    [], ["Connection", "sec-ch-ua", "Upgrade-Insecure-Requests", "User-Agent", "Accept", "Accept-Encoding"],
    ["Connection", "Upgrade-Insecure-Requests", "User-Agent", "Accept", "Accept-Encoding", "Cookie", "Referer",
     "Origin", "Content-Type", "Content-Length", "Cache-Control", "Host"],
    ["Accept", "Origin", "Content-Type", "Referer"], ["user-agent", "origin"], ["X-A", "Content-Type", "X-B"],
    ["upgrade-insecure-requests", "origin", "content-type"], ["accept-encoding", "referer", "accept-encoding"],
]
for major in [69, 74, 82, 83, 100, 128, 129, 147, 148, 160]:
    for names in CHROME_NAMES:
        case("chromium_header_order", major, names)

def sorted_entries(d):
    return sorted([str(k), v] for k, v in d.items())

constants = {
    "ALL_IDENTIFIERS": list(p.ALL_IDENTIFIERS),
    "ALL_CLIENT_OS": list(p.ALL_CLIENT_OS),
    "ALL_HEADER_STYLES": list(p.ALL_HEADER_STYLES),
    "Profiles": [[k, v] for k, v in vars(p.Profiles).items() if not k.startswith("_")],
    "OKHTTP_IDENTIFIERS": sorted(p.OKHTTP_IDENTIFIERS),
    "URLCONNECTION_IDENTIFIERS": sorted(p.URLCONNECTION_IDENTIFIERS),
    "HTTP3_FINGERPRINTS": sorted(p.HTTP3_FINGERPRINTS),
    "SAFARI_FETCH_METADATA": sorted(p.SAFARI_FETCH_METADATA),
    "SAFARI_ON_OLDER_SYSTEM": sorted(p.SAFARI_ON_OLDER_SYSTEM),
    "SAFARI_16_FETCH_METADATA": sorted(p.SAFARI_16_FETCH_METADATA),
    "NO_HTTP3": sorted_entries(p.NO_HTTP3),
    "NO_HTTP2": sorted_entries(p.NO_HTTP2),
    "APPLE_H2_PRIORITY": sorted_entries(p.APPLE_H2_PRIORITY),
    "DALVIK_DEVICES": [[str(k), v] for k, v in p.DALVIK_DEVICES.items()],
    "SAFARI_PRIORITY_BY_DEST": [[k, v] for k, v in p.SAFARI_PRIORITY_BY_DEST.items()],
    "FIREFOX_H2_EXTRA": norm(p.FIREFOX_H2_EXTRA),
    "CRIOS_VERSION": p.CRIOS_VERSION,
}
for name in ["FIREFOX_HEADER_ORDER", "SAFARI_HEADER_ORDER", "SAFARI_RELOAD_HEADER_ORDER",
             "SAFARI_MACOS_RELOAD_HEADER_ORDER", "SAFARI_16_HEADER_ORDERS", "SAFARI_16_H1_HEADER_ORDERS",
             "CFNETWORK_16_HEADER_ORDER", "CFNETWORK_HEADER_ORDER", "SAFARI_BODY_HEADER_ORDER",
             "SAFARI_MACOS_BODY_HEADER_ORDER", "CHROMIUM_SLOTTED"]:
    constants[name] = norm(getattr(p, name))

# Headers semantics: one scripted sequence of operations
h = Headers({"Content-Type": "a"}, [("X-One", "1")])
h["content-type"] = "b"
h.update([("ACCEPT", "x"), ("X-A", "1")])
r1 = h.setdefault("accept", "y")
r2 = h.setdefault("X-New", "z")
del h["x-a"]
r3 = h.pop("missing", "d")
r4 = h.pop("X-ONE")
h.update(Headers({"x-new": "w", "Extra": None}))
c = h.copy()
c["CONTENT-TYPE"] = "c"
headers_ops = {"items": [[k, v] for k, v in h.items()], "copy": [[k, v] for k, v in c.items()],
               "results": [r1, r2, r3, r4], "get": [h.get("CONTENT-type"), h.get("nope"), "ACCEPT" in h, "x-a" in h]}

sys.stdout.write(json.dumps({"cases": cases, "constants": constants, "headers": headers_ops}))
`;

function loadPython() {
  const run = spawnSync('python', ['-c', PY_DUMP], {
    cwd: REPO, encoding: 'utf-8', maxBuffer: 512 * 1024 * 1024, windowsHide: true,
    env: { ...process.env, PYTHONIOENCODING: 'utf-8' },
  });
  if (run.error) return { skip: `python is not available: ${run.error.message}` };
  if (run.status !== 0) {
    const err = (run.stderr || '').trim().split('\n').slice(-3).join(' | ');
    return { skip: `python could not dump tamamo results (exit ${run.status}): ${err}` };
  }
  try {
    return { data: JSON.parse(run.stdout) };
  } catch (e) {
    return { skip: `python output is not JSON: ${e.message}` };
  }
}

const PY = loadPython();

// Python function name -> the JS port
const FUNCTIONS = {
  default_headers: profiles.defaultHeaders,
  header_slots: profiles.headerSlots,
  h1_header_slots: profiles.h1HeaderSlots,
  webkit_priority: (ident, os, pairs) => profiles.webkitPriority(ident, os, new Headers(pairs)),
  chromium_major: profiles.chromiumMajor,
  resumes_by_default: profiles.resumesByDefault,
  dalvik_user_agent: profiles.dalvikUserAgent,
  orders_by_header_set: profiles.ordersByHeaderSet,
  validate_os: profiles.validateOs,
  _native_identifier: profiles.nativeIdentifier,
  resolve_header_style: profiles.resolveHeaderStyle,
  validate: profiles.validate,
  find: profiles.find,
  sec_ch_ua: profiles.secChUa,
  guess_os_from_url: profiles.guessOsFromUrl,
  pick_header_order: (which, names) => profiles.pickHeaderOrder(profiles[which], names),
  chromium_header_order: profiles.chromiumHeaderOrder,
};

function normalize(value) {
  if (value instanceof Headers) return Array.from(value.entries());
  if (Array.isArray(value)) return value.map((x) => (Array.isArray(x) ? normalize(x) : x));
  if (value === undefined) return null;
  return value;
}

function runJs(name, args) {
  try {
    return { ok: normalize(FUNCTIONS[name](...args)) };
  } catch (e) {
    if (e instanceof TypeError || e instanceof ReferenceError) throw e; // a bug, not a ValueError
    return { error: e.message };
  }
}

function checkCases(t, names) {
  if (PY.skip) {
    t.skip(PY.skip);
    return;
  }
  const selected = PY.data.cases.filter(([name]) => names.includes(name));
  assert.ok(selected.length > 0, `no Python cases for ${names}`);
  const mismatches = [];
  for (const [name, args, expected] of selected) {
    const actual = runJs(name, args);
    try {
      assert.deepStrictEqual(actual, expected);
    } catch {
      mismatches.push({ name, args, expected, actual });
    }
  }
  assert.deepStrictEqual(mismatches.slice(0, 5), [], `${mismatches.length} of ${selected.length} cases differ`);
}

function sortedEntries(obj) {
  return Object.entries(obj).map(([k, v]) => [String(k), v]).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
}

function plain(value) {
  return JSON.parse(JSON.stringify(value));
}

test('constants match profiles.py', (t) => {
  if (PY.skip) return t.skip(PY.skip);
  const c = PY.data.constants;
  assert.deepStrictEqual([...profiles.ALL_IDENTIFIERS], c.ALL_IDENTIFIERS); // exact order
  assert.strictEqual(profiles.ALL_IDENTIFIERS.length, 131);
  assert.ok(Object.isFrozen(profiles.ALL_IDENTIFIERS));
  assert.deepStrictEqual([...profiles.ALL_CLIENT_OS], c.ALL_CLIENT_OS);
  assert.deepStrictEqual([...profiles.ALL_HEADER_STYLES], c.ALL_HEADER_STYLES);
  assert.deepStrictEqual(Object.entries(profiles.Profiles), c.Profiles); // values and key order
  assert.ok(Object.isFrozen(profiles.Profiles));
  for (const name of ['OKHTTP_IDENTIFIERS', 'URLCONNECTION_IDENTIFIERS', 'HTTP3_FINGERPRINTS', 'SAFARI_FETCH_METADATA',
    'SAFARI_ON_OLDER_SYSTEM', 'SAFARI_16_FETCH_METADATA']) {
    assert.ok(profiles[name] instanceof Set, name);
    assert.deepStrictEqual([...profiles[name]].sort(), c[name], name);
  }
  assert.throws(() => profiles.HTTP3_FINGERPRINTS.add('x'), TypeError);
  for (const name of ['NO_HTTP3', 'NO_HTTP2', 'APPLE_H2_PRIORITY']) {
    assert.deepStrictEqual(sortedEntries(profiles[name]), c[name], name);
    assert.ok(Object.isFrozen(profiles[name]), name);
  }
  assert.deepStrictEqual(Object.entries(profiles.DALVIK_DEVICES), c.DALVIK_DEVICES);
  assert.deepStrictEqual(Object.entries(profiles.SAFARI_PRIORITY_BY_DEST), c.SAFARI_PRIORITY_BY_DEST);
  assert.deepStrictEqual(plain(profiles.FIREFOX_H2_EXTRA), c.FIREFOX_H2_EXTRA);
  assert.strictEqual(profiles.CRIOS_VERSION, c.CRIOS_VERSION);
  for (const name of ['FIREFOX_HEADER_ORDER', 'SAFARI_HEADER_ORDER', 'SAFARI_RELOAD_HEADER_ORDER',
    'SAFARI_MACOS_RELOAD_HEADER_ORDER', 'SAFARI_16_HEADER_ORDERS', 'SAFARI_16_H1_HEADER_ORDERS',
    'CFNETWORK_16_HEADER_ORDER', 'CFNETWORK_HEADER_ORDER', 'SAFARI_BODY_HEADER_ORDER',
    'SAFARI_MACOS_BODY_HEADER_ORDER', 'CHROMIUM_SLOTTED']) {
    assert.deepStrictEqual(plain(profiles[name]), c[name], name);
  }
  return undefined;
});

test('default_headers: every identifier x client_os x header_style (names, values, order, errors)',
  (t) => checkCases(t, ['default_headers']));

test('header_slots and h1_header_slots: methods, client_os, names, dest',
  (t) => checkCases(t, ['header_slots', 'h1_header_slots']));

test('webkit_priority', (t) => checkCases(t, ['webkit_priority']));

test('chromium_major, resumes_by_default, dalvik_user_agent, orders_by_header_set, _native_identifier',
  (t) => checkCases(t, ['chromium_major', 'resumes_by_default', 'dalvik_user_agent', 'orders_by_header_set',
    '_native_identifier']));

test('resolve_header_style', (t) => checkCases(t, ['resolve_header_style']));

test('find, validate (incl. difflib suggestions), validate_os',
  (t) => checkCases(t, ['find', 'validate', 'validate_os']));

test('validate error text for typical typos', (t) => {
  if (PY.skip) return t.skip(PY.skip);
  const expected = new Map(PY.data.cases.filter(([n]) => n === 'validate').map(([, args, r]) => [args[0], r]));
  for (const typo of ['chrome160', 'firefx_162', 'safari']) {
    assert.ok(expected.has(typo));
    assert.throws(() => profiles.validate(typo), { message: expected.get(typo).error });
  }
  return undefined;
});

test('sec_ch_ua for majors 60-175 and several brands', (t) => checkCases(t, ['sec_ch_ua']));

test('guess_os_from_url', (t) => checkCases(t, ['guess_os_from_url']));

test('pick_header_order and chromium_header_order',
  (t) => checkCases(t, ['pick_header_order', 'chromium_header_order']));

test('Headers matches tamamo._headers.Headers for a scripted sequence', (t) => {
  if (PY.skip) return t.skip(PY.skip);
  const h = new Headers({ 'Content-Type': 'a' }, [['X-One', '1']]);
  h.set('content-type', 'b');
  h.update([['ACCEPT', 'x'], ['X-A', '1']]);
  const r1 = h.setdefault('accept', 'y');
  const r2 = h.setdefault('X-New', 'z');
  h.delete('x-a');
  const r3 = h.pop('missing', 'd');
  const r4 = h.pop('X-ONE');
  h.update(new Headers({ 'x-new': 'w', 'Extra': null }));
  const c = h.copy();
  c.set('CONTENT-TYPE', 'c');
  const py = PY.data.headers;
  assert.deepStrictEqual([...h], py.items);
  assert.deepStrictEqual([...c], py.copy);
  assert.deepStrictEqual([r1, r2, r3, r4], py.results);
  assert.deepStrictEqual([h.get('CONTENT-type'), h.get('nope', null), h.has('ACCEPT'), h.has('x-a')], py.get);
  return undefined;
});

test('Headers (JS API)', () => {
  const wrapper = { profile: true };
  const h = new Headers(new Map([['User-Agent', 'ua'], ['Accept', wrapper]]));
  h.set('user-agent', null);
  assert.deepStrictEqual([...h.keys()], ['User-Agent', 'Accept']);
  assert.strictEqual(h.get('USER-AGENT'), null);
  assert.strictEqual(h.get('accept'), wrapper); // values are not coerced
  assert.strictEqual(h.get('missing'), undefined);
  assert.strictEqual(h.size, 2);
  assert.deepStrictEqual(h.toJSON(), { 'User-Agent': null, 'Accept': wrapper });
  assert.strictEqual(JSON.stringify(new Headers({ A: '1' })), '{"A":"1"}');
  assert.throws(() => h.pop('nope'));
  assert.strictEqual(h.delete('ACCEPT'), true);
  assert.strictEqual(h.delete('accept'), false);
  h.set('accept', '2');
  assert.deepStrictEqual([...h.entries()], [['User-Agent', null], ['accept', '2']]);
  const copy = h.copy();
  copy.set('X', '1');
  assert.strictEqual(h.has('x'), false);
  assert.deepStrictEqual([...h.values()], [null, '2']);
  assert.throws(() => new Headers('abc'), TypeError);
  assert.throws(() => new Headers([['a', 'b', 'c']]), TypeError);
});
