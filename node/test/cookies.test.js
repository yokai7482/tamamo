'use strict';
// Parity of lib/cookies.js with tamamo/cookies.py: the same operations in both, compared.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const {
  CookieJar, JarCookie, normalizeDomain, expiry, parseNetscape, fromMapping,
} = require('../lib/cookies');

const { jsonDumps, jsonLoads } = require('../lib/proxies').py;

const ROOT = path.resolve(__dirname, '..', '..');

function python(script, input = null) {
  const result = spawnSync('python', ['-c', script], {
    cwd: ROOT, input: input === null ? '' : JSON.stringify(input), encoding: 'utf8', maxBuffer: 64 << 20,
    env: { ...process.env, PYTHONIOENCODING: 'utf-8' },
  });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`python failed: ${result.stderr}`);
  return jsonLoads(result.stdout); // Python writes Infinity / NaN
}

const probe = spawnSync('python', ['-c', 'import tamamo, tamamo.cookies; tamamo._nativeHost("b\u00fccher.example")'],
  { cwd: ROOT, encoding: 'utf8' });
const SKIP = probe.error || probe.status !== 0
  ? `python with tamamo (and its native library) is not available: ${probe.error ? probe.error.message : probe.stderr.trim().split('\n').pop()}`
  : false;

const PRELUDE = `
import json, sys
from tamamo.cookies import CookieJar, JarCookie, _normalize_domain, _expiry, _parseNetscape, _fromMapping
inp = json.loads(sys.stdin.buffer.read().decode("utf-8") or "null")
def out(value):
    sys.stdout.buffer.write(json.dumps(value, ensure_ascii=True).encode())
SNAKE = {"httpOnly": "http_only", "sameSite": "same_site", "hostOnly": "host_only"}
def snake(kwargs):
    # a JS number is a float: expires=1e16 arrives here as an int
    return {SNAKE.get(k, k): (float(v) if k == "expires" and isinstance(v, int) else v) for k, v in (kwargs or {}).items()}
def camel(c):
    d = dict(vars(c))
    return {"name": d["name"], "value": d["value"], "domain": d["domain"], "path": d["path"],
            "expires": d["expires"], "secure": d["secure"], "httpOnly": d["http_only"],
            "sameSite": d["same_site"], "hostOnly": d["host_only"]}
def err(exc): return {"error": "ValueError" if isinstance(exc, ValueError) else type(exc).__name__}
def apply(jar, op):
    kind = op[0]
    if kind == "set": jar.set(op[1], op[2], **snake(op[3] if len(op) > 3 else {}))
    elif kind == "update": jar.update(op[1], **(op[2] if len(op) > 2 else {}))
    elif kind == "native": jar._applyNative([i for i in op[1] if isinstance(i, dict) and i.get("name")])
    elif kind == "load": jar.load(op[1], domain=op[2])
    elif kind == "remove": jar.remove(op[1], **(op[2] if len(op) > 2 else {}))
    elif kind == "clearDomain": jar.clear_domain(op[1])
def query(jar, q):
    kind = q[0]
    try:
        if kind == "toDict": return jar.to_dict(**q[1])
        if kind == "forUrl": return [camel(c) for c in jar.for_url(q[1])]
        if kind == "get": return jar.get(q[1], None, **(q[2] if len(q) > 2 else {}))
        if kind == "has": return q[1] in jar
        if kind == "snapshot": return jar._snapshot()
        if kind == "export": return jar.export(format=q[1])
        if kind == "len": return len(jar)
        if kind == "items": return [camel(c) for c in jar]
    except (ValueError, TypeError) as exc: return err(exc)
def run(ops, queries):
    jar = CookieJar()
    errors = []
    for op in ops:
        try: apply(jar, op); errors.append(None)
        except (ValueError, TypeError) as exc: errors.append(err(exc))
    return {"errors": errors, "results": [query(jar, q) for q in queries]}
`;

function jsError(error) {
  if (error instanceof RangeError) return { error: 'ValueError' };
  if (error instanceof TypeError) return { error: 'TypeError' };
  throw error;
}

const plain = (c) => ({ ...c });

function jsApply(jar, op) {
  const [kind] = op;
  if (kind === 'set') jar.set(op[1], op[2], op[3] || {});
  else if (kind === 'update') jar.update(op[1], op[2] || {});
  else if (kind === 'native') jar.applyNative(op[1]);
  else if (kind === 'load') jar.load(op[1], { domain: op[2] });
  else if (kind === 'remove') jar.remove(op[1], op[2] || {});
  else if (kind === 'clearDomain') jar.clearDomain(op[1]);
}

function jsQuery(jar, q) {
  try {
    switch (q[0]) {
      case 'toDict': return jar.toDict(q[1]);
      case 'forUrl': return jar.forUrl(q[1]).map(plain);
      case 'get': return jar.get(q[1], null, q[2] || {});
      case 'has': return jar.has(q[1]);
      case 'snapshot': return jar.snapshot();
      case 'export': return jar.export({ format: q[1] });
      case 'len': return jar.size;
      case 'items': return [...jar].map(plain);
      default: throw new Error(q[0]);
    }
  } catch (error) { return jsError(error); }
}

function jsRun(ops, queries) {
  const jar = new CookieJar();
  const errors = ops.map((op) => {
    try { jsApply(jar, op); return null; } catch (error) { return jsError(error); }
  });
  return { errors, results: queries.map((q) => jsQuery(jar, q)), jar };
}

const FUTURE = 4102444800.5; // 2100
const PAST = 1000000000.25; // 2001

const OPS = [
  ['set', 'sid', 'plain'], // domainless: every host
  ['set', 'a', '1', { domain: 'Example.COM' }],
  ['set', 'a', '2', { domain: 'sub.example.com', path: '/docs', hostOnly: true }],
  ['set', 'h', 'host', { domain: '.example.com.', hostOnly: true, secure: true, httpOnly: true, sameSite: 'Lax' }],
  ['set', 'idn', 'u', { domain: 'bücher.example' }],
  ['set', 'idn2', 'v', { domain: 'BÜCHER.example', hostOnly: true }],
  ['set', 'wide', 'w', { domain: 'ｅｘａｍｐｌｅ.org' }],
  ['set', 'v6', 'z', { domain: '[fe80::1%25Eth0]:8080' }],
  ['set', 'v6b', 'y', { domain: '::FFFF:1.2.3.4' }],
  ['set', 'v6c', 'x', { domain: '[0:0:0:0:0:0:0:1]' }],
  ['set', 'ip', '4', { domain: '127.0.0.1' }],
  ['set', 'old', 'gone', { domain: 'example.com', expires: PAST }],
  ['set', 'new', 'kept', { domain: 'example.com', expires: FUTURE }],
  ['set', 'bad', 'x', { domain: 'a b.example' }],
  ['set', 'bad', 'x', { domain: 'a..example' }],
  ['set', 'bad', 'x', { domain: '[::1' }],
  ['set', 'bad', 'x', { domain: 'example.com:http' }],
  ['set', 'sid', 'updated'], // updates the domainless one in place
  ['update', { u1: 'one', u2: 2 }, { domain: 'upd.example' }],
  ['update', [
    { name: 'pw', value: 'p', domain: '.pw.example', path: '/', expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' },
    { name: 'sel', value: 's', domain: 'sel.example', expiry: 4102444800000, sameSite: 'no_restriction' },
    { Name: 'ext', Value: 'e', Domain: 'ext.example', hostOnly: 'true', expirationDate: '4102444800', same_site: 'strict' },
    { name: 'inc', value: 'i', domain: 'inc.example', includeSubdomains: 'FALSE', session: true, expires: 4102444800 },
  ]],
  ['update', [{ name: 'x', value: 'x', domain: 'ok.example' }, { name: 'y', value: 'y', domain: 'not a host' }]],
  ['load', 'c1=v1; c2=v2 ; =skip; noval; c3=a=b', 'hdr.example'],
  ['native', [
    { name: 'srv', value: 'S', domain: 'example.com', path: '/', secure: false, httpOnly: true, hostOnly: true },
    { name: 'srv2', value: 'T', domain: 'xn--bcher-kva.example', path: '/p', secure: true, httpOnly: false,
      hostOnly: false, expires: FUTURE, sameSite: 'Strict' },
    { name: 'zone', value: 'Z', domain: 'fe80::1%eth0', path: '/', secure: false, httpOnly: false, hostOnly: true },
    { domain: 'example.com', path: '/', name: 'new', deleted: true },
    { name: '', value: 'skipped', domain: 'example.com', path: '/' },
    { name: 'badhost', value: 'B', domain: 'a b', path: '/' },
    { name: 'sid', value: 'fromserver', domain: '', path: '/' },
  ]],
  ['remove', 'u2', { domain: 'UPD.example.' }],
  ['remove', 'nothing', { domain: '::::' }],
  ['clearDomain', 'hdr.example'],
  ['set', 'c9', 'nine', { domain: 'hdr.example', path: '' }],
];

const URLS = [
  'http://example.com/', 'https://sub.example.com/docs/a', 'https://sub.example.com/docsx', 'http://example.com./',
  'https://EXAMPLE.com/docs', 'http://bücher.example/p/q', 'https://xn--bcher-kva.example/p', 'http://BÜCHER.example./',
  'http://example.org/', 'http://[fe80::1%25Eth0]:8080/', 'http://[fe80::1%25eth0]/', 'http://[::ffff:1.2.3.4]/',
  'http://[::1]/', 'http://127.0.0.1/', 'https://pw.example/x', 'https://a.pw.example/', 'http://upd.example/',
  'ws://sel.example/', 'wss://sel.example/', 'http://hdr.example/', 'http://ext.example/', 'http://x.ext.example/',
  'http://sub.example.com\\docs/../docs/a', ' http://sub.example.com/docs/./a\t', 'http://inc.example/',
];

const QUERIES = [
  ['snapshot'], ['export', 'json'], ['export', 'netscape'], ['len'], ['items'],
  ['toDict', {}], ['toDict', { domain: 'example.com' }], ['toDict', { domain: 'sub.example.com' }],
  ['toDict', { domain: 'bücher.example' }], ['toDict', { domain: '[fe80::1%25Eth0]' }], ['toDict', { domain: 'a b' }],
  ...URLS.map((url) => ['forUrl', url]), ...URLS.map((url) => ['toDict', { url }]),
  ['get', 'a'], ['get', 'a', { domain: 'sub.example.com' }], ['get', 'a', { domain: 'example.com', path: '/docs' }],
  ['get', 'v6', { domain: 'fe80::1%Eth0' }], ['get', 'idn', { domain: 'BÜCHER.example' }], ['get', 'sid'],
  ['get', 'c9', { path: '' }], ['has', 'old'], ['has', 'new'], ['has', 'srv'], ['has', 'missing'],
];

test('operations, snapshot, export, toDict, forUrl and get equal Python', { skip: SKIP }, () => {
  const expected = python(`${PRELUDE}\nout(run(inp["ops"], inp["queries"]))`, { ops: OPS, queries: QUERIES });
  const actual = jsRun(OPS, QUERIES);
  assert.deepStrictEqual(actual.errors, expected.errors);
  QUERIES.forEach((q, i) => assert.deepStrictEqual(actual.results[i], expected.results[i], JSON.stringify(q)));
});

test('snapshot JSON is the one Python sends', { skip: SKIP }, () => {
  const expected = python(`${PRELUDE}\njar = CookieJar()\nfor op in inp:\n    try: apply(jar, op)\n    except (ValueError, TypeError): pass\nout(json.dumps(jar._snapshot()))`, OPS);
  const jar = jsRun(OPS, []).jar;
  assert.deepStrictEqual(JSON.parse(JSON.stringify(jar.snapshot())), JSON.parse(expected));
  // the same text but for the float spelling of integral numbers ("0" / "4102444800.0")
  const pyText = expected.replace(/(\d)\.0([,}])/g, '$1$2');
  assert.strictEqual(jsonDumps(jar.snapshot(), { integers: true }).replace(/(\d)\.0([,}])/g, '$1$2'), pyText);
});

test('domains normalize as in Python', { skip: SKIP }, () => {
  const domains = ['', 'Example.COM', ' example.com. ', '.example.com', 'example.com:443', 'example.com:', 'example.com:x',
    '[::1]', '[::1]:8080', '[::1]x', '[]', '[fe80::1%25eth0]', '[fe80::1%251]', '[fe80::1%25]', 'fe80::1%Eth0',
    '0:0:0:0:0:0:0:1', '::ffff:7f00:1', '[::FFFF:127.0.0.1]', '1.2.3.4', '.', ':443', 'a b', 'a/b', 'a／b.example',
    'bücher.example', 'BÜCHER.EXAMPLE', 'xn--bcher-kva.example', '\u3002example.com', 'ｅｘａｍｐｌｅ.com', '℀.example',
    'a..example', `${'a'.repeat(64)}.example`, `${'a'.repeat(63)}.example`, `${'a.'.repeat(130)}b`, '\u2003spaced\u3000',
    'İstanbul.example', 'K.example', '::', ':::', '1::2::3', '[v1.x]'];
  const expected = python(`${PRELUDE}
res = []
for d in inp:
    try: res.append(_normalize_domain(d))
    except (ValueError, TypeError) as exc: res.append(err(exc))
out(res)`, domains);
  domains.forEach((d, i) => {
    let actual;
    try { actual = normalizeDomain(d); } catch (error) { actual = jsError(error); }
    assert.deepStrictEqual(actual, expected[i], JSON.stringify(d));
  });
});

test('expiry values read as in Python', { skip: SKIP }, () => {
  const values = [null, '', 0, -1, 1700000000, 1700000000.75, 1700000000123, '1700000000', ' 1.7e9 ', '1_700_000_000',
    '-5', 'inf', '٣٠٠', 'Wed, 21 Oct 2037 07:28:00 GMT', 'Thu, 01 Jan 2037 00:00:00 -0000', '21 Oct 2037 07:28 +0130',
    'Sunday, 06-Nov-94 08:49:37 GMT', '2030-01-02T03:04:05Z', '2030-01-02 03:04:05.123456+02:00', '2030-01-02',
    '20300102T030405', '2030-W01-2', '2030-01-02T24:00', '2030-01-02T03:04:05,5-0530', 'not a date', '2030-13-01'];
  const expected = python(`${PRELUDE}
res = []
for v in inp:
    try: res.append(_expiry(v))
    except (ValueError, TypeError) as exc: res.append(err(exc))
out(res)`, values);
  values.forEach((v, i) => {
    let actual;
    try { actual = expiry(v); } catch (error) { actual = jsError(error); }
    assert.deepStrictEqual(actual, expected[i], JSON.stringify(v));
  });
});

test('exported cookie objects read as in Python', { skip: SKIP }, () => {
  const items = [
    { name: 'a', value: null, path: '', secure: 'Yes', httpOnly: 1, hostOnly: null, includeSubdomains: false },
    { NAME: 'b', 'expiration-date': 1700000000, sameSite: 'unspecified', 'Http-Only': 'no' },
    { name: 'c', value: 5, expiry: '2037-01-01T00:00:00Z', domain: 'x.example', host_only: true },
    { name: '', value: 'x' },
    { value: 'x' },
  ];
  const expected = python(`${PRELUDE}
res = []
for item in inp:
    try:
        d = _fromMapping(item, "dflt.example")
        res.append({"name": d["name"], "value": d["value"], "domain": d["domain"], "path": d["path"],
                    "expires": d["expires"], "secure": d["secure"], "httpOnly": d["http_only"],
                    "sameSite": d["same_site"], "hostOnly": d["host_only"]})
    except (ValueError, TypeError) as exc: res.append(err(exc))
out(res)`, items);
  items.forEach((item, i) => {
    let actual;
    try { actual = fromMapping(item, 'dflt.example'); } catch (error) { actual = jsError(error); }
    assert.deepStrictEqual(actual, expected[i], JSON.stringify(item));
  });
});

test('Netscape files parse as in Python', { skip: SKIP }, () => {
  const texts = [
    '\ufeff# Netscape HTTP Cookie File\n.example.com\tTRUE\t/\tFALSE\t4102444800\tn\tv\n#HttpOnly_h.example\tFALSE\t/p\tTRUE\t0\tm\t\n\n',
    'a.example TRUE / FALSE 0 name value with spaces  \r\nb.example\tfalse\t\t1\t-1\tx\n',
    'only\tfour\tfields\tx\n',
    'a.example\tTRUE\t/\tFALSE\tsoon\tn\tv\n',
    'a.example\tTRUE\t/\tFALSE\t\tn\n   # comment\n\x0ba.example\tTRUE\t/\tFALSE\t1700000000\tq\tw',
  ];
  const expected = python(`${PRELUDE}
res = []
for t in inp:
    try:
        res.append([{"name": d["name"], "value": d["value"], "domain": d["domain"], "path": d["path"],
                     "expires": d["expires"], "secure": d["secure"], "httpOnly": d["http_only"],
                     "sameSite": d["same_site"], "hostOnly": d["host_only"]} for d in _parseNetscape(t)])
    except (ValueError, TypeError) as exc: res.append(err(exc))
out(res)`, texts);
  texts.forEach((t, i) => {
    let actual;
    try { actual = parseNetscape(t); } catch (error) { actual = jsError(error); }
    assert.deepStrictEqual(actual, expected[i], JSON.stringify(t));
  });
});

test('files: JS saves, Python loads; Python saves, JS loads (json and netscape)', { skip: SKIP }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tamamo-cookies-'));
  try {
    const ops = [...OPS, ['set', 'quote"\\', 'tab\tline\nuni\u00e9\u2028\u0001', { domain: 'esc.example', expires: 1e16 }],
      ['set', 'small', 'v', { domain: 'esc.example', expires: 4102444800.123456 }]];
    const { jar } = jsRun(ops, []);
    const jsJson = path.join(dir, 'js.json');
    const jsTxt = path.join(dir, 'js.txt');
    jar.save(jsJson);
    jar.save(jsTxt);
    jar.save(path.join(dir, 'js-forced.dat'), { format: 'netscape' });
    const py = python(`${PRELUDE}
import os
jar = CookieJar()
for op in inp["ops"]:
    try: apply(jar, op)
    except (ValueError, TypeError): pass
d = inp["dir"]
jar.save(os.path.join(d, "py.json")); jar.save(os.path.join(d, "py.txt"))
a = CookieJar.from_file(os.path.join(d, "js.json")); b = CookieJar.from_file(os.path.join(d, "js.txt"))
c = CookieJar.from_file(os.path.join(d, "js-forced.dat"), format="netscape")
out({"json": a.export(), "txt": b.export(), "forced": c.export()})`, { ops, dir });
    // byte-identical files
    assert.strictEqual(fs.readFileSync(jsJson, 'utf8'), fs.readFileSync(path.join(dir, 'py.json'), 'utf8'));
    assert.strictEqual(fs.readFileSync(jsTxt, 'utf8'), fs.readFileSync(path.join(dir, 'py.txt'), 'utf8'));
    // what each side reads back
    assert.deepStrictEqual(CookieJar.fromFile(path.join(dir, 'py.json')).export(), py.json);
    assert.deepStrictEqual(CookieJar.fromFile(path.join(dir, 'py.txt')).export(), py.txt);
    assert.deepStrictEqual(CookieJar.fromFile(jsJson).export(), py.json);
    assert.deepStrictEqual(CookieJar.fromFile(jsTxt).export(), py.txt);
    assert.deepStrictEqual(CookieJar.fromFile(path.join(dir, 'js-forced.dat'), { format: 'netscape' }).export(), py.forced);
    // a Playwright storage state and a CRLF file with a BOM
    const state = path.join(dir, 'state.json');
    fs.writeFileSync(state, '\ufeff{"cookies": [{"name": "pw", "value": "1", "domain": ".pw.example", "path": "/", '
      + '"expires": -1, "httpOnly": false, "secure": true, "sameSite": "None"}, {"name": "n", "value": "2", '
      + '"domain": "n.example", "expires": Infinity}], "origins": []}');
    const crlf = path.join(dir, 'crlf.txt');
    fs.writeFileSync(crlf, '\ufeff# x\r\n.c.example\tTRUE\t/\tFALSE\t4102444800\tk\tv\r\n');
    const pyRead = python(`${PRELUDE}
out([CookieJar.from_file(p).export() for p in inp])`, [state, crlf]);
    assert.deepStrictEqual(CookieJar.fromFile(state).export(), pyRead[0]);
    assert.deepStrictEqual(CookieJar.fromFile(crlf).export(), pyRead[1]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('copies, iteration and the JS additions', () => {
  const jar = new CookieJar({ a: '1' });
  jar.set('b', '2', { domain: 'example.com' });
  const copy = new CookieJar(jar);
  jar.clear();
  assert.strictEqual(jar.size, 0);
  assert.strictEqual(copy.size, 2);
  const [first] = copy;
  assert.ok(first instanceof JarCookie);
  assert.ok(Object.isFrozen(first));
  assert.strictEqual(copy.get('b', null, { domain: 'EXAMPLE.com' }), '2');
  assert.deepStrictEqual(copy.getCookie('b').domain, 'example.com');
  assert.ok(copy.has('a'));
  const pairs = new CookieJar([['x', 'y']]); // [name, value] pairs: a JS addition
  assert.strictEqual(pairs.get('x'), 'y');
  pairs.update([['q', 'r']], { domain: 'p.example' });
  assert.strictEqual(pairs.get('q', null, { domain: 'p.example' }), 'r');
  assert.throws(() => copy.update('a=b'), TypeError);
  assert.throws(() => copy.update([{ name: 'z', value: 'z', domain: 'a b' }]), RangeError);
  copy.applyNative(null); // not a list: nothing
  assert.strictEqual(copy.size, 2);
});
