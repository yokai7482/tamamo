'use strict';
// Parity of lib/proxies.js (and lib/urlsplit.js, which it reads URLs with) with
// tamamo/_proxies.py and urllib.parse.urlsplit.

const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const {
  NoProxy, environProxies, withScheme, browserUrl, httpUrl, host, noProxyHost, py,
} = require('../lib/proxies');
const { urlsplit } = require('../lib/urlsplit');

const ROOT = path.resolve(__dirname, '..', '..');

function python(script, input = null, env = process.env) {
  const result = spawnSync('python', ['-c', script], {
    cwd: ROOT, input: input === null ? '' : JSON.stringify(input), encoding: 'utf8', maxBuffer: 64 << 20,
    env: { ...env, PYTHONIOENCODING: 'utf-8' },
  });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`python failed: ${result.stderr}`);
  return py.jsonLoads(result.stdout);
}

const probe = spawnSync('python', ['-c', 'import tamamo, tamamo._proxies; tamamo._nativeHost("b\u00fccher.example")'],
  { cwd: ROOT, encoding: 'utf8' });
const SKIP = probe.error || probe.status !== 0
  ? `python with tamamo (and its native library) is not available: ${probe.error ? probe.error.message : probe.stderr.trim().split('\n').pop()}`
  : false;

const PRELUDE = `
import json, sys, ipaddress
from urllib.parse import urlsplit
from tamamo._proxies import NoProxy, environ_proxies, with_scheme, _browserUrl, _httpUrl, _host, no_proxy_host
inp = json.loads(sys.stdin.buffer.read().decode("utf-8") or "null")
def out(value): sys.stdout.buffer.write(json.dumps(value, ensure_ascii=True).encode())
def err(exc): return {"error": "ValueError" if isinstance(exc, ValueError) else type(exc).__name__}
def each(fn, values):
    res = []
    for v in values:
        try: res.append(fn(v))
        except (ValueError, TypeError) as exc: res.append(err(exc))
    return res
`;

function each(fn, values) {
  return values.map((v) => {
    try { return fn(v); } catch (error) {
      if (error instanceof RangeError) return { error: 'ValueError' };
      if (error instanceof TypeError) return { error: 'TypeError' };
      throw error;
    }
  });
}

function compare(values, actual, expected) {
  values.forEach((v, i) => assert.deepStrictEqual(actual[i], expected[i], JSON.stringify(v)));
}

test('environment proxies from a controlled environment', { skip: SKIP }, () => {
  const envs = [
    {},
    { HTTP_PROXY: 'up:1', http_proxy: 'low:2', HTTPS_PROXY: 'https://s:3', NO_PROXY: 'a.example' },
    { HTTP_PROXY: 'up:1', REQUEST_METHOD: 'GET', ALL_PROXY: 'socks5://x' },
    { HTTP_PROXY: 'up:1', http_proxy: 'low:2', REQUEST_METHOD: 'GET' },
    { https_proxy: '', HTTPS_PROXY: 'up', no_proxy: '*', Http_Proxy: 'mixed', FTP_PROXY: 'ftp' },
    { Http_Proxy: 'mixed', HTTP_PROXY: 'up', all_proxy: 'all', ALL_PROXY: '' },
    { request_method: 'GET', HTTP_PROXY: 'up' },
    { no_proxy: '', NO_PROXY: 'n' },
  ];
  const expected = python(`${PRELUDE}\nout([environ_proxies(e) for e in inp])`, envs);
  compare(envs, envs.map((e) => environProxies(e)), expected);
  compare(envs, envs.map((e) => environProxies(new Map(Object.entries(e)))), expected);
});

test('process environment (os.environ) read as Python reads it', { skip: SKIP }, () => {
  const env = { ...process.env };
  for (const name of Object.keys(env)) if (/_proxy$|^request_method$/i.test(name)) delete env[name];
  Object.assign(env, { http_proxy: 'low:1', HTTPS_PROXY: 'up:2', no_proxy: 'n.example' });
  const expected = python(`${PRELUDE}\nout(environ_proxies())`, null, env);
  const saved = { ...process.env };
  try {
    for (const name of Object.keys(process.env)) delete process.env[name];
    Object.assign(process.env, env);
    assert.deepStrictEqual(environProxies(), expected);
  } finally {
    for (const name of Object.keys(process.env)) delete process.env[name];
    Object.assign(process.env, saved);
  }
});

const RULES = [
  'example.com', '.example.com, *.example.org', 'localhost:8080 127.0.0.1', '10.0.0.0/8,192.168.1.1/24',
  '::1', '[::1]:8443', '[fe80::]/10', 'fe80::1%eth0', '[fe80::1%25eth0]', 'bücher.example', 'xn--bcher-kva.example',
  'ＥＸＡＭＰＬＥ.net', '１２７.0.0.1', '１０.0.0.0／８', '127.0.0.1/255.0.0.0', '10.0.0.0/0.255.255.255', '*',
  'localhost:', 'host:0', 'host:65536', 'host:８０', 'host:x', '[::1', '10.0.0.0/33', 'a/b', '*.', '..', '::ffff:1.2.3.4',
  '[::ffff:10.0.0.0]/104', 'İstanbul.example', 'example.com.', '1.2.3.4:80', '01.2.3.4', ['a.example', 'b.example:443'],
  ['x', 5],
];

test('no_proxy rules parse as in Python (payload)', { skip: SKIP }, () => {
  const expected = python(`${PRELUDE}\nout(each(lambda r: NoProxy(r).payload(), inp))`, RULES);
  compare(RULES, each((r) => new NoProxy(r).payload(), RULES), expected);
});

const URLS = [
  'http://example.com/', 'https://a.b.example.com:443/', 'http://EXAMPLE.COM./', 'http://notexample.com/',
  'http://example.org/', 'http://x.example.org/', 'http://localhost:8080/', 'http://localhost/', 'http://127.0.0.1/',
  'http://10.1.2.3:99/', 'http://192.168.1.77/', 'http://192.168.2.1/', 'http://[::1]/', 'https://[::1]:8443/',
  'http://[fe80::abcd]/', 'http://[fe80::1%25eth0]/', 'http://[fe80::1%25other]/', 'http://bücher.example/',
  'http://BÜCHER.example/', 'http://www.xn--bcher-kva.example/', 'http://example.net/', 'http://１２７.0.0.1/',
  'http://127.0.0.1:0/', 'http://host:80/', 'https://host/', 'http://host:99999/', 'http://host:x/', 'http://[::1/',
  'http://[::ffff:10.1.1.1]/', 'http://user:pw@example.com@evil.example/', 'http://%65xample.com/', 'ws://host/',
  'wss://host:443/', 'ftp://host/', 'http://istanbul.example/', 'http://xn--istanbul-o0e.example/', 'example.com',
  'http://[v1.x]/', 'http://[1.2.3.4]/', 'http://a]b/', 'http://℀.example/',
];

test('no_proxy matching for many patterns', { skip: SKIP }, () => {
  const rules = RULES.filter((r) => { try { new NoProxy(r); return true; } catch { return false; } });
  const expected = python(`${PRELUDE}
out([[NoProxy(r).matches(u) for u in inp["urls"]] for r in inp["rules"]])`, { rules, urls: URLS });
  rules.forEach((r, i) => {
    const noProxy = new NoProxy(r);
    URLS.forEach((u, j) => assert.strictEqual(noProxy.matches(u), expected[i][j], `${JSON.stringify(r)} ${u}`));
  });
  const all = [new NoProxy(null), new NoProxy(''), new NoProxy('*'), new NoProxy([])];
  assert.deepStrictEqual(all.map((n) => n.bool()), [false, false, true, false]);
});

const TRICKY = [
  'http://h.example\\a', 'http://a.example\\@b.example/', ' \thttp://h.ex\tample/a/./b/../c \x00', 'http://h?q',
  'http://h#f', 'HTTP://H/a/%2e%2E/b', 'http://h/a/b/..', 'http://h/a/b/.', 'https://h/./', 'ws://h/a/../../..',
  'ftp://h\\x/../y', 'mailto:a@b', 'http:/relative/../x', 'http://h/a/.hidden/..x', 'http://h/a?x=/../y#/../z',
  'http://[::ffff:7f00:1]:8080/p', 'http://user@[::ffff:127.0.0.1]/', 'http://[::ffff:7f00:1%25eth0]/',
  'http://[::1]/', 'http://[::ffff:zz]/', 'http://[::ffff:1.2.3.4]x/', '//[::ffff:1.2.3.4]/', 'http://[v1.a]/',
  'http://[::ffff:1.2.3.4', 'http://a.example:8080/x', 'http://%41.example/', 'http://u:p@[fe80::1%25Eth0]:1/',
  'http://[fe80::1%25Eth0]x:1/', 'HTTP://User@EXAMPLE.com:80', 'http://example.com:+80/', 'http://example.com:０/',
  'http://ex%zzample/', 'http://℀.example/', 'http://ｅｘａｍｐｌｅ.com/', 'h://a@b@c:5', 'a:b', '1http://x',
];

test('withScheme, browserUrl, httpUrl and host on tricky URLs', { skip: SKIP }, () => {
  const expected = python(`${PRELUDE}
out({"scheme": each(with_scheme, inp), "browser": each(_browserUrl, inp), "http": each(_httpUrl, inp),
     "host": each(lambda u: _host(urlsplit(u).netloc), inp)})`, TRICKY);
  compare(TRICKY, each(withScheme, TRICKY), expected.scheme);
  compare(TRICKY, each(browserUrl, TRICKY), expected.browser);
  compare(TRICKY, each(httpUrl, TRICKY), expected.http);
  compare(TRICKY, each((u) => host(urlsplit(u).netloc), TRICKY), expected.host);
});

test('urlsplit (lib/urlsplit.js) parts as Python reads them', { skip: SKIP }, () => {
  const urls = [...TRICKY, ...URLS];
  const expected = python(`${PRELUDE}
def parts(u):
    p = urlsplit(u)
    try: port = p.port
    except ValueError: port = "ValueError"
    return [p.scheme, p.netloc, p.path, p.query, p.fragment, p.username, p.password, p.hostname, port]
out(each(parts, inp))`, urls);
  compare(urls, each((u) => {
    const p = urlsplit(u);
    let port;
    try { port = p.port; } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      port = 'ValueError';
    }
    return [p.scheme, p.netloc, p.path, p.query, p.fragment, p.username, p.password, p.hostname, port];
  }, urls), expected);
});

test('no_proxy host names and IP addresses as Python reads them', { skip: SKIP }, () => {
  const hosts = ['Example.COM..', 'BÜCHER.example.', 'ｅｘａｍｐｌｅ.com', 'İstanbul.example', '', 'xn--bcher-kva.example'];
  const expected = python(`${PRELUDE}\nout(each(no_proxy_host, inp))`, hosts);
  compare(hosts, each(noProxyHost, hosts), expected);
  const addresses = ['1.2.3.4', '01.2.3.4', '1.2.3', '256.1.1.1', '::', '::1', '1::', '1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7::',
    '::2:3:4:5:6:7:8', '1:2:3:4:5:6:7:8:9', '1::2::3', ':1::2', '1::2:', '::ffff:1.2.3.4', '::FFFF:7F00:1',
    '0:0:0:0:0:ffff:1.2.3.4', '1:0:0:2:0:0:0:3', '1:0:0:2:0:0:3:4', 'fe80::1%eth0', 'fe80::1%', 'fe80::1%a%b',
    '12345::', 'g::', '1.2.3.4%x', '::1.2.3.4', '1:2:3:4:5:6:1.2.3.4', '١.2.3.4', 'a'.repeat(46)];
  const pyAddresses = python(`${PRELUDE}\nout(each(lambda a: str(ipaddress.ip_address(a)), inp))`, addresses);
  compare(addresses, each((a) => String(py.ipAddress(a)), addresses), pyAddresses);
  const networks = ['10.0.0.0/8', '10.1.2.3/8', '10.0.0.0/255.0.0.0', '10.0.0.0/0.0.0.255', '10.0.0.0/255.0.255.0',
    '1.2.3.4/32', '1.2.3.4/33', '1.2.3.4/', '1.2.3.4/a', '::1/128', 'fe80::1%eth0/64', 'fe80::%eth0/64', '::/0',
    '::ffff:1.2.3.4/120', '2001:db8::1/ffff::', '1/2/3', '０.0.0.0/8'];
  const pyNetworks = python(`${PRELUDE}\nout(each(lambda n: str(ipaddress.ip_network(n, strict=False)), inp))`, networks);
  compare(networks, each((n) => String(py.ipNetwork(n, false)), networks), pyNetworks);
});

test('Python value formatting helpers', { skip: SKIP }, () => {
  const floats = [0, 1, 1.5, 1e16, 1.5e16, 123456789012345680, 1e-4, 1e-5, 0.1, 1 / 3, 4102444800.123456, 1e22, -2.5e-7,
    5e-324, 1.7976931348623157e308];
  const expected = python(`${PRELUDE}\nout([repr(float(f)) for f in inp])`, floats);
  assert.deepStrictEqual(floats.map(py.floatRepr), expected);
  assert.strictEqual(py.floatRepr(-0), '-0.0');
  const texts = ['a', "it's", 'say "hi"', 'both \'"', 'tab\tnl\n\\', '\x00\x7f\x85\u00a0\u2028', 'é😀', '\ud800'];
  const reprs = python(`${PRELUDE}\nout([repr(t) for t in inp])`, texts);
  assert.deepStrictEqual(texts.map(py.repr), reprs);
  const splits = ['  a  b\tc \u3000d\x1c ', 'a b c d e f g h  ', '', '   '];
  const pySplits = python(`${PRELUDE}\nout([[t.split(), t.split(None, 2)] for t in inp])`, splits);
  assert.deepStrictEqual(splits.map((t) => [py.splitWhitespace(t), py.splitWhitespace(t, 2)]), pySplits);
});
