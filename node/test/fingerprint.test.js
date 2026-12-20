'use strict';
// The binding passes the profile through: the ClientHello a raw TLS server on loopback sees
// from Node equals the one the Python package sends for the same profile, and describe()
// agrees with Python's tamamo.describe().

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const tamamo = require('..');
const h = require('./helpers');

const { Session } = tamamo;

let recorder;
let havePython;

before(async () => {
  recorder = await h.startHelloRecorder();
  havePython = await h.pythonAvailable();
});

after(async () => {
  await recorder.close();
});

/** The ClientHello a request from fn sends to the recorder (the request itself fails). */
async function helloOf(fn) {
  const seen = recorder.next();
  const sending = Promise.resolve().then(fn).catch(() => {});
  const hello = await seen;
  await sending;
  return hello;
}

/** Fields of a ClientHello that do not change between connections. */
function stable(message) {
  const hello = h.parseHello(message);
  const grease = (value) => (value & 0x0f0f) === 0x0a0a && (value >> 8) === (value & 0xff);
  return {
    ja4: h.ja4(message),
    ciphers: hello.ciphers.filter((c) => !grease(c)),
    // Chrome shuffles its extensions per connection: compare them as a set
    extensions: hello.extensions.filter((e) => !grease(e)).sort((a, b) => a - b),
    alpn: hello.alpn,
    versions: hello.versions,
    sigAlgs: hello.sigAlgs.filter((v) => !grease(v)),
    sni: hello.sni,
  };
}

for (const profile of ['chrome_160', 'firefox_147']) {
  test(`${profile}: the ClientHello from Node equals the one from Python`, async (t) => {
    if (!havePython) return t.skip('python with the tamamo package is not available');
    const url = `https://localhost:${recorder.port}/`;
    const session = new Session({ profile, timeout: 5000 });
    let fromNode;
    try {
      fromNode = stable(await helloOf(() => session.get(url)));
    } finally {
      await session.close();
    }
    const fromPython = stable(await helloOf(() => h.python([
      'import tamamo',
      `s = tamamo.Session(client_identifier=${JSON.stringify(profile)}, timeout=5)`,
      'try:',
      `    s.get(${JSON.stringify(url)})`,
      'except tamamo.TLSClientError:',
      '    pass',
      's.close()',
    ].join('\n'))));
    assert.deepEqual(fromNode, fromPython);
    assert.equal(fromNode.sni, true);
    assert.deepEqual(fromNode.alpn, ['h2', 'http/1.1']);
  });
}

test('chrome_160 has the JA4 Python reports, and describe() matches tamamo.describe()', async (t) => {
  if (!havePython) return t.skip('python with the tamamo package is not available');
  const fromPython = JSON.parse(await h.python([
    'import json, tamamo',
    'd = tamamo.describe("chrome_160")',
    // not JA3: Chrome shuffles its extensions, so JA3 changes with every connection
    'keys = ("ja4", "akamai_fingerprint", "user_agent", "http_version", "alpn_offered", "header_order")',
    'print(json.dumps({k: d[k] for k in keys}))',
  ].join('\n')));
  const fromNode = await tamamo.describe('chrome_160');
  // describe() returns the native report as is, with Python's snake_case keys
  for (const key of Object.keys(fromPython)) assert.deepEqual(fromNode[key], fromPython[key], key);

  const session = new Session({ profile: 'chrome_160', timeout: 5000 });
  try {
    const seen = stable(await helloOf(() => session.get(`https://localhost:${recorder.port}/`)));
    assert.equal(seen.ja4, fromPython.ja4);
  } finally {
    await session.close();
  }
});

test('two profiles send different ClientHellos', async () => {
  const hellos = [];
  for (const profile of ['chrome_160', 'firefox_147']) {
    const session = new Session({ profile, timeout: 5000 });
    try {
      hellos.push(stable(await helloOf(() => session.get(`https://localhost:${recorder.port}/`))));
    } finally {
      await session.close();
    }
  }
  assert.notEqual(hellos[0].ja4, hellos[1].ja4);
});
