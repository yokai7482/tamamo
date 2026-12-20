'use strict';
// Error classes (the Python names), timeouts, AbortSignal cancellation, closing a session.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const native = require('../lib/native');
const tamamo = require('..');
const h = require('./helpers');

const { Session } = tamamo;

let https;
let session;

before(async () => {
  https = await h.startHttps();
  session = new Session({ profile: 'chrome_160', verify: h.CA });
});

after(async () => {
  await session.close();
  await https.close();
});

test('the error classes form the Python hierarchy', () => {
  const e = tamamo;
  assert.ok(new e.RequestError('x') instanceof e.TLSClientError);
  assert.ok(new e.SessionConfigurationError('x') instanceof e.TLSClientError);
  assert.ok(new e.ReadTimeout('x') instanceof e.Timeout);
  assert.ok(new e.ConnectTimeout('x') instanceof e.Timeout);
  assert.ok(new e.ConnectTimeout('x') instanceof e.ConnectError);
  assert.ok(new e.ProxyError('x') instanceof e.ConnectError);
  assert.ok(new e.TLSError('x') instanceof e.ConnectError);
  assert.ok(new e.WebSocketClosed('x') instanceof e.ConnectionClosed);
  assert.ok(new e.WebSocketHandshakeError('x') instanceof e.WebSocketError);
  assert.ok(new e.TLSClientError('x') instanceof Error);
  assert.equal(new e.ReadTimeout('x').name, 'ReadTimeout');
});

test('an unknown profile is a SessionConfigurationError with suggestions', () => {
  assert.throws(() => new Session({ profile: 'chrome_9999' }), (error) => error instanceof tamamo.SessionConfigurationError
    && /unknown client_identifier 'chrome_9999'; did you mean: .*chrome_160/.test(error.message));
  assert.throws(() => new Session({ profile: 'chrome_160', clientOs: 'beos' }), tamamo.SessionConfigurationError);
  assert.throws(() => new Session({ profile: 'chrome_160', httpVersion: '4' }), tamamo.SessionConfigurationError);
});

test('an unknown option is a TypeError that names the right one', async () => {
  assert.throws(() => new Session({ proxies: {} }), /unexpected option "proxies": tamamo takes one proxy URL/);
  assert.throws(() => new Session({ profil: 'chrome_160' }), /did you mean "profile"/);
  await assert.rejects(session.get(`${https.url}/echo`, { allowRedirect: false }), /did you mean "allowRedirects"/);
});

test('timeouts end in the matching Timeout class', async () => {
  await assert.rejects(session.get(`${https.url}/slow?ms=3000`, { timeout: 300 }), (error) => {
    assert.ok(error instanceof tamamo.Timeout);
    assert.equal(error.kind, 'timeout');
    assert.equal(error.method, 'GET');
    assert.ok(error.elapsed >= 250 && error.elapsed < 2000, `elapsed ${error.elapsed} ms`);
    return true;
  });
  await assert.rejects(session.get(`${https.url}/slow?ms=3000`, { timeout: { read: 300 } }), tamamo.ReadTimeout);
  const quick = new Session({ profile: 'chrome_160', verify: h.CA, timeout: 300 });
  try {
    const started = performance.now();
    await assert.rejects(quick.get(`${https.url}/slow?ms=3000`), tamamo.Timeout);
    assert.ok(performance.now() - started < 2000);
  } finally {
    await quick.close();
  }
});

test('connection errors: refused, TLS verification, body too large', async () => {
  await assert.rejects(session.get('http://127.0.0.1:1/'), (error) => error instanceof tamamo.ConnectError
    && error.kind === 'connect');
  const untrusting = new Session({ profile: 'chrome_160' });
  try {
    await assert.rejects(untrusting.get(`${https.url}/echo`), (error) => error instanceof tamamo.TLSError
      && /certificate/.test(error.message));
  } finally {
    await untrusting.close();
  }
  const insecure = new Session({ profile: 'chrome_160', verify: false });
  try {
    assert.equal((await insecure.get(`${https.url}/echo`)).status, 200);
  } finally {
    await insecure.close();
  }
  await assert.rejects(session.get(`${https.url}/size?bytes=100000`, { maxContentSize: 1000 }), tamamo.ResponseTooLarge);
});

test('an invalid URL or header is an InvalidRequestError', async () => {
  await assert.rejects(session.get('not a url'), tamamo.InvalidRequestError);
  await assert.rejects(session.get(`${https.url}/echo`, { headers: { 'Bad\nName': 'x' } }), tamamo.InvalidRequestError);
});

test('AbortSignal cancels a request in flight', async () => {
  const controller = new AbortController();
  const started = performance.now();
  setTimeout(() => controller.abort(), 200);
  await assert.rejects(session.get(`${https.url}/slow?ms=5000`, { signal: controller.signal }), (error) => {
    assert.ok(error instanceof tamamo.RequestCancelled);
    assert.equal(error.kind, 'cancelled');
    assert.equal(error.cause.name, 'AbortError');
    return true;
  });
  const took = performance.now() - started;
  assert.ok(took < 1500, `cancelled after ${Math.round(took)} ms`);
  const stats = native.debugStats();
  assert.equal(stats.inflight, 0);
  assert.equal(stats.tombstones, 0);
  // the session keeps working
  assert.equal((await session.get(`${https.url}/echo`)).status, 200);
});

test('an aborted signal rejects before sending; AbortSignal.timeout works too', async () => {
  const before = https.seen.length;
  await assert.rejects(session.get(`${https.url}/echo`, { signal: AbortSignal.abort('stop') }), (error) =>
    error instanceof tamamo.RequestCancelled && error.cause === 'stop');
  assert.equal(https.seen.length, before);
  await assert.rejects(session.get(`${https.url}/slow?ms=5000`, { signal: AbortSignal.timeout(150) }),
    tamamo.RequestCancelled);
});

test('AbortSignal also ends a streamed body', async () => {
  const controller = new AbortController();
  const response = await session.get(`${https.url}/stream?chunks=100&ms=50`, { stream: true, signal: controller.signal });
  const reading = (async () => {
    const parts = [];
    for await (const chunk of response) parts.push(chunk);
    return parts;
  })();
  setTimeout(() => controller.abort(), 200);
  await assert.rejects(reading, tamamo.RequestCancelled);
  assert.equal(native.debugStats().streams, 0);
});

test('session.close() cancels running requests and frees the native session', async () => {
  const s = new Session({ profile: 'chrome_160', verify: h.CA });
  assert.equal((await s.get(`${https.url}/echo`)).status, 200);
  const id = s._sessionId;
  assert.ok(native.debugStats().sessions.includes(id));
  const pending = s.get(`${https.url}/slow?ms=5000`);
  await h.sleep(100);
  const started = performance.now();
  await s.close(100);
  assert.ok(performance.now() - started < 1500);
  await assert.rejects(pending, tamamo.RequestCancelled);
  assert.equal(s.closed, true);
  assert.ok(!native.debugStats().sessions.includes(id));
  await assert.rejects(s.get(`${https.url}/echo`), (error) => error instanceof tamamo.SessionConfigurationError
    && /session is closed/.test(error.message));
  await s.close(); // a second close is a no-op
});

test('session.close() waits for running requests within the grace period', async () => {
  const s = new Session({ profile: 'chrome_160', verify: h.CA });
  const pending = s.get(`${https.url}/slow?ms=300`);
  await h.sleep(50);
  await s.close(5000);
  assert.equal((await pending).status, 200);
});

test('retries: a 503 is retried, attempts counted', async () => {
  const s = new Session({ profile: 'chrome_160', verify: h.CA, retries: { total: 2, backoff: 10, statuses: [503] } });
  try {
    const before = https.seen.length;
    const response = await s.get(`${https.url}/status?code=503`);
    assert.equal(response.status, 503);
    assert.equal(response.attempts, 3);
    assert.equal(https.seen.length - before, 3);
  } finally {
    await s.close();
  }
});
