'use strict';
// Streamed responses (stream: true) and streamed request bodies (Readable, async iterables,
// web ReadableStream, large Blobs).

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { Readable } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const { Writable } = require('node:stream');
const native = require('../lib/native');
const tamamo = require('..');
const h = require('./helpers');

const { Session } = tamamo;

let https;
let plain;
let session;

before(async () => {
  https = await h.startHttps();
  plain = await h.startHttp();
  session = new Session({ profile: 'chrome_160', verify: h.CA });
});

after(async () => {
  await session.close();
  await https.close();
  await plain.close();
});

for (const [label, base] of [['HTTP/2', () => https.url], ['HTTP/1.1', () => plain.url]]) {
  test(`streamed download arrives chunk by chunk (${label})`, async () => {
    const started = performance.now();
    const response = await session.get(`${base()}/stream?chunks=5&ms=150`, { stream: true });
    assert.equal(response.status, 200);
    assert.ok(performance.now() - started < 500, 'headers come before the body is complete');
    assert.equal(response.bodyUsed, false);
    const arrivals = [];
    const parts = [];
    for await (const chunk of response) {
      assert.ok(Buffer.isBuffer(chunk));
      arrivals.push(performance.now() - started);
      parts.push(chunk);
    }
    assert.equal(Buffer.concat(parts).toString(), [0, 1, 2, 3, 4].map((i) => `chunk ${i}\n`).join(''));
    assert.ok(arrivals.length >= 3, `chunks arrive separately (${arrivals.length})`);
    assert.ok(arrivals[arrivals.length - 1] - arrivals[0] > 300, 'the last chunk comes later than the first');
    assert.equal(response.bodyUsed, true);
  });
}

test('a streamed response can be read whole, as text or as a Readable', async () => {
  let response = await session.get(`${https.url}/stream?chunks=3&ms=10`, { stream: true });
  assert.throws(() => response.content, tamamo.StreamClosed);
  assert.equal(await response.text(), 'chunk 0\nchunk 1\nchunk 2\n');
  assert.equal(response.content.toString(), 'chunk 0\nchunk 1\nchunk 2\n');

  response = await session.get(`${https.url}/size?bytes=300000`, { stream: true });
  let total = 0;
  await pipeline(response.stream(), new Writable({
    write(chunk, encoding, callback) { total += chunk.length; callback(); },
  }));
  assert.equal(total, 300000);

  response = await session.get(`${plain.url}/stream?chunks=4&ms=10`, { stream: true });
  const texts = [];
  for await (const text of response.iterText(3)) texts.push(text);
  assert.equal(texts.join(''), 'chunk 0\nchunk 1\nchunk 2\nchunk 3\n');
});

test('leaving the loop early closes the native stream', async () => {
  const response = await session.get(`${https.url}/stream?chunks=50&ms=20`, { stream: true });
  for await (const chunk of response) {
    assert.ok(chunk.length > 0);
    break;
  }
  assert.equal(response.bodyUsed, true);
  assert.equal(native.debugStats().streams, 0);
  await assert.rejects(response.bytes(), tamamo.StreamClosed);
});

test('response.close() releases an unread stream', async () => {
  const response = await session.get(`${https.url}/stream?chunks=50&ms=20`, { stream: true });
  assert.equal(native.debugStats().streams, 1);
  await response.close();
  assert.equal(native.debugStats().streams, 0);
});

async function* generated() {
  for (let i = 0; i < 5; i += 1) {
    yield Buffer.from(`part${i};`);
    await h.sleep(20);
  }
}

for (const [label, base] of [['HTTP/2', () => https.url], ['HTTP/1.1', () => plain.url]]) {
  test(`streamed upload from an async generator (${label})`, async () => {
    const response = await session.post(`${base()}/echo`, { body: generated() });
    const seen = await response.json();
    assert.equal(seen.body, 'part0;part1;part2;part3;part4;');
    if (label === 'HTTP/1.1') assert.equal(seen.headers['transfer-encoding'], 'chunked');
    assert.equal(seen.headers['content-type'], 'application/octet-stream');
  });
}

test('streamed upload from a Readable with a known length', async () => {
  const data = Buffer.alloc(3 * 1024 * 1024, 'z');
  const source = Readable.from((function* chunks() {
    for (let i = 0; i < data.length; i += 65536) yield data.subarray(i, i + 65536);
  })());
  const response = await session.post(`${plain.url}/echo`, {
    body: source, headers: { 'Content-Length': String(data.length), 'Content-Type': 'application/x-test' },
  });
  const seen = await response.json();
  assert.equal(seen.bodyLength, data.length);
  assert.equal(seen.headers['content-length'], String(data.length));
  assert.equal(seen.headers['transfer-encoding'], undefined);
  assert.equal(seen.headers['content-type'], 'application/x-test');
  assert.equal(native.debugStats().uploads, 0);
});

test('streamed upload from a web ReadableStream and a large Blob', async () => {
  const web = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('web '));
      controller.enqueue(new TextEncoder().encode('stream'));
      controller.close();
    },
  });
  let seen = await (await session.post(`${https.url}/echo`, { body: web })).json();
  assert.equal(seen.body, 'web stream');
  const blob = new Blob([Buffer.alloc(2 * 1024 * 1024, 'b')], { type: 'application/x-blob' });
  seen = await (await session.post(`${https.url}/echo`, { body: blob })).json();
  assert.equal(seen.bodyLength, 2 * 1024 * 1024);
  assert.equal(seen.headers['content-type'], 'application/x-blob');
});

test('a failing upload source rejects the request with its error', async () => {
  async function* broken() {
    yield Buffer.from('start');
    throw new Error('source broke');
  }
  await assert.rejects(session.post(`${plain.url}/echo`, { body: broken() }), /source broke/);
  assert.equal(native.debugStats().uploads, 0);
});
