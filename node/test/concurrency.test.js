'use strict';
// Requests run as native async calls: hundreds at once, not limited by libuv's thread pool,
// and the event loop stays free while they wait.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const native = require('../lib/native');
const tamamo = require('..');
const h = require('./helpers');

const { Session } = tamamo;

let plain;
let https;
let slow;

before(async () => {
  plain = await h.startHttp();
  https = await h.startHttps();
  // every request waits 500 ms before its answer: N parallel requests take ~500 ms in total
  // only if all N are in flight at once
  slow = http.createServer((req, res) => {
    setTimeout(() => res.end(req.url), 500);
  });
  slow.keepAliveTimeout = 60000;
  await new Promise((resolve) => { slow.listen({ port: 0, host: '127.0.0.1', backlog: 4096 }, resolve); });
});

after(async () => {
  await plain.close();
  await https.close();
  slow.closeAllConnections();
  await new Promise((resolve) => { slow.close(resolve); });
});

/** The largest gap between ticks of a 10 ms interval while fn runs. */
async function lagDuring(fn) {
  let last = performance.now();
  let worst = 0;
  const timer = setInterval(() => {
    const now = performance.now();
    worst = Math.max(worst, now - last - 10);
    last = now;
  }, 10);
  try {
    const value = await fn();
    return [value, worst];
  } finally {
    clearInterval(timer);
  }
}

test('300 parallel requests to a 500 ms endpoint finish together', async () => {
  const session = new Session({ profile: 'chrome_160' });
  try {
    const url = `http://127.0.0.1:${slow.address().port}`;
    const started = performance.now();
    const [responses, lag] = await lagDuring(() => Promise.all(
      Array.from({ length: 300 }, (_, i) => session.get(`${url}/r${i}`)),
    ));
    const took = performance.now() - started;
    assert.equal(responses.length, 300);
    responses.forEach((response, i) => assert.equal(response.content.toString(), `/r${i}`));
    // libuv's 4 threads would need 75 rounds of 500 ms
    assert.ok(took < 3000, `300 parallel requests took ${Math.round(took)} ms`);
    assert.ok(lag < 200, `event loop lag ${Math.round(lag)} ms`);
    process.stdout.write(`# 300 parallel x 500 ms endpoint: ${Math.round(took)} ms, event loop lag ${Math.round(lag)} ms\n`);
  } finally {
    await session.close();
  }
});

test('1000 parallel requests over one HTTP/2 connection all complete', async () => {
  // HTTP/2 multiplexes them on one connection; over HTTP/1.1 each would be a connection of
  // its own, and a Windows listener refuses connections past its accept backlog (~200)
  const session = new Session({ profile: 'chrome_160', verify: h.CA });
  try {
    const started = performance.now();
    const [responses, lag] = await lagDuring(() => Promise.all(
      Array.from({ length: 1000 }, (_, i) => session.get(`${https.url}/echo?i=${i}`)),
    ));
    const took = performance.now() - started;
    assert.equal(responses.filter((r) => r.status === 200 && r.httpVersion === '2').length, 1000);
    assert.equal((await responses[999].json()).url, '/echo?i=999');
    assert.equal(native.debugStats().inflight, 0);
    process.stdout.write(`# 1000 parallel over HTTP/2: ${Math.round(took)} ms, event loop lag ${Math.round(lag)} ms\n`);
  } finally {
    await session.close();
  }
});

test('the event loop keeps ticking during a slow response', async () => {
  const session = new Session({ profile: 'chrome_160', verify: h.CA });
  try {
    let ticks = 0;
    const timer = setInterval(() => { ticks += 1; }, 10);
    const [response, lag] = await lagDuring(() => session.get(`${https.url}/slow?ms=1000`));
    clearInterval(timer);
    assert.equal(response.status, 200);
    assert.ok(ticks >= 50, `only ${ticks} ticks of 10 ms in a 1 s request`);
    assert.ok(lag < 100, `event loop lag ${Math.round(lag)} ms`);
  } finally {
    await session.close();
  }
});

test('requests and file system work share no thread pool', async () => {
  // more slow requests than libuv threads: fs calls (libuv pool) still answer at once
  const session = new Session({ profile: 'chrome_160' });
  const fs = require('node:fs/promises');
  try {
    const url = `http://127.0.0.1:${slow.address().port}`;
    const pending = Promise.all(Array.from({ length: 16 }, (_, i) => session.get(`${url}/fs${i}`)));
    await h.sleep(50);
    const started = performance.now();
    await Promise.all(Array.from({ length: 8 }, () => fs.stat(__filename)));
    const took = performance.now() - started;
    assert.ok(took < 200, `fs.stat waited ${Math.round(took)} ms`);
    assert.equal((await pending).length, 16);
  } finally {
    await session.close();
  }
});
