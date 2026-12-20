'use strict';
// The process around the native library: it stays loaded while threads come and go, the
// process exits with native work in flight, threads are not starved, chunks are not cloned
// whole, and dropped streams are collected. Most cases run in a child process
// (test/fixtures/child.js), because what they check is how a process ends.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const path = require('node:path');
const { spawn } = require('node:child_process');
const native = require('../lib/native');
const { Session } = require('..');
const h = require('./helpers');

const CHILD = path.join(__dirname, 'fixtures', 'child.js');

/** Runs the child in mode; resolves with { code, signal, ms, stdout, stderr } (killed after limitMs). */
function child(mode, { limitMs = 20000, nodeArgs = [] } = {}) {
  return new Promise((resolve) => {
    const started = performance.now();
    const proc = spawn(process.execPath, [...nodeArgs, CHILD, mode], { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    proc.stdout.on('data', (data) => { stdout += data; });
    proc.stderr.on('data', (data) => { stderr += data; });
    let killed = false;
    const timer = setTimeout(() => { killed = true; proc.kill(); }, limitMs);
    proc.on('exit', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, killed, ms: performance.now() - started, stdout, stderr });
    });
  });
}

function describe(result) {
  return `exit ${result.code}${result.signal ? ` (${result.signal})` : ''}${result.killed ? ' (killed: still running)' : ''}`
    + ` after ${Math.round(result.ms)} ms\n${result.stderr.slice(-2000)}`;
}

// ---- M1: the library is never unloaded ----

test('the native library stays loaded when every reference to it is released', async () => {
  // FreeLibrary / dlclose until the reference count would reach zero, then a call: a
  // library that is not pinned is gone by then and the process crashes
  const result = await child('unload');
  assert.equal(result.code, 0, describe(result));
  assert.equal(JSON.parse(result.stdout.trim()).inflight, 0);
});

test('a process with native work on every kind of thread exits cleanly', async () => {
  // the completion thread, pool threads (streamed responses, uploads) and 1000 requests on
  // Go threads, then the end of the program: no crash while the isolates go away
  for (let round = 0; round < 2; round++) {
    const results = await Promise.all(Array.from({ length: 3 }, () => child('requests')));
    for (const result of results) assert.equal(result.code, 0, describe(result));
  }
});

// ---- M2: exit with a thread blocked in a native write ----

for (const [mode, code, what] of [
  ['upload:exit', 0, 'process.exit() while a streamed upload waits for a server that does not read'],
  ['upload:throw', 1, 'an uncaught exception while a streamed upload waits for a server that does not read'],
  ['ws:exit', 0, 'process.exit() while a WebSocket write without a time limit waits'],
  ['ws:throw', 1, 'an uncaught exception while a WebSocket write without a time limit waits'],
]) {
  test(`the process ends: ${what}`, async () => {
    const result = await child(mode, { limitMs: 15000 });
    assert.equal(result.killed, false, describe(result));
    assert.equal(result.code, code, describe(result));
    assert.ok(result.ms < 5000, describe(result));
  });
}

// ---- M3: upload chunks that are views of a larger buffer ----

test('upload chunks that are views of one large buffer are not copied whole', async () => {
  const server = http.createServer((req, res) => {
    let n = 0;
    req.on('data', (chunk) => { n += chunk.length; });
    req.on('end', () => res.end(String(n)));
  });
  await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  const session = new Session({ profile: 'chrome_160' });
  try {
    const big = Buffer.alloc(64 * 1024 * 1024, 7);
    async function* slices() { for (let i = 0; i < big.length; i += 65536) yield big.subarray(i, i + 65536); }
    const rss = process.memoryUsage().rss;
    const started = performance.now();
    const response = await session.post(`http://127.0.0.1:${server.address().port}/`, { body: slices() });
    assert.equal(await response.text(), String(big.length));
    const took = performance.now() - started;
    const grown = process.memoryUsage().rss - rss;
    // a structured clone of each view copied the whole 64 MiB: 1024 x 64 MiB, ~25 s
    assert.ok(took < 5000, `64 MiB in 64 KiB views took ${Math.round(took)} ms`);
    assert.ok(grown < 256 * 1024 * 1024, `RSS grew by ${Math.round(grown / 1048576)} MiB`);
  } finally {
    await session.close();
    server.close();
  }
});

// ---- S1: streams dropped without close() ----

test('streamed responses dropped without close() are collected and their streams closed', async () => {
  const result = await child('gc', { nodeArgs: ['--expose-gc'] });
  assert.equal(result.code, 0, describe(result));
  const counts = JSON.parse(result.stdout.trim());
  assert.equal(counts.opened, 20);
  assert.equal(counts.streams, 0, `native streams left open: ${result.stdout}`);
  assert.equal(counts.tracked, 0);
});

// ---- S2: blocked writes do not starve short calls ----

test('closing a stream is not delayed by uploads that hold every pool thread', async () => {
  const server = http.createServer((req, res) => {
    if (req.url.startsWith('/up')) { req.pause(); return; } // never reads the body
    res.writeHead(200);
    res.write('hello'); // the body stays open
  });
  server.keepAliveTimeout = 60000;
  await new Promise((resolve) => { server.listen({ port: 0, host: '127.0.0.1', backlog: 1024 }, resolve); });
  const base = `http://127.0.0.1:${server.address().port}`;
  const session = new Session({ profile: 'chrome_160' });
  try {
    const download = await session.get(`${base}/dl`, { stream: true });
    async function* endless() { for (;;) yield Buffer.alloc(1 << 20, 1); }
    const uploads = Array.from({ length: 70 }, (_, i) => session.post(`${base}/up${i}`, { body: endless() }).catch(() => null));
    // until the writes of 64 uploads (every pool thread) wait on the server
    for (let i = 0; i < 100 && native.debugStats().uploads < 70; i++) await h.sleep(50);
    await h.sleep(500);
    const started = performance.now();
    await download.close();
    const took = performance.now() - started;
    assert.ok(took < 1000, `response.close() took ${Math.round(took)} ms`);
    await session.close(0);
    await Promise.all(uploads);
  } finally {
    await session.close(0);
    server.closeAllConnections();
    server.close();
  }
});
