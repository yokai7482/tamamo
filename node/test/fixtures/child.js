'use strict';
// Child processes of test/lifecycle.test.js: process exit and teardown with native work
// in flight. Usage: node child.js <mode>; prints one JSON line of results where useful.
// Without a mode (node --test runs every file under test/) it does nothing.

const http = require('node:http');
const native = require('../../lib/native');
const { Session, WebSocket } = require('../..');

const mode = process.argv[2];

function listen(server) {
  return new Promise((resolve) => {
    server.listen({ port: 0, host: '127.0.0.1', backlog: 1024 }, () => resolve(`http://127.0.0.1:${server.address().port}`));
  });
}

const modes = {
  // many native calls on many Go threads (1000 parallel requests over HTTP/2), threads of
  // every kind of this package (completion thread, pool threads: streamed responses and
  // uploads), then a natural exit: the library must stay loaded while the isolates go away
  async requests() {
    const h = require('../helpers');
    const https = await h.startHttps();
    const session = new Session({ profile: 'chrome_160', verify: h.CA });
    try {
      await Promise.all(Array.from({ length: 1000 }, async (_, i) => {
        const url = `${https.url}/echo?i=${i}`;
        if (i % 50 === 0) {
          const response = await session.get(url, { stream: true });
          await response.close();
        } else if (i % 50 === 1) {
          async function* chunks() { yield Buffer.from('a'); yield Buffer.from('b'); }
          await (await session.post(url, { body: chunks() })).text();
        } else {
          await (await session.get(url)).text();
        }
      }));
    } finally {
      await session.close();
      await https.close();
    }
  },

  // releases every reference to the loaded library that the system call allows, then calls
  // it: a library that is not pinned is unloaded by then and the call crashes the process
  async unload() {
    const koffi = require('koffi');
    const { file } = native.native();
    if (process.platform === 'win32') {
      const kernel32 = koffi.load('kernel32.dll');
      const GetModuleHandleW = kernel32.func('void *__stdcall GetModuleHandleW(const char16_t *name)');
      const FreeLibrary = kernel32.func('int __stdcall FreeLibrary(void *module)');
      const module = GetModuleHandleW(file);
      if (!module) throw new Error('library not loaded');
      for (let i = 0; i < 16; i++) FreeLibrary(module);
    } else {
      const names = process.platform === 'darwin' ? ['/usr/lib/libSystem.B.dylib'] : ['libdl.so.2', 'libc.so.6'];
      const libc = koffi.load(names.find((name) => { try { koffi.load(name); return true; } catch { return false; } }));
      const dlopen = libc.func('void *dlopen(const char *file, int mode)');
      const dlclose = libc.func('int dlclose(void *handle)');
      const RTLD_NOLOAD = process.platform === 'darwin' ? 0x10 : 0x4;
      const handle = dlopen(file, 0x2 | RTLD_NOLOAD);
      if (!handle) throw new Error('library not loaded');
      for (let i = 0; i < 16; i++) dlclose(handle);
    }
    await new Promise((resolve) => { setTimeout(resolve, 200); }); // the Go runtime's threads run
    console.log(JSON.stringify(native.debugStats()));
  },

  // streamed responses dropped without close() (one with a signal that stays alive): the
  // session must not keep them, so that they are collected and their native streams closed.
  // Needs --expose-gc.
  async gc() {
    const h = require('../helpers');
    const server = await h.startHttp();
    const session = new Session({ profile: 'chrome_160' });
    const controller = new AbortController();
    for (let i = 0; i < 20; i++) {
      await session.get(`${server.url}/echo?i=${i}`, { stream: true, signal: i % 2 ? controller.signal : undefined });
    }
    const opened = native.debugStats().streams;
    for (let i = 0; i < 10 && native.debugStats().streams; i++) {
      global.gc();
      await new Promise((resolve) => { setTimeout(resolve, 100); });
    }
    console.log(JSON.stringify({ opened, streams: native.debugStats().streams, tracked: session._streams.size }));
    void controller;
    await session.close();
    await server.close();
  },

  // process.exit() / an uncaught exception while a thread is blocked in tamamo_upload_write
  // (the server never reads the body)
  async upload(how) {
    const server = http.createServer((req) => { req.pause(); });
    const base = await listen(server);
    const session = new Session({ profile: 'chrome_160' });
    async function* endless() { for (;;) yield Buffer.alloc(1 << 20); }
    session.post(`${base}/up`, { body: endless() }).catch(() => {});
    setTimeout(() => {
      if (how === 'throw') throw new Error('boom');
      process.exit(0);
    }, 500);
  },

  // the same with a WebSocket write that has no time limit (the server never reads)
  async ws(how) {
    const server = http.createServer();
    server.on('upgrade', (req, socket) => {
      const key = req.headers['sec-websocket-key'];
      const accept = require('node:crypto').createHash('sha1')
        .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
      socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
        + `Sec-WebSocket-Accept: ${accept}\r\n\r\n`);
      socket.pause();
    });
    const base = await listen(server);
    const session = new Session({ profile: 'chrome_160' });
    const ws = await session.websocket(base.replace('http', 'ws') + '/ws');
    if (!(ws instanceof WebSocket)) throw new Error('no WebSocket');
    const data = require('node:crypto').randomBytes(1 << 20); // not compressible
    (async () => { for (;;) await ws.send(data); })().catch(() => {});
    setTimeout(() => {
      if (how === 'throw') throw new Error('boom');
      process.exit(0);
    }, 500);
  },
};

if (mode) {
  const [name, how] = mode.split(':');
  modes[name](how).catch((error) => {
    console.error(error);
    process.exitCode = 3;
  });
}
