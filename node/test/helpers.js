'use strict';
// Local servers of the tests (loopback only): an HTTP/1.1 + HTTP/2 server over TLS and plain
// HTTP, an HTTP CONNECT proxy, a raw TLS listener that records the ClientHello, and the
// JA4 of a ClientHello. The certificates are test/fixtures (see make_certs.py there).

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const http2 = require('node:http2');
const net = require('node:net');
const path = require('node:path');
const { execFile } = require('node:child_process');

const FIXTURES = path.join(__dirname, 'fixtures');
const CA = path.join(FIXTURES, 'ca.pem');
const CERT = fs.readFileSync(path.join(FIXTURES, 'server.pem'));
const KEY = fs.readFileSync(path.join(FIXTURES, 'server-key.pem'));
const REPO = path.resolve(__dirname, '..', '..');

const sleep = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });

/** What a handler saw of one request. */
function record(req, body) {
  return {
    method: req.method,
    url: req.url,
    httpVersion: req.httpVersion,
    rawHeaders: req.rawHeaders,
    headerNames: req.rawHeaders.filter((_, i) => i % 2 === 0),
    headers: req.headers,
    body,
  };
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const parts = [];
    req.on('data', (chunk) => parts.push(chunk));
    req.on('end', () => resolve(Buffer.concat(parts)));
    req.on('error', reject);
  });
}

/**
 * The routes of the test servers:
 *   /echo                 JSON of the request (method, url, headers, body as text)
 *   /redirect?n=N         302 to /redirect?n=N-1 ... /echo
 *   /set-cookie?name=v    sets the cookie, answers JSON of the request
 *   /slow?ms=N            answers after N ms
 *   /stream?chunks=N&ms=M N chunks of "chunk i\n", M ms apart
 *   /size?bytes=N         N bytes of 'x'
 *   /status?code=N        that status
 */
function handler(seen) {
  const serve = route(seen);
  // a client that aborts (a cancelled upload) ends the request with an error: no answer then
  return (req, res) => { serve(req, res).catch(() => { res.destroy(); }); };
}

function route(seen) {
  return async (req, res) => {
    const body = await readBody(req);
    const entry = record(req, body);
    seen.push(entry);
    const url = new URL(req.url, 'http://x');
    const pathname = url.pathname;
    const json = (value, status = 200) => {
      const text = JSON.stringify(value);
      res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(text) });
      res.end(text);
    };
    const echo = () => ({
      method: req.method, url: req.url, httpVersion: req.httpVersion, headerNames: entry.headerNames,
      headers: req.headers, body: body.toString('utf8'), bodyLength: body.length,
    });
    if (pathname === '/redirect') {
      const n = Number(url.searchParams.get('n') || 1);
      res.writeHead(302, { location: n > 1 ? `/redirect?n=${n - 1}` : '/echo', 'content-length': 0 });
      res.end();
    } else if (pathname === '/set-cookie') {
      const cookies = [...url.searchParams].map(([k, v]) => `${k}=${v}; Path=/`);
      res.setHeader('set-cookie', cookies);
      json(echo());
    } else if (pathname === '/slow') {
      const ms = Number(url.searchParams.get('ms') || 1000);
      const timer = setTimeout(() => { if (!res.destroyed) json(echo()); }, ms);
      res.on('close', () => clearTimeout(timer));
    } else if (pathname === '/stream') {
      const chunks = Number(url.searchParams.get('chunks') || 5);
      const ms = Number(url.searchParams.get('ms') || 50);
      let gone = false;
      res.on('close', () => { gone = true; });
      res.writeHead(200, { 'content-type': 'text/plain' });
      for (let i = 0; i < chunks && !gone; i += 1) {
        res.write(`chunk ${i}\n`);
        await sleep(ms);
      }
      res.end();
    } else if (pathname === '/size') {
      const bytes = Number(url.searchParams.get('bytes') || 0);
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': bytes });
      res.end(Buffer.alloc(bytes, 'x'));
    } else if (pathname === '/status') {
      json(echo(), Number(url.searchParams.get('code') || 200));
    } else {
      json(echo());
    }
  };
}

function listen(server, host = '127.0.0.1') {
  // a deep backlog: the concurrency tests open a thousand connections at once
  return new Promise((resolve) => { server.listen({ port: 0, host, backlog: 4096 }, () => resolve(server.address().port)); });
}

function tracked(server) {
  const sockets = new Set();
  server.on('connection', (socket) => { sockets.add(socket); socket.on('close', () => sockets.delete(socket)); });
  server.on('secureConnection', (socket) => { sockets.add(socket); socket.on('close', () => sockets.delete(socket)); });
  return () => new Promise((resolve) => {
    for (const socket of sockets) socket.destroy();
    server.close(() => resolve());
  });
}

/** Plain HTTP/1.1 server. */
async function startHttp() {
  const seen = [];
  const server = http.createServer(handler(seen));
  server.keepAliveTimeout = 60000;
  const close = tracked(server);
  const port = await listen(server);
  return { url: `http://127.0.0.1:${port}`, port, seen, close, server };
}

/** TLS server speaking HTTP/2 and HTTP/1.1 (ALPN), certificate for localhost and 127.0.0.1. */
async function startHttps({ http1Only = false } = {}) {
  const seen = [];
  const sessions = [];
  const server = http2.createSecureServer({
    cert: CERT, key: KEY, allowHTTP1: true, ALPNProtocols: http1Only ? ['http/1.1'] : ['h2', 'http/1.1'],
  }, handler(seen));
  server.on('session', (session) => sessions.push(session));
  // HTTP/2 frames as the server got them: SETTINGS and pseudo-header order are checked
  server.on('stream', (stream, headers, flags, rawHeaders) => {
    const last = { rawHeaders };
    stream.once('close', () => { last.done = true; });
    server.lastH2 = last;
  });
  const closeSockets = tracked(server);
  const port = await listen(server);
  const close = async () => {
    for (const session of sessions) session.destroy();
    await closeSockets();
  };
  return { url: `https://127.0.0.1:${port}`, host: `https://localhost:${port}`, port, seen, close, server };
}

/** HTTP CONNECT proxy: records the CONNECT requests, then tunnels bytes. */
async function startProxy() {
  const connects = [];
  const server = http.createServer((req, res) => {
    // plain-HTTP forwarding is not used by the tests
    res.writeHead(501);
    res.end();
  });
  server.on('connect', (req, socket, head) => {
    connects.push({ target: req.url, headers: req.headers, rawHeaders: req.rawHeaders });
    const [host, port] = req.url.split(':');
    const upstream = net.connect(Number(port), host, () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length) upstream.write(head);
      upstream.pipe(socket);
      socket.pipe(upstream);
    });
    upstream.on('error', () => socket.destroy());
    socket.on('error', () => upstream.destroy());
  });
  const close = tracked(server);
  const port = await listen(server);
  return { url: `http://127.0.0.1:${port}`, port, connects, close };
}

/** A TCP listener (127.0.0.1) that keeps the first TLS record of each connection and closes it. */
async function startHelloRecorder() {
  const hellos = [];
  const waiters = [];
  const server = net.createServer((socket) => {
    let data = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      data = Buffer.concat([data, chunk]);
      const hello = clientHello(data);
      if (hello) {
        hellos.push(hello);
        for (const waiter of waiters.splice(0)) waiter(hello);
        socket.destroy();
      }
    });
    socket.on('error', () => {});
  });
  const close = tracked(server);
  const port = await listen(server);
  const next = () => new Promise((resolve) => { waiters.push(resolve); });
  return { port, hellos, next, close };
}

/** The handshake message of a complete ClientHello in data (TLS records), or null. */
function clientHello(data) {
  let offset = 0;
  let message = Buffer.alloc(0);
  while (offset + 5 <= data.length) {
    if (data[offset] !== 0x16) throw new Error('not a TLS handshake record');
    const length = data.readUInt16BE(offset + 3);
    if (offset + 5 + length > data.length) return null;
    message = Buffer.concat([message, data.subarray(offset + 5, offset + 5 + length)]);
    offset += 5 + length;
    if (message.length >= 4) {
      const size = message.readUIntBE(1, 3);
      if (message.length >= 4 + size) return message.subarray(0, 4 + size);
    }
  }
  return null;
}

const isGrease = (value) => (value & 0x0f0f) === 0x0a0a && (value >> 8) === (value & 0xff);
const hex4 = (value) => value.toString(16).padStart(4, '0');
const sha12 = (text) => crypto.createHash('sha256').update(text).digest('hex').slice(0, 12);

/** The parts of a ClientHello (handshake message, type 1) that JA4 uses. */
function parseHello(message) {
  if (message[0] !== 1) throw new Error('not a ClientHello');
  let p = 4;
  const legacyVersion = message.readUInt16BE(p); p += 2;
  p += 32; // random
  p += 1 + message[p]; // session id
  const cipherBytes = message.readUInt16BE(p); p += 2;
  const ciphers = [];
  for (let i = 0; i < cipherBytes; i += 2) ciphers.push(message.readUInt16BE(p + i));
  p += cipherBytes;
  p += 1 + message[p]; // compression methods
  const extensions = [];
  const end = p + 2 + message.readUInt16BE(p);
  p += 2;
  let alpn = [];
  let versions = [];
  let sigAlgs = [];
  let sni = false;
  while (p < end) {
    const type = message.readUInt16BE(p);
    const length = message.readUInt16BE(p + 2);
    const body = message.subarray(p + 4, p + 4 + length);
    extensions.push(type);
    if (type === 0) sni = true;
    if (type === 16) {
      alpn = [];
      for (let q = 2; q < body.length; q += 1 + body[q]) alpn.push(body.subarray(q + 1, q + 1 + body[q]).toString('latin1'));
    }
    if (type === 43) for (let q = 1; q < body.length; q += 2) versions.push(body.readUInt16BE(q));
    if (type === 13) for (let q = 2; q < body.length; q += 2) sigAlgs.push(body.readUInt16BE(q));
    p += 4 + length;
  }
  versions = versions.filter((v) => !isGrease(v));
  return { legacyVersion, ciphers, extensions, alpn, versions, sigAlgs, sni };
}

/** JA4 (FoxIO) of a ClientHello handshake message over TCP. */
function ja4(message) {
  const hello = parseHello(message);
  const names = { 0x0304: '13', 0x0303: '12', 0x0302: '11', 0x0301: '10', 0x0300: 's3' };
  const top = hello.versions.length ? Math.max(...hello.versions) : hello.legacyVersion;
  const ciphers = hello.ciphers.filter((c) => !isGrease(c));
  const extensions = hello.extensions.filter((e) => !isGrease(e));
  const first = hello.alpn[0] || '';
  const alpn = first ? `${first[0]}${first[first.length - 1]}` : '00';
  const a = `t${names[top] || '00'}${hello.sni ? 'd' : 'i'}${String(Math.min(ciphers.length, 99)).padStart(2, '0')}`
    + `${String(Math.min(extensions.length, 99)).padStart(2, '0')}${alpn}`;
  const b = sha12(ciphers.map(hex4).sort().join(','));
  const extText = extensions.filter((e) => e !== 0 && e !== 16).map(hex4).sort().join(',');
  const sigText = hello.sigAlgs.filter((s) => !isGrease(s)).map(hex4).join(',');
  const c = sha12(sigText ? `${extText}_${sigText}` : extText);
  return `${a}_${b}_${c}`;
}

/** Runs Python code (the repository's tamamo package on sys.path); resolves with stdout. */
function python(code, { timeout = 60000 } = {}) {
  const prelude = `import sys; sys.path.insert(0, ${JSON.stringify(REPO)})\n`;
  return new Promise((resolve, reject) => {
    execFile(process.env.PYTHON || 'python', ['-c', prelude + code], { timeout, windowsHide: true },
      (error, stdout, stderr) => {
        if (error) {
          error.message += `\n${stderr}`;
          reject(error);
        } else resolve(stdout);
      });
  });
}

let pythonState = null;

/** True when Python can import the repository's tamamo package with its native library. */
async function pythonAvailable() {
  if (pythonState === null) {
    pythonState = python('import tamamo; tamamo.Session().close(); print("ok")', { timeout: 30000 })
      .then((out) => out.trim() === 'ok', () => false);
  }
  return pythonState;
}

module.exports = {
  CA, CERT, KEY, REPO, FIXTURES, sleep, startHttp, startHttps, startProxy, startHelloRecorder, clientHello, parseHello,
  ja4, python, pythonAvailable, readBody,
};
