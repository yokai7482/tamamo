'use strict';
// WebSocket (lib/websocket.js) against a small RFC 6455 server in this file (node:http
// 'upgrade', permessage-deflate with node:zlib): the chrome_160 handshake, echo, large and
// fragmented messages, compression, ping/pong, closes from either side, timeouts, a
// refused handshake, cookies of the 101, session.close(), wss:// and abort; and wss:// over
// HTTP/2 (RFC 8441) against node:http2 with enableConnectProtocol.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const http2 = require('node:http2');
const https = require('node:https');
const path = require('node:path');
const zlib = require('node:zlib');

const { Session } = require('../lib/session');
const profiles = require('../lib/profiles');
const {
  WebSocketClosed, WebSocketHandshakeError, ReadTimeout, ConnectionClosed, RequestCancelled,
} = require('../lib/errors');

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const FIXTURES = path.join(__dirname, 'fixtures');
const TAIL = Buffer.from([0, 0, 0xff, 0xff]);
const CHROME_ORDER = ['Host', 'Connection', 'Pragma', 'Cache-Control', 'User-Agent', 'Upgrade', 'Origin',
  'Sec-WebSocket-Version', 'Accept-Encoding', 'Accept-Language', 'Cookie', 'Sec-WebSocket-Key',
  'Sec-WebSocket-Extensions', 'Sec-WebSocket-Protocol'];

const sleep = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });

async function until(check, ms = 5000) {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error('condition not met in time');
    await sleep(10);
  }
}

/** A zlib stream used message by message (Z_SYNC_FLUSH), as both ends of RFC 7692 do. */
function zrunner(stream) {
  let chunks = [];
  stream.on('data', (c) => chunks.push(c));
  return (data) => new Promise((resolve, reject) => {
    stream.once('error', reject);
    stream.write(data);
    stream.flush(zlib.constants.Z_SYNC_FLUSH, () => {
      const out = Buffer.concat(chunks);
      chunks = [];
      resolve(out);
    });
  });
}

function sendFrame(socket, opcode, payload, { rsv1 = false, fin = true } = {}) {
  const n = payload.length;
  const b0 = (fin ? 0x80 : 0) | (rsv1 ? 0x40 : 0) | opcode;
  let head;
  if (n < 126) head = Buffer.from([b0, n]);
  else if (n < 65536) { head = Buffer.alloc(4); head[0] = b0; head[1] = 126; head.writeUInt16BE(n, 2); } else {
    head = Buffer.alloc(10); head[0] = b0; head[1] = 127; head.writeBigUInt64BE(BigInt(n), 2);
  }
  socket.write(Buffer.concat([head, payload]));
}

function closePayload(code, reason = '') {
  const out = Buffer.alloc(2 + Buffer.byteLength(reason));
  out.writeUInt16BE(code, 0);
  out.write(reason, 2);
  return out;
}

/**
 * Echo server. options: status (101 or a refusal), deflate (agree to permessage-deflate),
 * protocol (the subprotocol to select), tls, silent (never answer the handshake).
 * Records the request heads, every frame received, pings, pongs and closes.
 */
async function wsServer({ status = 101, deflate = true, protocol = null, tls = false, silent = false } = {}) {
  const srv = {
    heads: [], frames: [], pings: [], pongs: [], closes: [], sockets: new Set(),
  };
  const server = tls
    ? https.createServer({ cert: fs.readFileSync(path.join(FIXTURES, 'server.pem')), key: fs.readFileSync(path.join(FIXTURES, 'server-key.pem')) })
    : http.createServer();
  server.on('request', (req, res) => { res.statusCode = 426; res.end(); });
  server.on('upgrade', (req, socket, rest) => {
    srv.sockets.add(socket);
    socket.on('close', () => srv.sockets.delete(socket));
    socket.on('error', () => {});
    srv.heads.push({ url: req.url, names: req.rawHeaders.filter((_, i) => i % 2 === 0), headers: req.headers });
    if (silent) return;
    if (status !== 101) {
      socket.end(`HTTP/1.1 ${status} Forbidden\r\nContent-Length: 7\r\nConnection: close\r\n\r\ngo away`);
      return;
    }
    const accept = crypto.createHash('sha1').update(req.headers['sec-websocket-key'] + GUID).digest('base64');
    const compress = deflate && /permessage-deflate/.test(req.headers['sec-websocket-extensions'] || '');
    let head = 'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
      + `Sec-WebSocket-Accept: ${accept}\r\nSet-Cookie: ws=1; Path=/\r\n`;
    if (compress) head += 'Sec-WebSocket-Extensions: permessage-deflate\r\n';
    if (protocol) head += `Sec-WebSocket-Protocol: ${protocol}\r\n`;
    socket.write(`${head}\r\n`);
    serveFrames(srv, socket, rest, compress);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  srv.port = server.address().port;
  srv.url = (p = '/ws') => `${tls ? 'wss' : 'ws'}://${tls ? 'localhost' : '127.0.0.1'}:${srv.port}${p}`;
  srv.close = async () => {
    for (const socket of srv.sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
  };
  return srv;
}

function serveFrames(srv, socket, first, compress) {
  let buf = Buffer.from(first || []);
  const inflate = zrunner(zlib.createInflateRaw({ windowBits: 15 }));
  const deflate = zrunner(zlib.createDeflateRaw({ windowBits: 15 }));
  let parts = []; let partsOpcode = 0; let partsRsv = 0;
  let chain = Promise.resolve();
  let closed = false;

  async function reply(opcode, data) {
    if (compress) {
      const out = await deflate(data);
      sendFrame(socket, opcode, out.subarray(0, out.length - 4), { rsv1: true });
    } else sendFrame(socket, opcode, data);
  }

  async function message(opcode, rsv, payload) {
    const data = rsv & 4 ? await inflate(Buffer.concat([payload, TAIL])) : payload;
    const text = data.toString('utf8');
    if (text.startsWith('big:')) { // a binary message of N bytes in 64 KiB fragments, uncompressed
      const n = Number(text.slice(4));
      const big = Buffer.alloc(n);
      for (let i = 0; i < n; i++) big[i] = i % 251;
      for (let at = 0; at < n; at += 65536) {
        sendFrame(socket, at ? 0 : 2, big.subarray(at, at + 65536), { fin: at + 65536 >= n });
      }
      return;
    }
    if (text.startsWith('close:')) {
      const [, code, reason] = text.split(':');
      sendFrame(socket, 8, closePayload(Number(code), reason || ''));
      return;
    }
    if (text === 'ping-me') { sendFrame(socket, 9, Buffer.from('srv')); return; }
    if (text === 'silence') return;
    await reply(opcode, data);
  }

  function frame(b0, payload) {
    const fin = Boolean(b0 & 0x80); const rsv = (b0 >> 4) & 7; const opcode = b0 & 0x0f;
    srv.frames.push({ fin, rsv, opcode, length: payload.length });
    if (opcode === 8) {
      srv.closes.push(payload);
      if (!closed) { closed = true; sendFrame(socket, 8, payload.subarray(0, 2)); }
      socket.end();
      return;
    }
    if (opcode === 9) { srv.pings.push(payload); sendFrame(socket, 10, payload); return; }
    if (opcode === 10) { srv.pongs.push(payload); return; }
    if (opcode !== 0) { partsOpcode = opcode; partsRsv = rsv; }
    parts.push(payload);
    if (!fin) return;
    const whole = Buffer.concat(parts);
    const [op, rs] = [partsOpcode, partsRsv];
    parts = [];
    chain = chain.then(() => message(op, rs, whole)).catch((error) => { srv.error = error; socket.destroy(); });
  }

  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      if (buf.length < 2) return;
      let n = buf[1] & 0x7f; let at = 2;
      if (n === 126) { if (buf.length < 4) return; n = buf.readUInt16BE(2); at = 4; } else if (n === 127) {
        if (buf.length < 10) return; n = Number(buf.readBigUInt64BE(2)); at = 10;
      }
      if (!(buf[1] & 0x80)) { srv.error = new Error('unmasked client frame'); socket.destroy(); return; }
      if (buf.length < at + 4 + n) return;
      const key = buf.subarray(at, at + 4);
      const payload = Buffer.from(buf.subarray(at + 4, at + 4 + n));
      for (let i = 0; i < n; i++) payload[i] ^= key[i & 3];
      const b0 = buf[0];
      buf = buf.subarray(at + 4 + n);
      frame(b0, payload);
    }
  });
}

/**
 * An HTTP/2 server (TLS, test CA) that allows extended CONNECT (RFC 8441): a WebSocket's
 * CONNECT gets 200 and the echo of serveFrames on its stream, a GET gets "ok". heads: the
 * CONNECTs' fields in their order; ends: how each WebSocket stream ended ("end", or
 * "rst:<code>"); connections: the HTTP/2 connections.
 */
async function h2WsServer() {
  const srv = {
    heads: [], ends: [], frames: [], pings: [], pongs: [], closes: [], sessions: new Set(), connections: 0,
  };
  const server = http2.createSecureServer({
    cert: fs.readFileSync(path.join(FIXTURES, 'server.pem')), key: fs.readFileSync(path.join(FIXTURES, 'server-key.pem')),
    settings: { enableConnectProtocol: true },
  });
  server.on('session', (h2session) => {
    srv.connections += 1;
    srv.sessions.add(h2session);
    h2session.on('close', () => srv.sessions.delete(h2session));
  });
  server.on('stream', (stream, headers, flags, rawHeaders) => {
    stream.on('error', () => {});
    if (headers[':method'] !== 'CONNECT') {
      stream.respond({ ':status': 200 });
      stream.end('ok');
      return;
    }
    srv.heads.push(rawHeaders.filter((_, i) => i % 2 === 0).map((name, i) => [name, rawHeaders[2 * i + 1]]));
    let ended = false;
    stream.on('end', () => { ended = true; });
    stream.on('close', () => { srv.ends.push(stream.rstCode ? `rst:${stream.rstCode}` : ended ? 'end' : 'closed'); });
    const compress = /permessage-deflate/.test(headers['sec-websocket-extensions'] || '');
    const out = { ':status': 200, 'set-cookie': 'ws=1; Path=/' };
    if (compress) out['sec-websocket-extensions'] = 'permessage-deflate';
    stream.respond(out);
    serveFrames(srv, stream, null, compress);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  srv.port = server.address().port;
  srv.url = (p = '/ws', scheme = 'wss') => `${scheme}://localhost:${srv.port}${p}`;
  srv.close = async () => {
    for (const h2session of srv.sessions) h2session.destroy();
    await new Promise((resolve) => server.close(resolve));
  };
  return srv;
}

/** A Session, a server and a cleanup. */
async function setup(serverOptions = {}, sessionOptions = {}) {
  const srv = await wsServer(serverOptions);
  const session = new Session({ profile: 'chrome_160', timeout: 10000, trustEnv: false, ...sessionOptions });
  const done = async () => {
    await session.close();
    await srv.close();
  };
  return { srv, session, done };
}

test('chrome_160 handshake: headers, order, subprotocol, extensions, response', async () => {
  const { srv, session, done } = await setup({ protocol: 'chat' });
  try {
    session.cookies.set('sid', 'abc', { domain: '127.0.0.1' });
    const ws = await session.websocket(srv.url('/ws?q=1'), { subprotocols: ['chat', 'x'], headers: { Authorization: 't' } });
    assert.equal(ws.response.status, 101);
    assert.equal(ws.subprotocol, 'chat');
    assert.equal(ws.extensions, 'permessage-deflate');
    assert.equal(ws.url, srv.url('/ws?q=1'));
    const head = srv.heads[0];
    assert.equal(head.url, '/ws?q=1');
    assert.deepEqual(head.names, [...CHROME_ORDER, 'Authorization']);
    const ua = profiles.defaultHeaders('chrome_160', null, null).get('User-Agent');
    assert.ok(ua && ua.includes('Chrome/160'));
    assert.equal(head.headers['user-agent'], ua);
    assert.equal(head.headers.origin, `http://127.0.0.1:${srv.port}`);
    assert.equal(head.headers['sec-websocket-version'], '13');
    assert.equal(Buffer.from(head.headers['sec-websocket-key'], 'base64').length, 16);
    assert.equal(head.headers['sec-websocket-extensions'], 'permessage-deflate; client_max_window_bits');
    assert.equal(head.headers['sec-websocket-protocol'], 'chat, x');
    assert.equal(head.headers.cookie, 'sid=abc');
    assert.equal(head.headers.host, `127.0.0.1:${srv.port}`);
    assert.ok(!head.names.some((n) => n.toLowerCase().startsWith('sec-ch-ua')));
    // the head as sent to the native side (Host and Cookie empty: filled there)
    assert.deepEqual(ws.response._request.headers.map(([k]) => k), [...CHROME_ORDER, 'Authorization']);
    await ws.close();
    assert.equal(ws.closeCode, 1000);
  } finally { await done(); }
});

test('the request record is the head that went out, without Proxy-Authorization', async () => {
  // the caller's Proxy-Authorization is dropped (a tunnel would carry it to the server):
  // the response's request does not show it either
  const { srv, session, done } = await setup();
  try {
    const ws = await session.websocket(srv.url('/ws'), { headers: { 'Proxy-Authorization': 'Basic eDp5', 'X-A': '1' } });
    const names = ws.response._request.headers.map(([k]) => k.toLowerCase());
    const sent = srv.heads[0].names.map((n) => n.toLowerCase());
    assert.ok(names.includes('x-a') && !names.includes('proxy-authorization'));
    assert.ok(sent.includes('x-a') && !sent.includes('proxy-authorization'));
    assert.deepEqual(names.filter((n) => n !== 'cookie'), sent.filter((n) => n !== 'cookie'));
    await ws.close();
  } finally { await done(); }
});

test('echo text and binary without compression', async () => {
  const { srv, session, done } = await setup({ deflate: false });
  try {
    const ws = await session.websocket(srv.url(), { compression: false });
    assert.equal(ws.extensions, null);
    assert.equal(srv.heads[0].headers['sec-websocket-extensions'], undefined);
    await ws.send('héllo ☃');
    assert.equal(await ws.receive(), 'héllo ☃');
    await ws.send(Buffer.from([1, 2, 3, 0, 255]));
    const bin = await ws.recv();
    assert.ok(Buffer.isBuffer(bin));
    assert.deepEqual([...bin], [1, 2, 3, 0, 255]);
    await ws.send(new Uint8Array([9, 8]).buffer);
    assert.deepEqual([...await ws.receive()], [9, 8]);
    await ws.send('');
    assert.equal(await ws.receive(), '');
    assert.ok(srv.frames.every((f) => f.rsv === 0));
    await assert.rejects(ws.send(42), TypeError);
    await ws.close();
  } finally { await done(); }
});

test('large messages: fragmented by the server, and a 2 MiB send', async () => {
  const { srv, session, done } = await setup({ deflate: false });
  try {
    const ws = await session.websocket(srv.url(), { compression: false });
    const n = 3 * 1024 * 1024 + 7;
    await ws.send(`big:${n}`);
    const big = await ws.receive();
    assert.equal(big.length, n);
    for (const i of [0, 1, 250, 251, 65535, 65536, n - 1]) assert.equal(big[i], i % 251);
    const out = crypto.randomBytes(2 * 1024 * 1024 + 3);
    await ws.send(out);
    assert.ok((await ws.receive()).equals(out));
    await ws.close();
  } finally { await done(); }
});

test('maxMessageSize: a larger message fails the connection with 1009', async () => {
  const { srv, session, done } = await setup({ deflate: false });
  try {
    const ws = await session.websocket(srv.url(), { compression: false, maxMessageSize: 100000 });
    await ws.send('big:300000');
    await assert.rejects(ws.receive(), (error) => error.kind === 'websocket_protocol' && /maxMessageSize/.test(error.message));
    assert.equal(ws.closeCode, 1009);
    await until(() => srv.closes.length === 1);
    assert.equal(srv.closes[0].readUInt16BE(0), 1009);
  } finally { await done(); }
});

test('permessage-deflate negotiated, with context takeover both ways', async () => {
  const { srv, session, done } = await setup();
  try {
    const ws = await session.websocket(srv.url());
    assert.equal(ws.extensions, 'permessage-deflate');
    const text = 'compress me please, '.repeat(200);
    await ws.send(text);
    assert.equal(await ws.receive(), text);
    await ws.send(text);
    assert.equal(await ws.receive(), text);
    const data = srv.frames.filter((f) => f.opcode === 1);
    assert.equal(data.length, 2);
    assert.ok(data.every((f) => f.rsv === 4));
    assert.ok(data[0].length < text.length / 10);
    assert.ok(data[1].length < data[0].length); // the second refers to the first
    const big = crypto.randomBytes(1 << 20).toString('base64'); // > 1 MiB, compressed both ways
    await ws.send(big);
    assert.equal(await ws.receive(), big);
    const bin = Buffer.alloc(300000, 7);
    await ws.send(bin);
    assert.ok((await ws.receive()).equals(bin));
    await ws.close();
    assert.equal(srv.error, undefined);
  } finally { await done(); }
});

test('ping and pong: client ping, server ping answered without receive()', async () => {
  const { srv, session, done } = await setup({ deflate: false });
  try {
    const ws = await session.websocket(srv.url(), { compression: false });
    await ws.ping(Buffer.from('abc'));
    await until(() => srv.pings.length === 1);
    assert.equal(srv.pings[0].toString(), 'abc');
    await assert.rejects(ws.ping(Buffer.alloc(126)), RangeError);
    await ws.send('ping-me');
    await until(() => srv.pongs.length === 1); // the reader answers by itself
    assert.equal(srv.pongs[0].toString(), 'srv');
    await ws.send('after');
    assert.equal(await ws.receive(), 'after'); // the pong from the server was not a message
    await ws.close();
  } finally { await done(); }
});

test('server close 1000 ends the async iterator cleanly', async () => {
  const { srv, session, done } = await setup();
  try {
    const ws = await session.websocket(srv.url());
    await ws.send('a');
    await ws.send('b');
    await ws.send('close:1000:bye');
    const got = [];
    for await (const message of ws) got.push(message);
    assert.deepEqual(got, ['a', 'b']);
    assert.equal(ws.closed, true);
    assert.equal(ws.closeCode, 1000);
    assert.equal(ws.closeReason, 'bye');
    await until(() => srv.closes.length === 1);
    assert.equal(srv.closes[0].readUInt16BE(0), 1000); // the echo
    await assert.rejects(ws.receive(), (e) => e instanceof WebSocketClosed && e.code === 1000);
    await assert.rejects(ws.send('x'), WebSocketClosed);
    await ws.close(); // closed already: nothing
    assert.equal(session._websockets.has(ws), false);
  } finally { await done(); }
});

test('server close 1011 makes receive() throw WebSocketClosed 1011', async () => {
  const { srv, session, done } = await setup();
  try {
    const ws = await session.websocket(srv.url());
    await ws.send('close:1011:oops');
    await assert.rejects(ws.receive(), (error) => {
      assert.ok(error instanceof WebSocketClosed);
      assert.ok(error instanceof ConnectionClosed);
      assert.equal(error.code, 1011);
      assert.equal(error.reason, 'oops');
      assert.equal(error.kind, 'websocket_closed');
      return true;
    });
    const iterate = async () => { for await (const m of ws) assert.fail(`unexpected ${m}`); };
    await assert.rejects(iterate(), (e) => e instanceof WebSocketClosed && e.code === 1011);
    await until(() => srv.closes.length === 1);
    assert.equal(srv.closes[0].readUInt16BE(0), 1011);
  } finally { await done(); }
});

test('receive timeout: ReadTimeout, and the next message is not lost', async () => {
  const { srv, session, done } = await setup();
  try {
    const ws = await session.websocket(srv.url());
    const start = Date.now();
    await assert.rejects(ws.receive(300), (e) => e instanceof ReadTimeout && e.kind === 'read_timeout');
    assert.ok(Date.now() - start >= 250);
    await ws.send('late');
    assert.equal(await ws.receive(5000), 'late');
    await ws.close();
  } finally { await done(); }
});

test('client close with a code and reason', async () => {
  const { srv, session, done } = await setup();
  try {
    const ws = await session.websocket(srv.url());
    await assert.rejects(ws.close(1006), RangeError);
    await ws.close(4000, 'done');
    assert.equal(ws.closed, true);
    assert.equal(ws.closeCode, 4000);
    assert.equal(ws.closeReason, ''); // the server's close (its echo carries the code only) stands, as in Python
    assert.equal(srv.closes[0].readUInt16BE(0), 4000);
    assert.equal(srv.closes[0].subarray(2).toString(), 'done');
    await assert.rejects(ws.receive(), (e) => e instanceof WebSocketClosed && e.code === 4000);
  } finally { await done(); }
});

test('handshake refused with 403: WebSocketHandshakeError with the response', async () => {
  const { srv, session, done } = await setup({ status: 403 });
  try {
    await assert.rejects(session.websocket(srv.url()), (error) => {
      assert.ok(error instanceof WebSocketHandshakeError);
      assert.equal(error.kind, 'websocket_handshake');
      assert.equal(error.response.status, 403);
      assert.equal(error.response.content.toString(), 'go away');
      assert.match(error.message, /answered the WebSocket handshake with 403/);
      return true;
    });
  } finally { await done(); }
});

test('Set-Cookie of the 101 lands in session.cookies', async () => {
  const { srv, session, done } = await setup();
  try {
    const ws = await session.websocket(srv.url());
    assert.equal(session.cookies.get('ws'), '1');
    assert.equal(ws.response.headers.get('set-cookie'), 'ws=1; Path=/');
    await ws.close();
  } finally { await done(); }
});

test('session.close() closes the open websocket', async () => {
  const { srv, session, done } = await setup();
  try {
    const ws = await session.websocket(srv.url());
    const ws2 = await session.websocket(srv.url());
    assert.equal(session._websockets.size, 2);
    await session.close();
    assert.equal(ws.closed, true);
    assert.equal(ws2.closed, true);
    assert.equal(ws.closeCode, 1000);
    assert.equal(session._websockets.size, 0);
    assert.equal(srv.closes.length, 2);
    await assert.rejects(ws.send('x'), WebSocketClosed);
  } finally { await done(); }
});

test('wss:// with the test CA', async () => {
  const { srv, session, done } = await setup({ tls: true }, { verify: path.join(FIXTURES, 'ca.pem') });
  try {
    const ws = await session.websocket(srv.url());
    assert.equal(srv.heads[0].headers.origin, `https://localhost:${srv.port}`);
    assert.equal(ws.response.connectionInfo.alpn, 'http/1.1');
    await ws.send('secure');
    assert.equal(await ws.receive(), 'secure');
    await ws.close();
    assert.equal(ws.closeCode, 1000);
  } finally { await done(); }
});

for (const profile of ['chrome_160', 'firefox_162']) {
  test(`${profile}: wss:// over HTTP/2 when the server allows it (RFC 8441)`, async () => {
    const srv = await h2WsServer();
    const session = new Session({ profile, timeout: 10000, trustEnv: false, verify: path.join(FIXTURES, 'ca.pem') });
    const chrome = profile.startsWith('chrome');
    try {
      session.cookies.set('sid', 'abc', { domain: 'localhost' });
      if (chrome) { // Chrome takes an HTTP/2 connection that the session has
        const r = await session.get(srv.url('/', 'https'));
        assert.equal(r.httpVersion, '2');
      }
      const ws = await session.websocket(srv.url(), { subprotocols: ['chat'], headers: { Authorization: 't' } });
      assert.equal(ws.response.status, 200);
      assert.equal(ws.response.httpVersion, '2');
      assert.equal(ws.response.connectionInfo.alpn, 'h2');
      assert.equal(ws.extensions, 'permessage-deflate');
      assert.equal(srv.connections, 1);
      const head = srv.heads[0];
      const names = head.map(([k]) => k);
      assert.deepEqual(names.filter((n) => n.startsWith(':')), chrome
        ? [':method', ':authority', ':scheme', ':path', ':protocol']
        : [':method', ':path', ':authority', ':scheme', ':protocol']);
      const fields = Object.fromEntries(head);
      assert.equal(fields[':protocol'], 'websocket');
      assert.equal(fields[':path'], '/ws');
      assert.equal(fields.cookie, 'sid=abc');
      assert.equal(fields.authorization, 't');
      assert.equal(fields.origin, `https://localhost:${srv.port}`);
      for (const gone of ['host', 'connection', 'upgrade', 'sec-websocket-key']) assert.ok(!names.includes(gone), gone);
      assert.equal(names[names.length - 2], 'authorization');
      assert.equal(names[names.length - 1], 'cookie');
      // the fields as they went out, for diagnostics
      assert.equal(ws.response._request.method, 'CONNECT');
      assert.deepEqual(ws.response._request.headers.map(([k]) => k), names.filter((n) => !n.startsWith(':')));
      await ws.send('hi');
      assert.equal(await ws.receive(), 'hi');
      const big = crypto.randomBytes(300000);
      await ws.send(big);
      assert.deepEqual(await ws.receive(), big);
      await ws.send('big:200000');
      assert.equal((await ws.receive()).length, 200000);
      assert.equal(session.cookies.get('ws'), '1');
      await ws.close();
      assert.equal(ws.closeCode, 1000);
      // Chrome ends its side of the stream, Firefox resets it (CANCEL)
      await until(() => srv.ends.length === 1);
      assert.deepEqual(srv.ends, [chrome ? 'end' : 'rst:8']);
    } finally {
      await session.close();
      await srv.close();
    }
  });
}

test('forceHttp1 keeps a WebSocket off HTTP/2', async () => {
  const srv = await h2WsServer();
  const session = new Session({
    profile: 'firefox_162', timeout: 10000, trustEnv: false, verify: path.join(FIXTURES, 'ca.pem'), forceHttp1: true,
  });
  try {
    // the hello offers only http/1.1, which this server refuses (no_application_protocol)
    await assert.rejects(session.websocket(srv.url()), /no application protocol/);
    assert.equal(srv.connections, 0);
    assert.equal(srv.heads.length, 0);
  } finally {
    await session.close();
    await srv.close();
  }
});

test('abort during connect: RequestCancelled', async () => {
  const { srv, session, done } = await setup({ silent: true });
  try {
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 300);
    const start = Date.now();
    await assert.rejects(session.websocket(srv.url(), { signal: controller.signal }), RequestCancelled);
    assert.ok(Date.now() - start < 5000);
    assert.equal(session._inflight.size, 0);
    const aborted = AbortSignal.abort();
    await assert.rejects(session.websocket(srv.url(), { signal: aborted }), RequestCancelled);
  } finally { await done(); }
});

test('invalid URL and options', async () => {
  const session = new Session({ profile: 'chrome_160', trustEnv: false });
  try {
    await assert.rejects(session.websocket('ftp://example.com/'), (e) => e.kind === 'invalid_request');
    await assert.rejects(session.websocket('ws://127.0.0.1:1/', { bogus: 1 }), TypeError);
    await assert.rejects(session.websocket('ws://127.0.0.1:1/', { headers: { 'X-A': 'a\r\nb' } }), (e) => e.kind === 'invalid_request');
  } finally { await session.close(); }
});
