'use strict';
// An HTTP CONNECT proxy on loopback: the session's proxy, a per-request proxy, proxy: ''
// and the proxy environment variables.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const tamamo = require('..');
const h = require('./helpers');

const { Session } = tamamo;

let https;
let proxy;

before(async () => {
  https = await h.startHttps();
  proxy = await h.startProxy();
});

after(async () => {
  await https.close();
  await proxy.close();
});

const PROXY_VARS = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy',
  'no_proxy'];

function withEnv(values, fn) {
  const saved = Object.fromEntries(PROXY_VARS.map((name) => [name, process.env[name]]));
  for (const name of PROXY_VARS) delete process.env[name];
  Object.assign(process.env, values);
  return Promise.resolve().then(fn).finally(() => {
    for (const name of PROXY_VARS) {
      if (saved[name] === undefined) delete process.env[name];
      else process.env[name] = saved[name];
    }
  });
}

test('HTTPS through an HTTP CONNECT proxy', async () => {
  await withEnv({}, async () => {
    const session = new Session({ profile: 'chrome_160', verify: h.CA, proxy: proxy.url });
    try {
      const before = proxy.connects.length;
      const response = await session.get(`${https.url}/echo`);
      assert.equal(response.status, 200);
      assert.equal(response.httpVersion, '2');
      const connect = proxy.connects[before];
      assert.equal(connect.target, `127.0.0.1:${https.port}`);
      // CONNECT carries the profile's User-Agent, as Chrome's does
      assert.match(connect.headers['user-agent'], /Chrome\/160/);
      const seen = await response.json();
      assert.match(seen.headers['user-agent'], /Chrome\/160/);
    } finally {
      await session.close();
    }
  });
});

test('a per-request proxy, and proxy auth in the URL', async () => {
  await withEnv({}, async () => {
    const session = new Session({ profile: 'chrome_160', verify: h.CA });
    try {
      const before = proxy.connects.length;
      await session.get(`${https.url}/echo`);
      assert.equal(proxy.connects.length, before, 'no proxy by default');
      const auth = `http://user:secret@127.0.0.1:${proxy.port}`;
      const response = await session.get(`${https.url}/echo`, { proxy: auth });
      assert.equal(response.status, 200);
      const connect = proxy.connects[proxy.connects.length - 1];
      assert.equal(connect.headers['proxy-authorization'], `Basic ${Buffer.from('user:secret').toString('base64')}`);
    } finally {
      await session.close();
    }
  });
});

test('HTTPS_PROXY from the environment, trustEnv: false and proxy: "" ignore it', async () => {
  await withEnv({ HTTPS_PROXY: proxy.url }, async () => {
    for (const [options, proxied] of [[{}, true], [{ trustEnv: false }, false], [{ proxy: '' }, false]]) {
      const session = new Session({ profile: 'chrome_160', verify: h.CA, ...options });
      try {
        const before = proxy.connects.length;
        assert.equal((await session.get(`${https.url}/echo`)).status, 200);
        assert.equal(proxy.connects.length - before, proxied ? 1 : 0, JSON.stringify(options));
      } finally {
        await session.close();
      }
    }
  });
});

test('NO_PROXY skips the proxy for matching hosts', async () => {
  await withEnv({ HTTPS_PROXY: proxy.url, NO_PROXY: '127.0.0.1' }, async () => {
    const session = new Session({ profile: 'chrome_160', verify: h.CA });
    try {
      const before = proxy.connects.length;
      assert.equal((await session.get(`${https.url}/echo`)).status, 200);
      assert.equal(proxy.connects.length, before);
    } finally {
      await session.close();
    }
  });
});

test('a proxy that refuses is a ProxyError', async () => {
  await withEnv({}, async () => {
    const session = new Session({ profile: 'chrome_160', verify: h.CA, proxy: 'http://127.0.0.1:1' });
    try {
      await assert.rejects(session.get(`${https.url}/echo`), tamamo.ProxyError);
    } finally {
      await session.close();
    }
  });
});
