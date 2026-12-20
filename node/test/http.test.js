'use strict';
// Requests over HTTP/1.1 and HTTP/2 against local servers: the profile's headers in its
// order (the same as the Python package sends), bodies, query strings, redirects, cookies.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const tamamo = require('..');
const h = require('./helpers');

const { Session } = tamamo;
const CHROME_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) '
  + 'Chrome/160.0.0.0 Safari/537.36';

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

/** The header names a Python session of the same profile sends to url (in wire order). */
async function pythonHeaderNames(url, method = 'GET', body = null) {
  const out = await h.python(`import json, tamamo
s = tamamo.Session(client_identifier='chrome_160', verify=${JSON.stringify(h.CA)})
r = s.request(${JSON.stringify(method)}, ${JSON.stringify(url)}${body === null ? '' : `, json=${JSON.stringify(body)}`})
print(json.dumps(r.json()['headerNames']))
s.close()`);
  return JSON.parse(out);
}

test('GET over HTTP/2 sends the profile headers in Chrome 160 order', async () => {
  const response = await session.get(`${https.url}/echo`);
  assert.equal(response.status, 200);
  assert.equal(response.httpVersion, '2');
  const seen = await response.json();
  assert.equal(seen.httpVersion, '2.0');
  assert.equal(seen.headers['user-agent'], CHROME_UA);
  assert.deepEqual(seen.headerNames.slice(0, 4), [':method', ':authority', ':scheme', ':path']);
  assert.deepEqual(seen.headerNames.slice(4), [
    'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform', 'upgrade-insecure-requests', 'user-agent', 'accept',
    'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-user', 'sec-fetch-dest', 'accept-encoding', 'accept-language',
    'priority',
  ]);
  assert.equal(seen.headers.priority, 'u=0, i');
});

test('GET over HTTP/1.1 (plain http) sends Host first and the Chrome order', async () => {
  const response = await session.get(`${plain.url}/echo`);
  assert.equal(response.httpVersion, '1.1');
  const seen = await response.json();
  assert.equal(seen.httpVersion, '1.1');
  assert.deepEqual(seen.headerNames, [
    'Host', 'Connection', 'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform', 'Upgrade-Insecure-Requests',
    'User-Agent', 'Accept', 'Sec-Fetch-Site', 'Sec-Fetch-Mode', 'Sec-Fetch-User', 'Sec-Fetch-Dest',
    'Accept-Encoding', 'Accept-Language',
  ]);
  assert.equal(seen.headers['user-agent'], CHROME_UA);
});

test('httpVersion 1.1 over TLS', async () => {
  const s = new Session({ profile: 'chrome_160', verify: h.CA, httpVersion: '1.1' });
  try {
    const response = await s.get(`${https.url}/echo`);
    assert.equal(response.httpVersion, '1.1');
    assert.equal((await response.json()).httpVersion, '1.1');
  } finally {
    await s.close();
  }
});

test('the wire headers equal those of the Python package (HTTP/2, HTTP/1.1, POST)', async (t) => {
  if (!(await h.pythonAvailable())) {
    t.skip('python with the tamamo package is not available');
    return;
  }
  for (const [url, method, body] of [
    [`${https.url}/echo`, 'GET', null],
    [`${plain.url}/echo`, 'GET', null],
    [`${https.url}/echo`, 'POST', { a: 1 }],
  ]) {
    const response = await session.request(method, url, body === null ? {} : { json: body });
    const mine = (await response.json()).headerNames;
    assert.deepEqual(mine, await pythonHeaderNames(url, method, body), `${method} ${url}`);
  }
});

test('JSON body', async () => {
  const response = await session.post(`${https.url}/echo`, { json: { name: 'tamamo', n: [1, 2], ok: true } });
  const seen = await response.json();
  assert.equal(seen.method, 'POST');
  assert.equal(seen.headers['content-type'], 'application/json');
  assert.deepEqual(JSON.parse(seen.body), { name: 'tamamo', n: [1, 2], ok: true });
});

test('form body and query params', async () => {
  const response = await session.put(`${plain.url}/echo?x=0`, {
    form: { a: '1', b: 'x y', list: ['p', 'q'] }, params: { q: 'é', many: [1, 2] },
  });
  const seen = await response.json();
  assert.equal(seen.method, 'PUT');
  assert.equal(seen.headers['content-type'], 'application/x-www-form-urlencoded');
  assert.equal(seen.body, 'a=1&b=x+y&list=p&list=q');
  assert.equal(seen.url, '/echo?x=0&q=%C3%A9&many=1&many=2');
});

test('string and Buffer bodies', async () => {
  let seen = await (await session.post(`${https.url}/echo`, { body: 'héllo' })).json();
  assert.equal(seen.body, 'héllo');
  assert.equal(seen.headers['content-length'], '6'); // UTF-8 bytes
  seen = await (await session.patch(`${plain.url}/echo`, { body: Buffer.from([0, 1, 2, 255]) })).json();
  assert.equal(seen.method, 'PATCH');
  assert.equal(seen.bodyLength, 4);
  assert.equal(seen.headers['content-type'], 'application/octet-stream');
  assert.equal(seen.headers['content-length'], '4');
});

test('multipart body with fields and files', async () => {
  const response = await session.post(`${https.url}/echo`, {
    form: { title: 'report' },
    files: { upload: ['a.txt', Buffer.from('file content'), 'text/plain'], blob: new Blob(['blob data']) },
  });
  const seen = await response.json();
  const type = seen.headers['content-type'];
  assert.match(type, /^multipart\/form-data; boundary=----WebKitFormBoundary/);
  const boundary = type.split('boundary=')[1];
  assert.ok(seen.body.startsWith(`--${boundary}\r\nContent-Disposition: form-data; name="title"\r\n\r\nreport\r\n`));
  assert.ok(seen.body.includes('name="upload"; filename="a.txt"\r\nContent-Type: text/plain\r\n\r\nfile content\r\n'));
  assert.ok(seen.body.includes('blob data'));
  assert.ok(seen.body.endsWith(`--${boundary}--\r\n`));
  const [body, contentType] = tamamo.encodeMultipart({ a: '1' }, null, 'B');
  assert.equal(contentType, 'multipart/form-data; boundary=B');
  assert.equal(body.toString(), '--B\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n--B--\r\n');
});

test('HEAD, DELETE and OPTIONS', async () => {
  const headResponse = await session.head(`${plain.url}/size?bytes=10`);
  assert.equal(headResponse.status, 200);
  assert.equal(headResponse.headers.get('content-length'), '10');
  assert.equal((await headResponse.bytes()).length, 0);
  assert.equal((await (await session.delete(`${https.url}/echo`)).json()).method, 'DELETE');
  assert.equal((await (await session.options(`${https.url}/echo`)).json()).method, 'OPTIONS');
});

test('redirects are followed and kept in history', async () => {
  const response = await session.get(`${https.url}/redirect?n=3`);
  assert.equal(response.status, 200);
  assert.equal(response.url, `${https.url}/echo`);
  assert.deepEqual(response.history.map((r) => [r.status, r.url]), [
    [302, `${https.url}/redirect?n=3`], [302, `${https.url}/redirect?n=2`], [302, `${https.url}/redirect?n=1`],
  ]);
  const stopped = await session.get(`${https.url}/redirect?n=1`, { allowRedirects: false });
  assert.equal(stopped.status, 302);
  assert.equal(stopped.headers.get('location'), '/echo');
  assert.equal(stopped.isRedirect, true);
  assert.equal(stopped.history.length, 0);
});

test('a POST redirected with 302 becomes a GET', async () => {
  const response = await session.post(`${plain.url}/redirect?n=1`, { json: { a: 1 } });
  const seen = await response.json();
  assert.equal(seen.method, 'GET');
  assert.equal(seen.body, '');
  assert.equal(seen.headers['content-type'], undefined);
});

test('cookies persist across requests and redirects', async () => {
  const s = new Session({ profile: 'chrome_160', verify: h.CA });
  try {
    const first = await s.get(`${https.url}/set-cookie?sid=abc&theme=dark`);
    assert.deepEqual(first.cookies, { sid: 'abc', theme: 'dark' });
    assert.equal(s.cookies.get('sid'), 'abc');
    const seen = await (await s.get(`${https.url}/echo`)).json();
    assert.equal(seen.headers.cookie, 'sid=abc; theme=dark');
    s.cookies.set('extra', '1', { domain: '127.0.0.1' });
    s.cookies.remove('theme');
    const again = await (await s.get(`${https.url}/echo`)).json();
    assert.equal(again.headers.cookie, 'sid=abc; extra=1');
    // per-request cookies are sent but not stored
    const once = await (await s.get(`${https.url}/echo`, { cookies: { one: 'x' } })).json();
    assert.match(once.headers.cookie, /one=x/);
    assert.equal(s.cookies.get('one'), null);
    s.cookies.clear();
    const none = await (await s.get(`${https.url}/echo`)).json();
    assert.equal(none.headers.cookie, undefined);
  } finally {
    await s.close();
  }
});

test('cookies given to the session go to matching hosts only', async () => {
  const s = new Session({ profile: 'chrome_160', cookies: { a: '1' } });
  try {
    const seen = await (await s.get(`${plain.url}/echo`)).json();
    assert.equal(seen.headers.cookie, 'a=1');
    s.cookies.set('scoped', 'y', { domain: 'example.com' });
    const again = await (await s.get(`${plain.url}/echo`)).json();
    assert.equal(again.headers.cookie, 'a=1');
  } finally {
    await s.close();
  }
});

test('request headers override and remove session headers', async () => {
  const s = new Session({ profile: 'chrome_160', headers: { 'X-Session': 's' } });
  try {
    const seen = await (await s.get(`${plain.url}/echo`, {
      headers: { 'X-Request': 'r', 'Accept-Language': 'de-DE', 'sec-ch-ua-platform': null },
    })).json();
    assert.equal(seen.headers['x-session'], 's');
    assert.equal(seen.headers['x-request'], 'r');
    assert.equal(seen.headers['accept-language'], 'de-DE');
    assert.equal(seen.headers['sec-ch-ua-platform'], undefined);
    assert.equal(s.headers.get('user-agent'), CHROME_UA);
  } finally {
    await s.close();
  }
});

test('Response: status, headers, text, json, bytes, arrayBuffer, raiseForStatus', async () => {
  const response = await session.get(`${https.url}/status?code=404`);
  assert.equal(response.status, 404);
  assert.equal(response.statusText, 'Not Found');
  assert.equal(response.ok, false);
  assert.equal(response.headers.get('Content-Type'), 'application/json');
  assert.equal(response.headers.has('CONTENT-TYPE'), true);
  const text = await response.text();
  assert.equal(JSON.parse(text).url, '/status?code=404');
  assert.equal((await response.json()).method, 'GET');
  assert.equal((await response.bytes()).toString(), text);
  assert.equal(Buffer.from(await response.arrayBuffer()).toString(), text);
  assert.throws(() => response.raiseForStatus(), (error) => error instanceof tamamo.HTTPStatusError
    && error instanceof tamamo.RequestError && error.response === response);
  const multi = await session.get(`${https.url}/set-cookie?a=1&b=2`);
  assert.deepEqual(multi.headers.getAll('set-cookie'), ['a=1; Path=/', 'b=2; Path=/']);
  assert.ok(multi.elapsed > 0);
  assert.equal(multi.usedProtocol, 'HTTP/2.0');
});

test('top-level get() and request() use a session of their own', async () => {
  const response = await tamamo.get(`${https.url}/echo`, { profile: 'firefox_147', verify: h.CA, params: { a: 1 } });
  const seen = await response.json();
  assert.equal(seen.url, '/echo?a=1');
  assert.match(seen.headers['user-agent'], /Firefox\/147/);
  const posted = await tamamo.request('POST', `${plain.url}/echo`, { json: [1] });
  assert.equal((await posted.json()).body, '[1]');
});

test('profiles, find and defaultHeaders', () => {
  const names = tamamo.profiles();
  assert.equal(names.length, 131);
  assert.ok(names.includes('chrome_160'));
  assert.equal(tamamo.Profiles.LATEST_CHROME, 'chrome_160');
  assert.ok(tamamo.find('safari_ios').length > 0);
  const headers = tamamo.defaultHeaders('chrome_160');
  assert.equal(headers.get('USER-AGENT'), CHROME_UA);
  assert.equal(tamamo.ALL_IDENTIFIERS.has ? tamamo.ALL_IDENTIFIERS.has('chrome_160') : tamamo.ALL_IDENTIFIERS.includes('chrome_160'), true);
});
