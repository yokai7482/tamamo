# tamamo for Node.js

Send HTTP requests from JavaScript and TypeScript that look like a real browser or app on the wire. This page explains how to install the Node.js package from a checkout, how it finds the native library, and its API, with the differences from the Python package.

## About the Node.js package

The Node.js package lives in the `node/` directory of the repository. It loads the same native library as the Python package and sends it the same JSON requests, so the TLS ClientHello, the HTTP/2 frames and the header order of a profile are the same from both languages.

The API is promise-based and uses camelCase names. Every request runs inside the native library: the event loop does not wait for the network, and the number of requests in flight is not limited by the libuv thread pool.

The package has one dependency, [koffi](https://koffi.dev/), which loads the native library. koffi ships prebuilt binaries, so no compiler is needed.

## Requirements

* Node.js 18 or later
* A 64-bit platform from [Supported platforms](installation.md#supported-platforms): x64 or arm64. The package refuses other architectures, because the native library passes pointers as 64-bit values. The package is tested on Windows 11 x64.
* The native library for your platform: `tamamo.dll` on Windows, `tamamo.so` on Linux, `tamamo.dylib` on macOS

## Install from a checkout

The package is not on npm. Install it from a checkout of the repository:

1. Build the native library, or use a copy that is already in `tamamo/`. For build steps, see [Build from source](installation.md#build-from-source).
2. Install the dependency of the package:

   ```shell
   cd node
   npm install
   ```

3. Add the package to your project by its path:

   ```shell
   cd /path/to/your/project
   npm install /path/to/tamamo/node
   ```

npm links the directory, so the package finds the native library in `tamamo/` of the checkout. To check the installation, print the library path and the number of profiles:

```shell
node -e "const t = require('tamamo'); console.log(t.libraryPath(), t.profiles().length)"
```

## How the native library is found

The package looks for the library the first time it needs it, in this order:

1. The path in the `TAMAMO_LIBRARY` environment variable. If the file does not exist, the package reports an error and does not try other paths.
2. A copy shipped in the package: `node/lib/<platform>-<arch>/`, for example `node/lib/win32-x64/tamamo.dll` or `node/lib/linux-arm64/tamamo.so`. The platform and architecture names are those of `process.platform` and `process.arch`.
3. The library of the Python package in the same checkout: `tamamo/tamamo.dll`, `tamamo/tamamo.so` or `tamamo/tamamo.dylib` next to `node/`.

If no file is found, the error lists every path it tried:

```text
TLSClientError: native library tamamo.so not found; tried:
  /home/me/tamamo/node/lib/linux-x64/tamamo.so (package)
  /home/me/tamamo/tamamo/tamamo.so (checkout)
set TAMAMO_LIBRARY to its path, or build native/ (scripts/build-native.ps1 or scripts/build-native.sh)
```

`libraryCandidates()` returns the same list, and `libraryPath()` returns the path that is in use. The `lib/<platform>-<arch>/` directories are ignored by Git; copy a library there before you pack the package with `npm pack`.

## Send a request

For a single request, call a top-level function: `get`, `post`, `put`, `patch`, `delete`, `head`, `options` or `request`. Each call creates a session, sends the request and closes the session. Pass session options and request options in one object. By default, tamamo impersonates `chrome_160`.

```javascript
const tamamo = require('tamamo');

const r = await tamamo.get('https://httpbin.org/get', { params: { q: 'tamamo' } });
console.log(r.status, r.httpVersion);
// 200 2
console.log((await r.json()).args);
// { q: 'tamamo' }
```

The package has an ES module entry too:

```javascript
import tamamo, { Session, get } from 'tamamo';
```

TypeScript declarations come with the package (`index.d.ts`), with no build step.

## Use a session

A `Session` keeps connections, cookies and default headers between requests, like the tabs of one browser. Close it when you are done.

```javascript
const { Session } = require('tamamo');

const s = new Session({ profile: 'firefox_147', timeout: 20000 });
try {
  await s.get('https://httpbin.org/cookies/set?theme=dark');
  const r = await s.get('https://httpbin.org/cookies');
  console.log(await r.json());
  // { cookies: { theme: 'dark' } }
} finally {
  await s.close();
}
```

In Node.js 24 and later you can use `await using s = new Session(...)`, which closes the session at the end of the block.

`session.close(grace)` waits up to `grace` milliseconds (default 5000) for requests that are still running, then cancels them. It closes open response streams and WebSockets and frees the native session. Pass `null` to wait without a limit. A request on a closed session throws `SessionConfigurationError`.

### Session options

The options have the names of the Python `Session` parameters in camelCase and send the same JSON keys to the native library. The most used ones:

| Option | Python parameter | Value |
|---|---|---|
| `profile` (or `clientIdentifier`) | `client_identifier` | A profile name, for example `'chrome_160'`; see `profiles()` |
| `clientOs` | `client_os` | `'windows'`, `'macos'`, `'android'` or `'ios'`; by default the operating system of the profile |
| `headers` | `headers` | Default headers; `null` as a value removes a header of the profile |
| `headerOrder` | `header_order` | Header names in wire order |
| `cookies` | `cookies` | An object, a `Map` or a `CookieJar` |
| `proxy` | `proxy` | `http://`, `https://`, `socks5://`, `socks5h://`, `socks4://` or `socks4a://` URL; `''` means no proxy |
| `trustEnv` | `trust_env` | Read `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY` (default `true`) |
| `timeout` | `timeout` | Milliseconds, `[connect, read]`, `{ total, connect, read, write }` or `null` (default 30000) |
| `retries` | `retries` | A count or `{ total, backoff, maxBackoff, methods, statuses, respectRetryAfter }` (times in milliseconds) |
| `verify` | `verify` | `true`, `false` or the path of a PEM CA file |
| `cert` | `cert` | Client certificate: a PEM path or `[certificate, key]` |
| `httpVersion` | `http_version` | `'auto'`, `'1.1'`, `'2'` or `'3'` |
| `resolve` | `resolve` | Host name to IP address(es), used instead of DNS |
| `dns` | `dns` | A DNS-over-HTTPS URL or a DNS server address |
| `tcpSyn` | `tcp_syn` | The OS whose TCP SYN the connections send (`'profile'`, `'windows'`, `'macos'`, `'ios'`, `'linux'` or `'android'`); Windows only, see [Send the TCP SYN of another OS](tcp-syn.md) |
| `localAddress` | `local_address` | The local IP address to connect from |
| `maxContentSize` | `max_content_size` | Largest response body in bytes |

The other Python options are accepted under their camelCase names too: `forceHttp1`, `disableHttp3`, `disableSessionTickets`, `tlsResumption`, `serverNameOverwrite`, `randomTlsExtensionOrder`, `headerStyle`, `keepAlpn`, `noProxy`, `proxyAuth`, `proxyVerify`, `proxyCert`, `udpProxy`, and the custom TLS options such as `ja3String`, `h2Settings` and `pseudoHeaderOrder`. For what they do, see [Sessions](sessions.md), [Using proxies](proxies.md) and [Custom TLS fingerprints](custom-tls.md).

An unknown option throws a `TypeError` that names the option you probably meant, for example `did you mean "allowRedirects"`.

## Make requests

`session.request(method, url, options)` and the method shortcuts take these options:

| Option | Value |
|---|---|
| `params` | Query parameters: an object (array values repeat the key), a `Map`, `URLSearchParams` or a string |
| `headers` | Headers of this request; `null` as a value removes a session or profile header |
| `json` | A value sent as JSON, UTF-8 encoded (see [Differences from the Python package](#differences-from-the-python-package)) |
| `form` | Fields sent as `application/x-www-form-urlencoded`, or the fields of a multipart form with `files` |
| `files` | Files; the body becomes `multipart/form-data` |
| `body` | A string, a `Buffer`, a typed array, a `Blob`, a `Readable`, a web `ReadableStream` or an async iterable |
| `cookies` | Cookies of this request only |
| `timeout` | As the session option |
| `proxy` | A proxy for this request |
| `allowRedirects` | `false` returns the redirect response itself (default `true`) |
| `stream` | `true` returns when the headers arrive; read the body as a stream |
| `signal` | An `AbortSignal` that cancels the request |
| `retries`, `maxContentSize`, `headerOrder`, `hostOverride` | As in Python |

```javascript
await s.post('https://httpbin.org/post', { json: { name: 'tamamo' } });
await s.post('https://httpbin.org/post', { form: { user: 'USERNAME' } });
await s.post('https://httpbin.org/post', {
  form: { kind: 'report' },
  files: { upload: ['report.csv', fs.readFileSync('report.csv'), 'text/csv'] },
});
```

A file in `files` is its content, a `[filename, content, contentType, headers]` array (the Python tuple) or `{ filename, content, contentType, headers }`. The multipart body is byte for byte the body the Python package builds for the same fields and boundary. `encodeMultipart(fields, files, boundary)` returns it as `[body, contentType]`.

## Read the response

| Member | Value |
|---|---|
| `status` (and `statusCode`) | The status code |
| `statusText` | The reason phrase, for example `'OK'` |
| `ok` | Whether the status is in the range 200-399 |
| `headers` | Case-insensitive headers; `get(name)` joins repeated values with `, `, `getAll(name)` and `getSetCookie()` return every value |
| `url`, `history` | The final URL and the redirect responses that led to it, oldest first |
| `httpVersion` | `'1.1'`, `'2'` or `'3'` |
| `usedProtocol` | The protocol as the library reports it: `'HTTP/2.0'` |
| `cookies` | The cookies this response and its redirects set |
| `elapsed` | Milliseconds until the response headers |
| `attempts` | How many times the request was sent |
| `content` | The body as a `Buffer` |
| `text()`, `json()`, `bytes()`, `arrayBuffer()` | The body, as promises, as in `fetch` |
| `raiseForStatus()` | Throws `HTTPStatusError` when the status is outside 200-399 |

## Stream a response

With `stream: true`, the request returns when the headers arrive. The response is an async iterable of `Buffer` chunks; `stream()` returns a `Readable`, and `iterText()` yields text.

```javascript
const r = await s.get('https://example.com/large.bin', { stream: true });
for await (const chunk of r) {
  process.stdout.write(chunk);
}
```

Leaving the loop early, or calling `r.close()`, releases the native stream. `text()`, `json()` and `bytes()` read the rest of a streamed body.

## Stream an upload

Pass a `Readable`, a web `ReadableStream`, an async iterable or a large `Blob` as `body`. The native library reads the chunks as it sends them. Without a `Content-Length` header, HTTP/1.1 uses chunked transfer encoding.

```javascript
const fs = require('node:fs');

await s.put('https://example.com/upload', {
  body: fs.createReadStream('video.mp4'),
  headers: { 'Content-Length': String(fs.statSync('video.mp4').size) },
});
```

A streamed body is read once, so a request with one is not retried.

## Cancel a request

Pass an `AbortSignal`. Aborting cancels the request in the native library, and the promise rejects with `RequestCancelled`; its `cause` is the signal's reason.

```javascript
const controller = new AbortController();
setTimeout(() => controller.abort(), 1000);
try {
  await s.get('https://httpbin.org/delay/10', { signal: controller.signal });
} catch (error) {
  if (!(error instanceof tamamo.RequestCancelled)) throw error;
}
```

`AbortSignal.timeout(ms)` works too. A signal also ends a streamed body that is being read.

## Cookies

`session.cookies` is a `CookieJar` with the behavior of the Python one: cookies are stored by name, domain and path, and a cookie set without a domain goes to every host.

```javascript
s.cookies.set('sid', 'abc', { domain: 'example.com', path: '/' });
s.cookies.get('sid');                       // 'abc'
s.cookies.get('sid', null, { domain: 'example.com' });
s.cookies.toDict({ url: 'https://example.com/' });
s.cookies.remove('sid', { domain: 'example.com' });
s.cookies.clear();
```

`save(path, { format })`, `loadFile(path, { format })` and `CookieJar.fromFile()` read and write the same files as the Python package. For the formats, see [Cookies](cookies.md).

## Handle errors

Errors are `Error` subclasses with the names of the Python exceptions. They have the same hierarchy: `ReadTimeout` is a `Timeout`, `ConnectTimeout` is also a `ConnectError`, and every class derives from `TLSClientError`.

```javascript
try {
  await s.get('https://example.com/', { timeout: { connect: 3000, read: 10000 } });
} catch (error) {
  if (error instanceof tamamo.Timeout) {
    console.log('timed out:', error.stage);
  } else if (error instanceof tamamo.ConnectError) {
    console.log('could not connect:', error.message);
  } else {
    throw error;
  }
}
```

A `RequestError` has the fields of the Python one in camelCase: `kind`, `stage`, `method`, `url`, `elapsed` (milliseconds), `requestId`, `retryable`, `detail`, `response` and `attempts`. The error of the native library is in `cause`. For the classes and error kinds, see [Timeouts, retries, and errors](timeouts-and-errors.md).

An unknown profile, operating system or option value throws `SessionConfigurationError` from the `Session` constructor.

## WebSocket

`session.websocket(url, options)` opens a WebSocket with the profile's handshake, cookies and proxy, as in Python.

```javascript
const ws = await s.websocket('wss://echo.example.com/', { subprotocols: ['chat'] });
await ws.send('hello');
console.log(await ws.receive());
for await (const message of ws) {
  console.log(message);       // a string (text) or a Buffer (binary)
}
await ws.close();
```

The options are `headers`, `cookies`, `params`, `subprotocols`, `origin`, `compression`, `timeout`, `proxy`, `maxMessageSize`, `maxQueue` and `signal`. `receive(timeoutMs)` throws `ReadTimeout` when no message comes in time; the next message is not lost. The iteration ends on a normal close (1000, 1001, 1005); other closes throw `WebSocketClosed` with `code` and `reason`. For the handshake details, see [WebSocket](websocket.md).

## Profiles and fingerprints

```javascript
tamamo.profiles();                     // every profile name
tamamo.find('safari');                 // names that contain 'safari'
tamamo.Profiles.CHROME_160;            // 'chrome_160'
tamamo.defaultHeaders('chrome_160', 'macos');
const d = await tamamo.describe('chrome_160');
console.log(d.ja4, d.akamai_fingerprint);
```

`describe()` sends one request to a TLS server that it starts on 127.0.0.1, with no network access, and returns the report of Python's `tamamo.describe()` with the same snake_case keys. For what the fields mean, see [Diagnostics and fingerprint checks](diagnostics.md).

## How requests run

A request is started with the library's asynchronous call (`tamamo_call_start`) and runs on a goroutine. One worker thread of the package waits on the library's completion queue (`tamamo_call_wait`) for the whole process and passes each result to the event loop. Reads of a streamed body work the same way.

As a result, the event loop does not wait for the network, and the libuv thread pool (four threads by default) is not used for requests, so file system and DNS calls of the rest of the program are not delayed. On a Windows 11 test machine, 300 parallel requests to a local server that answers after 500 ms took about 0.7 s in total, and 1000 parallel requests over one HTTP/2 connection took about 0.3 s, with at most 90 ms of event loop delay.

The few calls of the library that block until the network moves (upload chunks, WebSocket reads and writes) run in worker threads of the package, up to 64, which exit when they are idle. Closing a response stream runs in a separate group of four threads, so uploads and WebSocket writes that wait for a slow server do not delay it. None of these threads keeps the process alive when there is no work.

The native library stays loaded until the process ends. When the process exits (`process.exit()`, an uncaught exception or the end of the program), the package closes the uploads and WebSockets that are still open and cancels the requests in flight, so a thread that waits in a write does not stop the process from exiting.

## Differences from the Python package

* There is one session class, `Session`, and it is asynchronous. There is no blocking API and no `AsyncSession`.
* Times are in milliseconds: `timeout`, `retries.backoff`, `Response.elapsed` and `RequestError.elapsed`. Python uses seconds.
* `text()`, `json()`, `bytes()` and `arrayBuffer()` return promises, as in `fetch`. `content` is the body as a `Buffer` once it is read.
* Request bodies use `body`, `form` and `json` instead of `data` and `json`. `files` works as in Python.
* A `json` body is encoded with `JSON.stringify`, which sends characters outside ASCII as UTF-8, as `fetch` and browsers do: `{"b":"é"}`. Python's `json=` escapes them (`{"b":"\u00e9"}`). The JSON value is the same, but the body bytes and `Content-Length` differ when a value has such characters.
* `status` is the status code; `statusCode` is an alias.
* Cancellation uses `AbortSignal` instead of task cancellation.
* `Headers` is the Python header class: case-insensitive, in insertion order, with `get`, `set`, `delete`, `pop`, `setdefault` and `update`. It is not the `fetch` `Headers` class.

## Limitations

* The package is not on npm, and it does not contain the native library: use a checkout, `TAMAMO_LIBRARY` or a copy in `node/lib/<platform>-<arch>/`.
* There are no adapters for other HTTP clients (the Python package has requests, httpx and Scrapy adapters) and no command line tool.
* `fingerprint_diff()`, `export_profile()` and `Session.from_profile()` of the Python package are not available.
* `describe()` covers TCP connections only, as in Python; it does not describe HTTP/3.

For the limits of the native library itself, see [Known limitations](limitations.md).

## Run the tests

The tests use only `node:test` and servers on 127.0.0.1, with the certificates in `node/test/fixtures/`. Some tests compare the results with the Python package and are skipped when `python` with the package is not available.

```shell
cd node
npm test
```
