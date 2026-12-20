# Using tamamo with requests and httpx

Send the requests of existing `requests` or `httpx` code through tamamo, with a browser profile's TLS, HTTP/2, HTTP/3, and headers. This page explains how to mount the adapters, which headers they send, what the library and tamamo each own, and what the adapters can't do.

## About the adapters

tamamo has a transport adapter for `requests` and transports for `httpx`:

| Library | Class | Mount it with |
|---|---|---|
| `requests` | `tamamo.adapters.requests.TamamoAdapter` | `requests.Session.mount()` |
| `httpx` | `tamamo.adapters.httpx.TamamoTransport` | `httpx.Client(transport=...)` |
| `httpx` in asyncio | `tamamo.adapters.httpx.AsyncTamamoTransport` | `httpx.AsyncClient(transport=...)` |

The library on top keeps its API, redirects, cookies, authentication, and hooks. For each hop, the adapter builds one tamamo request and turns tamamo's response into the library's response. The connection, the TLS handshake, the HTTP/2 or HTTP/3 settings, and the browser headers are tamamo's.

Use an adapter when you have code, or a third-party package, that already takes a `requests.Session` or an `httpx.Client`, and you want it to look like a browser on the wire. For new code, use tamamo's own `Session` and `AsyncSession`: they reach every feature, including per-request protocol selection, the cookie jar with browser rules, diagnostics, and WebSocket.

tamamo does not depend on either library. Install the one you use, or the extra: `pip install "tamamo[requests]"` or `pip install "tamamo[httpx]"`.

## Use tamamo with requests

Mount one adapter for both schemes. The keyword arguments are the options of `tamamo.Session`, and `profile=` is `client_identifier=`.

```python
import requests
from tamamo.adapters.requests import TamamoAdapter

s = requests.Session()
adapter = TamamoAdapter(profile="chrome_146")
s.mount("https://", adapter)
s.mount("http://", adapter)

r = s.get("https://example.com/", timeout=(5, 30))
print(r.status_code, r.headers["Content-Type"], r.raw.version)  # raw.version is 20 for HTTP/2
s.close()  # closes the adapter and the tamamo session it made
```

`stream=True`, `iter_content()`, `iter_lines()`, and `r.raw.read()` read the body as tamamo receives it.

## Use tamamo with httpx

Pass the transport to the client. The client's `close()` closes the transport and the tamamo session it made.

```python
import httpx
from tamamo.adapters.httpx import TamamoTransport

with httpx.Client(transport=TamamoTransport(profile="chrome_146"), follow_redirects=True) as client:
    r = client.get("https://example.com/")
    print(r.status_code, r.http_version)  # HTTP/2

    with client.stream("GET", "https://example.com/large") as r:
        for chunk in r.iter_bytes():
            ...
```

## Use tamamo with httpx in asyncio

`AsyncTamamoTransport` runs over `tamamo.AsyncSession`, so no thread waits for a request.

```python
import asyncio

import httpx
from tamamo.adapters.httpx import AsyncTamamoTransport


async def main() -> None:
    async with httpx.AsyncClient(transport=AsyncTamamoTransport(profile="chrome_146")) as client:
        responses = await asyncio.gather(*(client.get(f"https://example.com/{n}") for n in range(10)))
        print([r.status_code for r in responses])

asyncio.run(main())
```

## Use a session you created

Pass a tamamo session with `session=` instead of Session options. The adapter doesn't close it; close it yourself. The adapter replaces the session's cookie jar with one that keeps nothing, because the library on top owns cookies, so don't use the session for other requests that need cookies. A session whose jar already holds cookies raises `ValueError`: put those cookies into the library's jar instead.

```python
import requests
import tamamo
from tamamo.adapters.requests import TamamoAdapter

with tamamo.Session(client_identifier="firefox_147", proxy="socks5h://127.0.0.1:1080") as session:
    s = requests.Session()
    s.mount("https://", TamamoAdapter(session=session))
    s.get("https://example.com/")
```

`TamamoTransport` and `AsyncTamamoTransport` take `session=` the same way, a `tamamo.Session` and a `tamamo.AsyncSession`.

## Which headers are sent

`requests.Session` and `httpx.Client` add their own headers to every request: `User-Agent: python-requests/2.x` or `python-httpx/0.x`, `Accept: */*`, `Accept-Encoding`, and `Connection: keep-alive`. A browser profile has its own values for these headers and its own header order, and a python `User-Agent` alone gives the client away.

So the adapters drop each header whose value equals the library's default, and the profile's header takes its place, in the profile's position. A header that you set to any other value, on the request or on the library's session, is sent with your value. With the defaults alone, the adapters send the same headers, in the same order, as tamamo's own session with the profile.

The adapters also leave out these headers, which tamamo writes itself:

* `Host`, from the URL.
* `Content-Length` and `Transfer-Encoding`. tamamo sends `Content-Length` for a body of known length and chunks a generator body, as the libraries do. A streamed body with a `Content-Length` that the library or you set keeps it, and tamamo sends the body with that length.

A body that the library sends without `Content-Type`, such as `data=b"..."` in requests or `content=b"..."` in httpx, has no `Content-Type` through the adapter either. tamamo's own API would add `application/octet-stream`.

## What the library owns and what tamamo owns

| Feature | Owner | Notes |
|---|---|---|
| Redirects | Library | Each request goes out with `allow_redirects=False`. `r.history`, `allow_redirects=` in requests, and `follow_redirects=` in httpx work as usual. |
| Cookies | Library | The library sends its cookies in the `Cookie` header and stores `Set-Cookie` from each response, including the hops of a redirect. The tamamo session keeps no cookies. |
| Authentication, hooks, and event hooks | Library | |
| Retries | tamamo | Pass `retries=` to the adapter; it applies to each hop. The adapter replaces `HTTPAdapter`, so requests' `max_retries` doesn't exist. |
| Connections and the pool | tamamo | HTTP/1.1 keep-alive, HTTP/2 multiplexing, and HTTP/3 are tamamo's, by the profile. |
| Content decoding | tamamo and library | tamamo decodes `gzip`, `deflate`, `br`, and `zstd`; the library decodes other codings. See [Response bodies](#response-bodies). |
| Proxies with requests | Library and tamamo | requests picks the proxy for the URL, from `proxies=` and, with `trust_env`, from the environment, and the adapter sends the request through it with tamamo's `proxy=`. A request without a proxy goes direct, or through the proxy of a session that you gave with `session=`. |
| Proxies with httpx | tamamo | httpx's `proxy=` and `mounts=` apply to httpx's own transports, and httpx ignores the environment when you pass `transport=`. Pass `proxy=` to the adapter. A transport that you create without `proxy=` uses the environment variables, as a tamamo session does. |
| TLS verification and client certificates | tamamo | See [TLS settings](#tls-settings). |

### TLS settings

A tamamo session fixes `verify` and `cert` when you create it.

* With requests, `verify=` and `cert=` on a request or on `requests.Session` other than the defaults (`True` and `None`) use a second tamamo session with the adapter's options and these values. The adapter creates it at the first such request and reuses it. An adapter that you gave a session raises `SessionConfigurationError` instead, unless the values are the session's own. requests turns the `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE` environment variables into `verify=`: an adapter that creates its sessions then verifies with that bundle, as requests does, and an adapter that you gave a session ignores it and verifies as that session does.
* With httpx, the client's `verify=` and `cert=` apply only to httpx's own transports. Pass `verify=` and `cert=` to the adapter.

## Timeouts

| Library setting | tamamo limit |
|---|---|
| requests `timeout=5` | `connect=5`, `read=5`, as in requests: neither limits the whole request |
| requests `timeout=(3, 30)` | `connect=3`, `read=30` |
| requests `timeout=None` | No limit. A session that the adapter creates has no default timeout, as requests. |
| requests `timeout=urllib3.Timeout(connect, read, total)` | `connect`, `read`, and `total`. A `total` shorter than `connect` limits connecting too. |
| httpx `Timeout(connect, read, write, pool)` | `connect`, `read`, and `write`. tamamo has no pool limit, so `pool` is ignored. |

The read limit is the wait for the response headers and the longest pause between parts of the body. For more information, see [Timeout stages](timeouts-and-errors.md#timeout-stages).

## Errors

The adapters raise the library's exceptions. The tamamo exception is the `__cause__`, and the library's exception has the `request`.

| tamamo exception | requests | httpx |
|---|---|---|
| `ConnectTimeout` | `ConnectTimeout` | `ConnectTimeout` |
| `ReadTimeout` | `ReadTimeout` | `ReadTimeout` |
| `WriteTimeout` | `Timeout` | `WriteTimeout` |
| `Timeout` (the session's total limit) | `Timeout` | `TimeoutException` |
| `ProxyError` | `ProxyError` | `ProxyError` |
| `TLSError` | `SSLError` | `ConnectError` |
| `ProtocolError` | `ConnectionError` | `RemoteProtocolError` |
| `ConnectionClosed` | `ConnectionError` | `RemoteProtocolError` |
| Other `ConnectError` | `ConnectionError` | `ConnectError`, or `WriteError` and `ReadError` after the connection was made |
| `InvalidRequestError` | `InvalidURL`, `InvalidHeader`, or `RequestException` | `LocalProtocolError` |
| Any other `RequestError` | `RequestException` | `TransportError` |

With requests, a connection that breaks while the body is read raises `ChunkedEncodingError`, as in requests. A read timeout while the body is read raises `ReadTimeout`; requests with urllib3 raises `ConnectionError` there. Catch `requests.RequestException` to handle both.

## Response bodies

tamamo decodes the body when the first `Content-Encoding` header is exactly `gzip`, `deflate`, `br`, or `zstd`. Other bodies, such as `x-gzip`, `GZIP`, or `gzip, gzip` (two codings in one header), come as the server sent them, and so does every coding after the first header.

* With requests, the response keeps the server's `Content-Encoding` and `Content-Length` headers, as with urllib3. `r.content`, `iter_content()`, and `r.raw.read()` return the decoded body: the adapter decodes the codings that tamamo didn't decode with urllib3's decoders, as urllib3 would. Unlike urllib3, `r.raw.read(decode_content=False)` also returns the body decoded, and `r.raw.tell()` counts decoded bytes: the encoded body is not available. A body that fails to decode raises `ContentDecodingError`.
* With httpx, when tamamo has decoded the body, the `Content-Encoding` header of that coding and the `Content-Length` header are removed, so httpx doesn't decode it again. Codings that tamamo didn't decode keep their headers, and httpx decodes them as over its own transport. `iter_raw()` returns the body as tamamo returns it. The response to `HEAD` keeps all its headers.

Repeated response headers are joined with `, ` in requests' `r.headers`, as urllib3 joins them. Each `Set-Cookie` header is still read on its own for the cookie jar. In httpx, `r.headers.get_list()` returns each value.

## Limitations

* The adapters reach only what a tamamo session sets. Per-request tamamo options, such as `http_version=` on one request, `cookies=` with browser rules, or a profile per request, aren't available. Set the protocol for the whole adapter, for example `TamamoAdapter(profile="chrome_146", http_version="3")`.
* A header that you set to exactly the library's default value, such as `Accept: */*`, is dropped like the default. To send it, set it on the tamamo session: `TamamoAdapter(profile="chrome_146", headers={"Accept": "*/*"})`.
* tamamo's response details, such as the request ID and the connection information, aren't on the library's response. In requests, `r.reason` is the standard reason phrase of the status code, not the server's.
* tamamo sends header values as UTF-8. A header value in `bytes` must be UTF-8, or requests raises `InvalidHeader`. A `str` value that is not ASCII is sent as UTF-8, while requests with urllib3 sends it as Latin-1.
* In requests, a header set to `None`, such as `headers={"User-Agent": None}`, is removed by requests before the adapter sees it, so the profile's header is sent. To send no such header, set it to `None` on the tamamo session: `TamamoAdapter(profile="chrome_146", headers={"User-Agent": None})`.
* WebSocket isn't available through the adapters. Use `Session.ws_connect()`.
* The library's connection pool settings, such as requests' `pool_maxsize` and httpx's `limits=`, don't apply. tamamo's pool does.

## Further reading

* [Sessions](sessions.md): the options that the adapters take.
* [Browser and app profiles](profiles.md): the available profiles.
* [Cookies](cookies.md): tamamo's cookie jar, for code that uses tamamo directly.
* [Timeouts, retries, and errors](timeouts-and-errors.md): `retries=` and the exception hierarchy.
* [HTTP/1.1, HTTP/2, and HTTP/3](protocols.md): `http_version=` and protocol selection.
