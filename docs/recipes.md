# Recipes for common tasks

Copy and adapt these short code samples for tasks that come up often when you use tamamo.

## About these recipes

Each recipe shows one task with a minimal sample. The samples use https://example.com and https://httpbin.org; replace the URLs with the ones you need. For a guided introduction, see [Quickstart for tamamo](quickstart.md).

## Log in and keep cookies

A session stores the cookies that the server sets, so requests after a login are authenticated.

```python
from tamamo import Session

with Session(client_identifier="chrome_152", timeout=20) as s:
    s.get("https://example.com/login")
    s.post(
        "https://example.com/login",
        data={"user": "USERNAME", "password": "PASSWORD"},
    )
    r = s.get("https://example.com/account")
```

Replace `USERNAME` and `PASSWORD` with your credentials. For more information, see [Sessions](sessions.md).

## Save cookies and load them later

Export the cookie jar to reuse the cookies in another session or after a restart.

```python
from tamamo import CookieJar, Session

with Session() as s:
    s.get("https://httpbin.org/cookies/set?session=abc")
    print(s.cookies.to_dict())
    # {'session': 'abc'}
    saved = s.cookies.export()

with Session(cookies=CookieJar(saved)) as s:
    r = s.get("https://httpbin.org/cookies")
```

`export()` returns a list of dicts in the Cookie-Editor format, so you can also pass cookies exported from a browser with that extension. To set a cookie yourself, call `s.cookies.set("consent", "yes", domain="example.com")`.

## Send a cookie with one request

Cookies that you pass to a request are sent with that request only and aren't stored in the jar.

```python
from tamamo import Session

with Session() as s:
    r = s.get("https://httpbin.org/cookies", cookies={"preview": "1"})
```

For more information, see [Cookies](cookies.md).

## Impersonate an Android app

Use an okhttp profile and set the headers of the app you impersonate.

```python
from tamamo import Session

with Session(client_identifier="okhttp4_android_13") as s:
    r = s.post(
        "https://api.example.com/v1/login",
        json={"user": "USERNAME"},
        headers={
            "User-Agent": "MyApp/5.2.0 (Android 14; Pixel 8)",
            "X-App-Version": "5.2.0",
        },
    )
```

okhttp profiles build the request like okhttp 4: without browser headers, with `Host`, `Connection: Keep-Alive`, and `Accept-Encoding: gzip`, and with their own `User-Agent` if you don't set one. For more information, see [Browser and app profiles](profiles.md).

## Set timeouts

Pass `timeout` to a session or a request to limit how long tamamo waits. By default, a whole request gets 30 seconds.

```python
from tamamo import Session, TimeoutConfig

# 5 seconds to connect, 15 seconds between chunks, 60 seconds in total
timeouts = TimeoutConfig(total=60, connect=5, read=15)

with Session(timeout=timeouts) as s:
    r = s.get("https://httpbin.org/get")
    # A longer limit for one request
    r = s.get("https://httpbin.org/delay/3", timeout=120)
```

A number, such as `timeout=10`, limits the whole request. A tuple, such as `timeout=(5, 20)`, sets the connect and read timeouts.

## Handle request errors

Every network error is a subclass of `tamamo.RequestError` with a machine-readable `kind`, the `stage` where it failed, `url`, `elapsed`, and `retryable`.

```python
import tamamo

with tamamo.Session() as s:
    try:
        r = s.get("https://httpbin.org/status/503")
        r.raise_for_status()
    except tamamo.Timeout as e:  # ConnectTimeout, ReadTimeout, WriteTimeout
        print("slow:", e.stage, e.elapsed)
    except tamamo.ProxyError:  # proxy unreachable or refused
        print("proxy failed")
    except tamamo.ConnectError as e:  # DNS, refused connection, TLSError
        print("cannot connect:", e.kind)
    except tamamo.HTTPStatusError as e:  # from raise_for_status()
        print("status:", e.response.status_code)
    except tamamo.RequestError as e:  # any other network error
        print(e.kind, e)
```

Invalid session options, including a malformed `ja3_string`, raise `SessionConfigurationError` when you create the session, before any network access. An extension in `ja3_string` that tamamo does not support is reported by the first request instead. For more information, see [Timeouts, retries, and errors](timeouts-and-errors.md).

## Retry failed requests

tamamo repeats a failed request only when you ask it to, with `retries`.

```python
from tamamo import Retry, Session

# Repeat timeouts, dropped connections, and connection failures
with Session(retries=3) as s:
    r = s.get("https://httpbin.org/get")
    print(r.attempts)  # how many times the request was sent
    # 1

# Also repeat 429 and 503 responses, honoring Retry-After
retry = Retry(total=5, statuses={429, 503})
with Session(retries=retry) as s:
    r = s.get("https://httpbin.org/get")
```

A failure that may have happened after the request was sent is repeated only for idempotent methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT`, and `DELETE`), because the server may already have processed a `POST`. To repeat every method, use `Retry(methods=None)`. For a hand-written retry loop, see `examples/errors_and_retries.py` in the [Examples](../examples/README.md).

## Limit concurrent requests in asyncio

Use an `asyncio.Semaphore` to cap how many requests run at the same time.

```python
import asyncio

from tamamo import AsyncSession

limit = asyncio.Semaphore(10)


async def fetch(s, url):
    async with limit:
        return await s.get(url)


async def main():
    async with AsyncSession() as s:
        urls = [f"https://httpbin.org/get?page={i}" for i in range(50)]
        pages = await asyncio.gather(*(fetch(s, url) for url in urls))
        print(len(pages))
        # 50


asyncio.run(main())
```

All async sessions in a process share a pool that runs 64 requests at a time. For more, call `AsyncSession.configure_executor(workers=256)` before the first request.

## Download a large file

Pass `stream=True` to read the body in chunks instead of loading it into memory.

```python
from tamamo import Session

with Session() as s:
    url = "https://example.com/big.iso"
    with s.get(url, stream=True) as r:
        r.raise_for_status()
        with open("big.iso", "wb") as f:
            for chunk in r.iter_bytes(1 << 20):
                f.write(chunk)
```

In asyncio, use `async for chunk in r.aiter_bytes()` or `await r.aread()`. To reject large responses, pass `max_content_size=10_000_000` to the session or the request; a bigger body raises `ResponseTooLarge`. For more information, see [Working with responses](responses.md).

## Upload a file

Pass `files` to send a `multipart/form-data` request, and `data` for the other form fields.

```python
from tamamo import Session

with Session() as s:
    with open("report.pdf", "rb") as f:
        r = s.post(
            "https://httpbin.org/post",
            data={"title": "Report"},
            files={"file": ("report.pdf", f, "application/pdf")},
        )
```

For more information, see [Making requests](requests.md).

## Send requests through a proxy

Pass the proxy URL to the session, or to a single request.

```python
from tamamo import Session

with Session(proxy="http://USER:PASSWORD@PROXY-HOST:8080") as s:
    r = s.get("https://httpbin.org/ip")
    # A different proxy for one request
    r = s.get("https://httpbin.org/ip", proxy="socks5://PROXY-HOST:1080")
    # No proxy for one request
    r = s.get("https://httpbin.org/ip", proxy="")
```

Replace `USER`, `PASSWORD`, and `PROXY-HOST` with your proxy's details. tamamo supports the `http`, `https`, `socks5`, `socks5h`, `socks4`, and `socks4a` schemes, and `r.connection_info` shows the proxy address and how long the path through the proxy took. For more information, see [Using proxies](proxies.md).

## Use HTTP/3

Set `http_version` when you create the session. By default, tamamo picks HTTP/2 or HTTP/1.1 through ALPN, like a browser.

```python
from tamamo import Session

# HTTP/3 over QUIC, racing a TCP connection like Chrome
with Session(client_identifier="chrome_152", http_version="3") as s:
    r = s.get("https://example.com/")
    print(r.http_version)
```

`http_version="2"` requires HTTP/2 and raises `ProtocolError` instead of falling back to HTTP/1.1, and `http_version="1.1"` uses HTTP/1.1 only. Captured HTTP/3 fingerprints are available for 73 profiles: Chrome, Edge, Brave, Opera, Firefox, Safari on iOS and macOS, Chrome on iOS, and URLSession. Through a proxy, HTTP/3 works only with SOCKS5, either as `proxy` or as `udp_proxy`. For more information, see [HTTP/1.1, HTTP/2, and HTTP/3](protocols.md).

## Check the fingerprint

Every response carries the fingerprint of what tamamo actually sent, so you can check it against any HTTPS server.

```python
from tamamo import Session

with Session(client_identifier="firefox_148") as s:
    r = s.get("https://example.com/")
    print(r.fingerprint["ja4"])
    print(r.fingerprint["ja3"])
    print(r.fingerprint["akamai_fingerprint"])  # HTTP/2
```

To compare a fingerprint with the expected one, call `tamamo.fingerprint_diff(expected, actual)`. To save the settings of a session, call `s.export_profile()` and recreate it with `Session.from_profile()`. For a trace that is safe to share in a bug report, call `r.trace()`. For more information, see [Diagnostics and fingerprint checks](diagnostics.md).

## Use a custom TLS fingerprint

If the client you need has no profile, set the ClientHello with a JA3 string. tamamo takes the remaining settings, such as signature algorithms, key shares, ALPN, and HTTP/2, from Chrome unless you set them.

```python
from tamamo import Session

JA3 = (
    "771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49162-"
    "49161-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-34-18-"
    "51-43-13-45-28-27-65037,4588-29-23-24-25-256-257,0"
)

with Session(ja3_string=JA3) as s:
    r = s.get("https://example.com/")
```

For all low-level options, see [Custom TLS fingerprints](custom-tls.md). For a Firefox-like setup, see `examples/custom_ja3.py`.

## Reset connections after a network change

Call `reset_connection()` to drop the session's connections, so the next request opens a new one.

```python
from tamamo import Session

with Session() as s:
    s.get("https://httpbin.org/get")
    s.reset_connection()
    r = s.get("https://httpbin.org/get")
```

## Further reading

* [About tamamo](about-tamamo.md)
* [Known limitations](limitations.md)
