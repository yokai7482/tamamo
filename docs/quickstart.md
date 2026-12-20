# Quickstart for tamamo

Install tamamo and send your first requests that look like a real browser in about five minutes.

## Introduction

This quickstart is for Python developers who know the basics of HTTP. You will install tamamo, send a first request, reuse a session, choose which browser to impersonate, send JSON and form data, and run requests concurrently with asyncio.

## Prerequisites

* Python 3.11 or later on Windows x64, Linux x86-64 or aarch64, or macOS 12 or later
* Network access to https://httpbin.org, a service that echoes your requests back

## Install tamamo

Install the package from PyPI:

```shell
python -m pip install tamamo
```

The wheels include the native library and have no Python dependencies. For other platforms, see [Installing tamamo](installation.md).

## Send your first request

For a single request, call a module-level function: `tamamo.get`, `post`, `put`, `patch`, `delete`, `head`, `options`, or `request`. Each call creates a session, sends the request, and closes the session again. By default, tamamo impersonates the latest Chrome, `chrome_160`.

```python
import tamamo

r = tamamo.get("https://httpbin.org/get", params={"q": "tamamo"})
print(r.status_code, r.http_version)
# 200 2
print(r.json()["args"])
# {'q': 'tamamo'}
```

The response object has the attributes you would expect from a Python HTTP client:

* `status_code` and `ok`: The status and whether it is in the range 200-399
* `text`, `content`, and `json()`: The body as a string, as bytes, and parsed from JSON
* `headers`: A dict that maps each header name to a list of values; `r["content-type"]` looks up one header case-insensitively
* `url` and `history`: The final URL and the redirect responses that led to it
* `http_version`: `"1.1"`, `"2"`, or `"3"`
* `elapsed`: The time the request took, in seconds
* `raise_for_status()`: Raises `HTTPStatusError` for any status outside the range 200-399

For more information, see [Working with responses](responses.md).

## Reuse a session

For several requests, use a `Session`. It keeps connections, cookies, and headers between requests, so later requests are faster and look like the same browser tab.

```python
from tamamo import Session

with Session(timeout=20) as s:
    s.get("https://httpbin.org/cookies/set?theme=dark")
    r = s.get("https://httpbin.org/cookies")
    print(r.json())
    # {'cookies': {'theme': 'dark'}}
```

Keep these rules in mind when you work with sessions:

* Close the session to release its connections, either with a `with` block or by calling `s.close()`.
* You can share one `Session` between several threads.
* A session uses the proxy from `HTTP_PROXY`, `HTTPS_PROXY`, or `ALL_PROXY` unless you pass `proxy=` or `trust_env=False`. For more information, see [Using proxies](proxies.md).
* Transport settings, such as the profile, the default proxy, `verify`, and `http_version`, are fixed when you create the session. Per request, you can pass `proxy`, `timeout`, `headers`, `cookies`, `allow_redirects`, and other options.

For more information, see [Sessions](sessions.md).

## Choose a profile

The `client_identifier` argument picks the browser or app that tamamo impersonates. The profile sets the TLS handshake, the HTTP/2 settings, and the default headers. These are some commonly used profiles.

| Client | Profiles |
| --- | --- |
| Desktop Chrome | `chrome_160` (default), `chrome_152` |
| Edge, Brave, and Opera | `edge_159`, `brave_159`, `opera_142` |
| Firefox | `firefox_162`, `firefox_161` |
| Safari | `safari_ios_27_2`, `safari_macos_27_2`, `safari_ipad_15_6` |
| Chrome on iPhone, iOS apps | `chrome_ios_27_2`, `cfnetwork_ios_27_2` |
| Android apps on okhttp | `okhttp4_android_13`, `okhttp4_conscrypt` |
| Tor Browser | `tor_145` |

You can list and search the profiles, and use the `Profiles` constants instead of strings:

```python
import tamamo
from tamamo import Profiles, Session

print(len(tamamo.ALL_IDENTIFIERS))
# 131
print(tamamo.find("firefox_14"))
# ['firefox_146_PSK', 'firefox_147', 'firefox_147_PSK', 'firefox_148']

with Session(client_identifier=Profiles.SAFARI_IOS_27_2) as s:
    print(s.headers["User-Agent"])
```

To present a browser on another operating system, pass `client_os`, for example `client_os="macos"`. It changes the platform headers, such as `User-Agent` and `sec-ch-ua-platform`, without touching the TLS fingerprint. For more information, see [Browser and app profiles](profiles.md).

## Set headers

Each session starts with the default headers of its profile, in the browser's order. `s.headers` is a case-insensitive dict that you can change, and headers you pass to a request apply to that request only.

```python
from tamamo import Session

with Session(client_identifier="firefox_148") as s:
    s.headers["Referer"] = "https://example.com/"
    r = s.get(
        "https://httpbin.org/headers",
        headers={"X-Request-Id": "42", "Upgrade-Insecure-Requests": None},
    )
```

A header set to `None` is removed from that request. Headers go on the wire in insertion order, except with Firefox, Tor Browser, Safari 16 and 17 on iOS, Safari 18 and later, Chrome on iOS, and URLSession profiles, which use the order of their client. `header_order=[...]` puts the names you list first. If you don't set `Accept-Encoding`, the transport asks for compressed responses and tamamo decompresses them for you. To see the defaults of a profile, call `tamamo.default_headers("firefox_148")`. For more information, see [Making requests](requests.md).

## Send data

The request methods accept the body in the same way as other Python HTTP clients:

* `params`: Query parameters; a list value repeats the parameter
* `json`: An object serialized to JSON, with `Content-Type: application/json`
* `data`: A dict sent as an HTML form, or `bytes` or `str` sent as they are
* `files`: Files for a `multipart/form-data` upload

This example sends JSON and a form:

```python
from tamamo import Session

with Session() as s:
    r = s.post("https://httpbin.org/post", json={"name": "tamamo"})
    print(r.json()["json"])
    # {'name': 'tamamo'}

    r = s.post("https://httpbin.org/post", data={"user": "alice"})
    print(r.json()["form"])
    # {'user': 'alice'}
```

tamamo follows up to 20 redirects. To get the redirect response itself, pass `allow_redirects=False`.

## Make requests with asyncio

`AsyncSession` has the same parameters and methods as `Session`, and each request method is a coroutine:

```python
import asyncio

from tamamo import AsyncSession


async def main():
    async with AsyncSession(timeout=20) as s:
        urls = [f"https://httpbin.org/get?page={i}" for i in range(10)]
        pages = await asyncio.gather(*(s.get(url) for url in urls))
        print([r.status_code for r in pages])


asyncio.run(main())
```

Cancelling an asyncio task also cancels its network request, and Ctrl+C interrupts a sync request.

## Next steps

You installed tamamo, sent requests with one-shot calls and sessions, chose a profile, and ran requests concurrently with asyncio. From here, you can:

* Read [About tamamo](about-tamamo.md) to learn what a browser fingerprint consists of and how tamamo reproduces it.
* Copy a ready-made solution from [Recipes for common tasks](recipes.md), such as downloading a large file or retrying failed requests.
* Set limits and handle failures with [Timeouts, retries, and errors](timeouts-and-errors.md).

## Further reading

* [Cookies](cookies.md)
* [Using proxies](proxies.md)
* [HTTP/1.1, HTTP/2, and HTTP/3](protocols.md)
* [Diagnostics and fingerprint checks](diagnostics.md)
