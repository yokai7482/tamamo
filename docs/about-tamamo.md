# About tamamo

tamamo reproduces the network traffic of a specific browser or app, so that a server sees the same handshake, frames, and headers it would see from that client.

## Why the connection matters

Servers, CDNs, and bot-detection services don't rely only on the `User-Agent` header to identify a client. They also look at how the client connects: which TLS options it offers, how it configures HTTP/2 or HTTP/3, and which headers it sends in which order. A Python client built on the standard library connects differently from Chrome, even when it copies Chrome's `User-Agent`.

tamamo closes that gap. You choose a profile such as `chrome_152` or `safari_ios_27_2`, and tamamo sends what that client sends. You can use it to test how your own services treat different clients, to research fingerprinting, and to talk to services that only accept traffic from real browsers.

## What a fingerprint consists of

A client fingerprint is the combination of everything a client reveals before and while it sends a request. tamamo reproduces these layers.

### TLS ClientHello

The ClientHello is the first message of the TLS handshake. It lists the TLS versions, cipher suites, extensions, supported groups and key shares, signature algorithms, ALPN protocols, and other options the client offers, in a specific order. Some browsers also add random GREASE values, and newer versions offer options such as ECH and certificate compression.

Two common hashes summarize the ClientHello:

* `JA3`: the TLS version, cipher suites, extensions, supported groups, and point formats, in the order the client sent them
* `JA4`: a newer format that also covers ALPN and signature algorithms and is not affected by the extension order

Chrome and other Chromium-based browsers shuffle their TLS extensions on every connection from version 110 on, so tamamo does the same for Chrome, Edge, Brave, and Opera profiles of these versions. The `random_tls_extension_order` session option controls this behavior.

### HTTP/2 settings and priorities

When a connection uses HTTP/2, the client sends a SETTINGS frame, a connection-level WINDOW_UPDATE, optional PRIORITY frames, and the pseudo-headers (`:method`, `:authority`, `:scheme`, and `:path`) in a client-specific order. Together these values make up the Akamai HTTP/2 fingerprint. Each profile carries the values of its browser, and Chromium-based profiles from version 124 also send the `priority` header that Chrome sends.

### Headers and their order

Each profile has a set of default headers, such as `User-Agent`, `Accept`, `Accept-Language`, `Accept-Encoding`, and the `sec-ch-ua` and `Sec-Fetch-*` headers of Chromium-based browsers. tamamo sends them in the order the browser uses. Over HTTP/1.1, header names keep the browser's spelling, and over HTTP/2 and HTTP/3 they are lowercase. The okhttp profiles for Android apps build the request like okhttp 4 instead, without browser headers.

### HTTP/3 and QUIC

HTTP/3 runs over QUIC, which has its own fingerprint: the QUIC ClientHello, the transport parameters, the layout of the first packets, the HTTP/3 SETTINGS, priorities, and the QPACK streams. For 81 profiles, tamamo uses values captured from real clients: Chromium 99-160, Opera 89-91, the Edge, Brave, and Opera releases added from captures, Firefox 102-162, and Safari, Chrome, and URLSession on an iPhone with iOS 26.6-27.2, Safari and URLSession on iOS 16.7, Safari 17.0 and 18.6 and URLSession of iOS 18.0 in the iOS Simulator, and Safari 26.6 and 27.2 on macOS 15 and 26. `edge_99`, `edge_101`, `edge_131`, `edge_latest`, and `brave_146` reuse the Chromium capture of the same major version.

### What tamamo doesn't reproduce

tamamo works at the TLS, HTTP, and QUIC layers. The TCP/IP fingerprint, such as the TTL, window size, and TCP options, comes from the operating system that runs your code. tamamo also doesn't run JavaScript, load subresources, or imitate the timing of a browser. For more information, see [Known limitations](limitations.md).

## How tamamo works

tamamo has two parts: a Python package and a native library written in Go.

```text
Python (tamamo/)                        Go (native/, c-shared library)
Session / AsyncSession     -- ctypes -->  tamamo_call(JSON)
headers, CookieJar,                         profile: uTLS ClientHello,
validation, exceptions                      HTTP/2 SETTINGS, QUIC/HTTP/3,
                                            redirects, cookies per hop
Response                   <-- JSON ---   body (buffered or streamed),
                                            history, timings, fingerprint
```

The Python package holds the state of each session: the profile, the headers, and the cookie jar. It validates your options, encodes the request body, and calls the native library through `ctypes` with a JSON description of the request. tamamo loads the native library the first time it needs it.

The Go library holds the connections, pooled per session. It builds the ClientHello, speaks HTTP/1.1, HTTP/2, and HTTP/3, connects through proxies, follows redirects, and computes the JA3, JA4, and Akamai fingerprints of what it actually sent. Every response carries these values in `r.fingerprint`, so you can check the result. For more information, see [Diagnostics and fingerprint checks](diagnostics.md).

Each request receives a snapshot of the session's cookie jar. The Go side picks the cookies for every redirect hop according to RFC 6265 and returns only the changes, which tamamo applies to the jar.

### Upstream libraries

The Go library is built on modified copies of these open-source modules:

* [tls-client](https://github.com/bogdanfinn/tls-client): browser profiles and the HTTP client
* [fhttp](https://github.com/bogdanfinn/fhttp): a fork of Go's `net/http` with control over header order and HTTP/2 frames
* [uTLS fork](https://github.com/bogdanfinn/utls): a fork of uTLS, a TLS library that can build any ClientHello
* [quic-go](https://github.com/quic-go/quic-go): the QUIC and HTTP/3 implementation, in a fork that uses uTLS
* `qpack`: header compression for HTTP/3

The copies live in `native/third_party`, and tamamo's changes are kept as patch files next to them. CI checks that each copy matches its upstream release plus those patches. For more information, see [Developing tamamo](development.md).

## Why each session has one profile

A real browser doesn't change its TLS handshake or HTTP/2 settings between requests. A session in tamamo works the same way: the profile, the operating system, the default proxy, `verify`, `http_version`, and the other transport options are fixed when you create the session. If you assign one of these options later, tamamo raises an `AttributeError` that tells you to create a new session.

This rule keeps every connection in the session's pool consistent with one client, and it lets tamamo reuse connections safely. Options that don't change the fingerprint, such as `proxy`, `timeout`, `headers`, `cookies`, and `allow_redirects`, can still change per request. To impersonate several clients at once, create one session for each.

## Threads and asyncio

A `Session` is safe to use from several threads. `ctypes` releases the GIL while the native library works, so requests from different threads run in parallel.

On the main thread, tamamo runs the blocking native call on a helper thread and waits for it in short slices, so that Ctrl+C raises `KeyboardInterrupt` and aborts the request.

`AsyncSession` starts each request in the native library and returns to the event loop at once: no thread waits while the request runs. One thread per process collects the results of all requests and hands each to the event loop of its request, and reads of a streamed body work the same way. A shared thread pool still runs work that would block the event loop, such as reading files for `files=` or a file object in `data=`, closing what cancelled requests leave, and WebSocket calls. A streamed upload reads its iterator on a thread of its own. When you cancel an asyncio task, tamamo also cancels the request in the native library, so the connection doesn't keep working in the background. For more information about cancellation, see [Timeouts, retries, and errors](timeouts-and-errors.md).

## Conventions

These conventions apply across the API and the documentation:

* Times, such as timeouts and `elapsed`, are in seconds as a `float`.
* Sizes, such as `max_content_size`, are in bytes.
* A "profile" is a value of `client_identifier`, such as `chrome_152`.
* Invalid session options, including a malformed `ja3_string`, raise `SessionConfigurationError` when you create the session, before any network traffic. An extension in `ja3_string` that tamamo does not support is reported by the first request instead.
* An invalid request, such as a URL without a host, raises `InvalidRequestError` before anything is sent.

## Next steps

To choose the client that tamamo impersonates, see [Browser and app profiles](profiles.md).

## Further reading

* [Quickstart for tamamo](quickstart.md)
* [HTTP/1.1, HTTP/2, and HTTP/3](protocols.md)
* [Custom TLS fingerprints](custom-tls.md)
* [Sessions](sessions.md)
