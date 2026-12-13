# Known limitations

These are the things that tamamo does not do, or does differently from a browser. If a limitation blocks your scenario, open an issue that describes it.

## What tamamo emulates

tamamo reproduces what a client sends over the network at the TLS, HTTP/1.1, HTTP/2, QUIC, and HTTP/3 levels: the ClientHello, frame parameters and their order, headers and their order, compression, and cookies. Everything outside these layers is out of scope.

## Fingerprinting

These limitations concern what tamamo does not imitate.

### The TCP/IP fingerprint comes from your OS

Tools such as p0f can still tell your client from the browser by its TTL, TCP window size, and TCP options. These values are set by the operating system that runs your process, not by the profile, and tamamo cannot change them. To match a browser at this level, run tamamo on the same OS as the client you imitate.

### Browser behavior is not emulated

tamamo sends exactly the requests you make. It does not run JavaScript, load subresources, imitate request timing and order, run Service Workers, or keep an HTTP cache. If a site checks for this behavior, you need to reproduce it in your own code or use a real browser.

### Chrome 69 offers Channel ID without supporting it

`chrome_69_android` sends the Channel ID extension, as Chrome 69 did, but tamamo cannot complete a Channel ID handshake. Almost no server enables Channel ID; one that does answers with the extension and waits for a Channel ID message that tamamo never sends, so the handshake fails. Use a newer Chrome profile for such a server.

## HTTP/3 and QUIC

These limitations apply with `http_version="3"`. For more information about HTTP/3, see [HTTP/1.1, HTTP/2, and HTTP/3](protocols.md).

### Safari and app profiles have hybrid HTTP/3 fingerprints

With `http_version="3"`, Safari profiles other than `safari_ios_16_0`, `safari_ios_16_7`, `safari_ios_17_0`, `safari_ios_18_0`, `safari_ios_18_5`, `safari_ios_26_0`, `safari_ios_26_7`, `safari_ios_27_2`, `safari_macos_18_0`, `safari_macos_26_0`, `safari_macos_26_6`, `safari_macos_27_2`, and `safari_macos_26_6_on_15`, and the mobile app profiles (`mesh_*`, `mms_*`, `nike_*`, `zalando_*`, and `confirmed_*`) emit a warning. Only the 77 profiles in `profiles.HTTP3_FINGERPRINTS` have QUIC and HTTP/3 layers captured from real clients: Chromium 99-160, Opera 89-91, Firefox 102-162, and Safari, Chrome, and URLSession on an iPhone with iOS 26.6-27.2, Safari and URLSession on iOS 16.7, Safari 17.0 and 18.6 and URLSession of iOS 18.0 in the iOS Simulator, and Safari 26.6 and 27.2 on macOS 15 and 26. Edge and Brave profiles reuse the Chromium capture of the same major version. Capturing the other clients would need the devices, so their QUIC and HTTP/3 layers use the library's defaults, and the result is a hybrid fingerprint. To avoid it, use HTTP/2 with these profiles.

### Some clients reject HTTP/3

With `http_version="3"`, clients in `profiles.NO_HTTP3` (OkHttp, Conscrypt, cloudscraper, and Tor Browser) raise `SessionConfigurationError`, because the real client never sends QUIC. Use the default `http_version="auto"` with these clients.

### Firefox 159 and later do not offer QUIC version 2

Firefox 159 and later list QUIC version 2 among the available versions in the `version_information` transport parameter. A server that supports version 2 then switches the connection to it during the handshake, which tamamo cannot do. So the `firefox_*` profiles of version 159 and later leave version 2 out of the list, and the server stays on version 1. The rest of the transport parameters match the capture. There is no workaround.

### Some details of session resumption are not emulated

Profiles resume TLS and QUIC sessions like their browser (see [Resume TLS sessions](sessions.md#resume-tls-sessions)), with these differences:

* Firefox sends `GET` requests as early data over TCP when the server's ticket allows it. tamamo sends early data only over QUIC, so a Firefox profile resumes a TCP session without it.
* Chrome resumes a TLS 1.2 session by its session ID when the server issues no tickets. tamamo resumes TLS 1.2 only with a ticket.
* Safari, Chrome on iOS, and URLSession were not recorded resuming a QUIC session. With `tls_resumption=True`, their profiles resume HTTP/3 connections without early data, which the real clients might send.

### QUIC through SOCKS5 resolves DNS locally

When QUIC goes through a SOCKS5 proxy, the host name is resolved on your machine, so your local resolver sees it. The SOCKS5 UDP relay takes a destination address, not a name. TCP connections of the same session still send the name to the proxy. If the local resolver must not see the name, turn off HTTP/3 for that session.

### QUIC is not bound to local_address

`local_address` binds TCP connections only. The UDP socket of HTTP/3 and, through SOCKS5, the TCP connection of the UDP ASSOCIATE command use the local address that the system chooses.

## Headers

This limitation concerns the default headers of some profiles.

### Most Safari and app default headers are not captured

The default headers of `safari_ios_16_7`, `safari_ios_26_7`, `safari_ios_27_2`, `chrome_ios_*`, and `cfnetwork_ios_*` are recorded from an iPhone over HTTP/2 and HTTP/3. Those of `safari_ios_17_0`, `safari_ios_18_0`, and `safari_ios_18_5` are recorded from Safari 17.0, 18.0, 18.5, and 18.6 in the iOS Simulator, over HTTP/1.1 and HTTP/2, and except for Safari 18.0 over HTTP/3. Those of `safari_macos_26_6`, `safari_macos_27_2`, and `safari_macos_26_6_on_15` are recorded from Safari on macOS, over HTTP/1.1, HTTP/2, and HTTP/3. The default headers of the other Safari profiles (`safari_*` and `mms_*`) and of the mobile apps were not captured. The other Safari 18 and later profiles send the set and order of the recorded Safari. The others are a short, plausible set without `Sec-Fetch-*` and `Priority`; `safari_ios_16_0` sends it in the orders recorded from Safari 16.6 and 17.0. The TLS and HTTP/2 fingerprints of these profiles do not depend on the headers. To send different headers, set them yourself. For more information, see [Browser and app profiles](profiles.md).

### URLSession and Safari 16 and earlier over HTTP/1.1 are not captured

Over HTTP/1.1, Safari 17.0 and Safari 18.0 to 27.2 were recorded in the iOS Simulator and on macOS, with capitalized names. Safari 18 and later send `Priority` and `Connection: keep-alive` last. Safari 17.0 places `Host` and `Connection` among the other headers, by the set of headers, and `safari_ios_17_0`, `safari_ios_16_7`, and `safari_ios_16_0` send its recorded orders: Safari 16 was not recorded over HTTP/1.1. All Safari and URLSession profiles capitalize their names over HTTP/1.1. The other Safari 17 and earlier profiles and `mms_*` send `Connection: keep-alive` last, and URLSession profiles send no `Connection` header. For these, this follows Apple's API and is not checked against a device. To send other names over HTTP/1.1, set the headers yourself with the spelling you need.

### Chrome on iOS loads some resources through Chromium

Chrome on iOS loads pages through WebKit and the system network stack, which `chrome_ios_*` reproduces. It also loads some resources, such as the favicon, through its own Chromium network stack, with a Chrome ClientHello, Chrome HTTP/2 settings, and other headers. A server that sees both kinds of connections from one iPhone sees no Chromium connections from `chrome_ios_*`. To send a request like that Chromium stack, use a separate session with a `chrome_*` profile and `client_os="ios"`.

## Connections

These limitations concern connections, DNS, and protocol features.

### Requests time out on a silently dropped connection

If a connection disappears without a reset, for example after a NAT timeout or a network change, requests on it end with a timeout until the OS kernel notices, and a timeout does not reset the connection. This applies to HTTP/1.1, and to HTTP/2 under the profiles of clients that do not check their connections, such as Safari, the iOS apps, and OkHttp. To recover, call `session.reset_connection()`.

Over HTTP/2, the Chromium and Firefox profiles send PINGs as their browser does, and close a connection whose server stops answering. Any bytes received count as an answer, a part of a frame too, so a slow download keeps its connection:

* `chrome_*` except `chrome_ios_*`, `edge_*`, `opera_*`, `brave_*`, and a custom JA3 with `fill_custom_with_chrome_defaults=True`: a request, or a part of its body, sent on a connection that has received nothing for 10 seconds is followed by a PING, at most one every 10 seconds. When nothing arrives within 10 seconds of it, the connection is closed with Chrome's GOAWAY.
* `firefox_*` and `tor_*`: a connection that has received nothing for 58 seconds sends a PING, also when no request is waiting. When nothing arrives within 8 seconds of it, the connection is closed with Firefox's GOAWAY.

As in the browsers, a request on a connection closed this way that has not received its response is sent again at once on another connection, whatever its method: up to 2 times under the Chromium profiles and up to 9 times under the Firefox profiles. These sends are not counted in `attempts`. After the last of them, or once its response has begun, the request raises `ConnectionClosed` with `the server did not answer a PING`, and `retries=` repeats it under its rules for dropped connections: by default, only for idempotent methods. The next request opens a new connection. Other periodic PINGs, like `ReadIdleTimeout` in Go, are not sent, because the browsers do not send them.

### A certificate asked for after the handshake is not sent

A server can ask for a client certificate after a TLS 1.3 handshake, for example only for some paths, such as Apache with `SSLVerifyClient` inside a `<Location>` block. This is post-handshake authentication. tamamo does not support it, and neither does Chrome: such a server gets no certificate and refuses the request. Support would add an extension to the ClientHello that browsers do not send. requests supports it.

### TLS 1.2 renegotiates once per connection

A TLS 1.2 server can renegotiate the connection after it has read the request, for example to ask for a client certificate only for some paths, as IIS does, and Apache with `SSLVerifyClient` inside a `<Location>` block. tamamo takes part in the first renegotiation of a connection and sends the `cert=` certificate in it. It declines a second one on the same connection, every one under a JA3 string without extension 65281 (`renegotiation_info`), and every one under the profiles `cloudscraper`, `confirmed_android`, `okhttp4_android_7` to `okhttp4_android_13`, and `urlconnection_android_7` to `urlconnection_android_9`. The request then raises `TLSError` with `stage="read"`, which is not retried. One exception: when a server renegotiates for every request, the next request on a kept-alive connection meets the second renegotiation, and a `GET`, `HEAD`, `OPTIONS`, or `TRACE` request, or one with an `Idempotency-Key` or `X-Idempotency-Key` header, is sent again on a new connection without an error.

HTTP/2 does not allow renegotiation. Over HTTP/2, such servers refuse the request with the `HTTP_1_1_REQUIRED` error, and tamamo raises `ProtocolError`, which is not retried. Browsers then send the request again over HTTP/1.1 by themselves; tamamo does not. For such a server, pass `http_version="1.1"`.

The connection to an `https://` proxy renegotiates once too, under every profile, and sends the `proxy_cert=` certificate in it. A renegotiation that fails there raises `ProxyError`, which is not retried, with the same exception for `http://` requests that the proxy forwards over a kept-alive connection. In a CONNECT tunnel, a renegotiation after the proxy has answered the CONNECT can fail with `local error: tls: unexpected message` when the proxy forwards the server's data while it runs.

### h2c works only with prior knowledge

HTTP/2 over plain HTTP works only with prior knowledge (`http_version="2"` on an `http://` URL). Upgrading through an `Upgrade: h2c` header is not supported. Without `http_version="2"`, `http://` requests always use HTTP/1.1, as in browsers.

### WebSocket, server push, and pipelining are not supported

tamamo does not support WebSocket, HTTP/2 server push, or HTTP/1.1 pipelining. Use a separate library for WebSocket connections.

### DNS cannot be configured

DNS uses the system resolver, through Go. You cannot configure DNS-over-HTTPS or a custom resolver. To resolve names elsewhere, use a proxy that resolves them, such as `socks5://`.

## Proxies

These limitations concern proxy support. For more information, see [Using proxies](proxies.md).

### Negotiate and NTLM with integrity checks are not supported

HTTP proxy authentication supports Basic, Digest, and NTLMv2. Negotiate (Kerberos or SPNEGO) is not supported, and NTLM responses carry no message integrity code, so a proxy that requires one rejects them. Digest supports only `qop="auth"` and the MD5, SHA-256, and SHA-512/256 algorithms. With NTLM, `http://` requests go through a CONNECT tunnel, which some proxies allow only to port 443.

### SOCKS4 resolves names locally

With `socks4://`, the host name is resolved by your local DNS. SOCKS4 passes only an IPv4 address to the proxy, so IPv6 targets cannot be reached. With `socks4a://`, the proxy resolves names, but an IPv6 address in the URL still cannot be reached. For IPv6, use `socks5://`.

### Proxy environment variables are read once

The proxy variables are read when you create a session. Changing `HTTPS_PROXY` later does not affect an existing session. Proxy settings in the Windows registry and macOS system settings are not read.

## Request and response bodies

These limitations concern memory use.

### Request bodies are held in memory

`data=`, `json=`, and `files=` are assembled into bytes before sending, multipart bodies too, and there is no streaming upload. The body is passed to the native library as base64 inside JSON, so peak memory use is about two to three times the body size. Keep large uploads within the memory you can spare.

### Responses without streaming are read in full

Without `stream=True`, the whole response body is read into memory. For large responses, use `stream=True` and `iter_bytes()`. To protect against responses that are too large, set `max_content_size`. For more information, see [Working with responses](responses.md).

## Custom JA3

These limitations apply to sessions with a `ja3_string`. For more information, see [Custom TLS fingerprints](custom-tls.md).

### X25519MLKEM768 without a key share fails after HelloRetryRequest

If the JA3 declares group `4588` (`X25519MLKEM768`) but no key share is sent for it, for example because the JA3 has no X25519, and the server picks that group through a HelloRetryRequest, the handshake fails. utls, like Go, does not support ML-KEM in a HelloRetryRequest. Chrome always declares X25519 and sends a key share for ML-KEM. Set up your JA3 the same way.

### Unknown extensions fail on the first request

A JA3 string with an extension that the JA3 mapper does not know raises `InvalidRequestError` on the first request. Remove the extension, or replace it with a supported one.

## AsyncSession concurrency

`AsyncSession` runs native calls in a thread pool with 64 threads per process by default. Each request holds a thread until the response headers arrive, or, without `stream=True`, until the body is read. No more requests run at once than there are threads, and the rest wait in a queue. To change the pool size, call `AsyncSession.configure_executor(workers=...)` before the first request.

## Platforms without prebuilt wheels

Prebuilt wheels exist for Windows x86-64, Linux x86-64 and aarch64 (glibc 2.17 or later, manylinux2014), and macOS 12 or later (universal2: arm64 and x86-64), for Python 3.11 or later. There are no prebuilt wheels for Alpine and other musl systems, Windows on ARM, or 32-bit systems. On these platforms, build the native library from source with Go 1.26 or later and a C compiler. For more information, see [Installing tamamo](installation.md).

## Patched network stack

The native library is built on the `fhttp`, `tls-client`, `utls`, `quic-go-utls`, and `qpack` modules with patches. Their copies live in `native/third_party`, and the changes are in `native/third_party/patches/*.patch`. Upstream fixes reach tamamo only when the copies are updated. CI compares the copies with upstream and checks that there are no unrelated changes with `python scripts/third_party.py check`.

## Further reading

* [Developing tamamo](development.md)
* [Timeouts, retries, and errors](timeouts-and-errors.md)
