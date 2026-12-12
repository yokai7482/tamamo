# Changelog

All notable changes to this project are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- [Where the Apple profiles come from](docs/provenance.md): for every Safari, Chrome on iOS, and URLSession profile and every layer (TLS, HTTP/2 preface, headers over HTTP/2 and HTTP/1.1, User-Agent, QUIC, HTTP/3), whether it is recorded from that client and version, taken from another version or another client on the same network stack, or not recorded, and from which captures. `tests/test_apple_captures.py` sends every recorded request, over HTTP/1.1, HTTP/2, and HTTP/3, through the capture server with the profile and compares it with the recording, so a profile can no longer drift from what was recorded. Requests that were not recorded are listed as assumed. For more information, see [Change an Apple profile](docs/development.md#change-an-apple-profile).
- Digest and NTLM authentication with HTTP and HTTPS proxies: `proxy_auth="digest"` (RFC 7616: MD5, SHA-256, SHA-512/256), `proxy_auth="ntlm"` (NTLMv2, with a `DOMAIN%5Cuser` or `user@domain` username), and `proxy_auth="auto"`, which answers the scheme that the proxy names in its 407 response. The default, `"basic"`, sends Basic with the first request as before. The session keeps the Digest challenge for new connections and, with `"auto"`, the scheme that worked. A 407 that cannot be answered now says why: `(the proxy rejected the credentials)`, or `(the proxy offers Digest; proxy_auth='basic')`. Such a `ProxyError` has `retryable=False` and is not retried, because repeated wrong credentials can lock an account. For more information, see [Authenticate with Digest or NTLM](docs/proxies.md#authenticate-with-digest-or-ntlm).
- `trust_env` and `no_proxy` session options. A session without `proxy=` uses `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY`, and skips the hosts in `NO_PROXY`, like curl, requests, and httpx. `no_proxy=` takes host names with their subdomains, IP addresses, CIDR blocks, and ports, and applies to the session's `proxy=` too; a request's own `proxy=` ignores it and carries every redirect of that request. Each redirect takes the route of its own URL, as in requests, httpx, and curl: a redirect from a host in `no_proxy` to another host goes through the proxy, and a redirect from `http://` to `https://` goes through `HTTPS_PROXY`. A redirect to a route that cannot carry the request, such as an `https://` URL through an HTTP proxy with `http_version="3"`, raises `SessionConfigurationError` `redirect to URL: ...`, as the same request to that URL does. An invalid variable raises `SessionConfigurationError` when the session is created, and a request whose proxy from the environment conflicts with the session raises it too; the message names the variable.
- `proxy_verify` session option: `False`, `True`, or a PEM file of CA certificates for the TLS connection to an `https://` proxy. A certificate that fails the check raises `ProxyError` with `the proxy's certificate: ...`, which is not retried.
- `verify` takes the path of a PEM file of CA certificates, as in requests: the server's certificate is checked against the CAs in the file instead of the system roots, over HTTP/1.1, HTTP/2, and HTTP/3, and so is the certificate of an `https://` proxy unless `proxy_verify=` is given. The file is read once, when the session is created; a directory is not accepted. For more information, see [Trust a private CA](docs/sessions.md#trust-a-private-ca).
- `socks4://` and `socks4a://` send the username of the proxy URL as the user ID. Without a username, the user ID is empty; before, it was always `nobody@0.0.0.0`.
- `SessionOptions` and `RequestOptions` typed dictionaries describe the keyword arguments of `Session`, `AsyncSession`, their request methods, and the module-level functions, so type checkers flag a misspelled or wrong-typed option and editors complete the names. They take the forms that work at run time, such as numeric ids in `key_share_curves` and `h2_settings`, pairs as tuples or lists for `headers`, `params`, and `data`, `bytes` and numbers as the names in `params` and `data`, an iterator of pairs for `headers`, a `[connect, read]` list for `timeout`, and an `http.cookiejar.CookieJar` for `cookies`. `help(Session)` and `inspect.signature(Session)` list the constructor parameters with their defaults.
- `params=` takes a query string as a `str` or ASCII `bytes`, as in requests, and appends it as it is. Before, it raised `TypeError` from `urlencode`.
- `data=` takes any mapping as a form, `bytearray` and `memoryview` as raw bytes, and an open file, whose content is read once before the request (by `AsyncSession` in a worker thread), so a retry sends it again. `data=` and `params=` take pairs as lists too, `params=` takes any iterable of pairs, such as a generator, and an empty `files=` counts as no files, as in requests. An iterator of chunks, which requests streams, raises `InvalidRequestError` that says so. A request's `cookies=` takes a jar of requests, httpx, or curl_cffi, or a list of `http.cookiejar.Cookie` or `JarCookie` objects, and sends the cookies for the request URL; headers and cookies given as an iterator are read once, so a retry sends them again.
- `safari_macos_26_6_on_15` profile: Safari 26.6 on macOS 15, recorded on macOS 15.7.9 over HTTP/1.1, HTTP/2, and HTTP/3. Safari 26 runs on macOS 15 with the network stack of macOS 15, so the TLS ClientHello, HTTP/2, HTTP/3, and QUIC are those of `safari_macos_18_0`, and the headers are those of Safari 18 and later with a Safari 26.6 User-Agent and no `zstd`.

### Changed
- Proxy variables are read: a session without `proxy=` now goes through the proxy in `HTTP_PROXY`, `HTTPS_PROXY`, or `ALL_PROXY` if one is set. Before, they were ignored. To keep direct connections, pass `trust_env=False` or `proxy=""`.
- `verify` values other than `True`, `False`, and a path raise `SessionConfigurationError`. Before, any value was taken by its truth value: `verify=None` turned the check off, and `verify="ca.pem"` checked against the system roots.
- The certificate of an `https://` proxy is verified when `verify` is on. Before, it was never checked. For a proxy with a self-signed certificate, pass `proxy_verify=False`, or `proxy_verify="ca.pem"` to trust its CA.
- A proxy URL whose username or password holds a character that a URL cannot carry, such as a space, `/`, `#`, or `\`, or a `%` that does not start a percent-escape, raises `SessionConfigurationError` when the session is created, and the message gives the encoding, such as `%5C` for `\`. Before, the first request failed with `InvalidRequestError`, and with some characters the message showed the password.
- An unknown keyword argument raises `TypeError` that names the call, such as `Session()`, `AsyncSession.request()`, or `tamamo.request()`, and gives a hint: the option that a typo is close to, `pass it to Session()` for a session option such as `verify` passed to a request, `pass it to request()` for a request option passed to the constructor, and the tamamo way for the arguments of requests, curl_cffi, and httpx, such as `proxies`, `auth`, `cert`, `impersonate`, and `follow_redirects`. Before, the message named the internal `_Core.__init__()` or `_Core._request()`.
- Assigning `proxies`, `auth`, `params`, `stream`, `cert`, `hooks`, or `max_redirects`, or the curl_cffi and httpx names `impersonate`, `ja3`, `http2`, or `follow_redirects`, on a `Session` or `AsyncSession` raises `AttributeError` with the tamamo way to do it, and so does reading one, as in `s.proxies.update(...)`. Before, `s.proxies = {...}` was stored without effect, and the requests went without the proxy.
- A request's `cookies=` given as a list of dicts sends only the cookies for the request URL, by domain, path, `Secure`, and expiry, as a jar does; a cookie without a domain still goes to any host. Before, every cookie in the list was sent, whatever its domain.
- A `None` value in a `data=` or `params=` mapping, or in a list of values, is left out, as in requests. Before, it was sent as the text `None`. An empty body, such as `data={}`, `data=b""`, or `data=""`, is no body, as in requests: the request has no `Content-Type`. Before, `data={}` and `data=[]` sent the form `Content-Type`, and `data=b""` sent `application/octet-stream` with the profiles that are not okhttp.
- The host name of the URL is lowercased, as in requests and browsers: `http://Example.COM/` sends `Host: example.com`, and `Response.url` and the cookies have `example.com`. Before, the browser profiles sent the name as written; the okhttp profiles already lowercased it.
- Error texts hide `NTLM` and `Negotiate` tokens too, as they already hid `Basic` and `Bearer` tokens.
- A session with `http_version="3"` and an HTTP, HTTPS, or SOCKS4 proxy without `udp_proxy` is created, and sends its `http://` requests through the proxy over HTTP/1.1, as it does without a proxy; HTTP/3 never carries `http://`. An `https://` request raises `SessionConfigurationError` before it is sent; a `wss://` URL raises `InvalidRequestError`, as without a proxy, since a session sends no WebSocket requests. Before, the constructor raised, so no request could go through such a proxy.

### Fixed
- A host name that is not ASCII is connected to in one form on every protocol and on redirects: mapped and encoded by IDNA (UTS #46), as requests encodes it, for the connection, the TLS server name, the `Host` header and the `:authority` of HTTP/2 and HTTP/3 (a `host_override` and a `Host` header that you set too), cookies, and `no_proxy`. `Response.url` and the cookie domains show the name in that form, as in requests, and `CookieJar` methods take either spelling. A name that IDNA refuses, or that has an empty label or a label longer than 63 bytes, such as `bücher..example`, raises `InvalidRequestError`, as requests raises `InvalidURL`. Before, a direct or SOCKS `https://` request looked up the Unicode name itself, and HTTP/2 without TLS and HTTP/3 encoded the name without the mapping, so `https://BÜCHER.example/` could reach `xn--bcher-kva.example` over TCP and `xn--BCHER-2pa.example` over QUIC.
- A redirect to a URL whose scheme is not `http` or `https`, such as `wss://` or `ftp://`, or to a URL without a host name, such as `http://` or `http://:8080/`, raises `InvalidRequestError`, as a request to that URL does, and is not retried. The okhttp and urlconnection profiles return a redirect that they cannot follow as the response, as okhttp does. Before, all of these were connection errors, which a session with `retries` repeated, and a redirect to `http://:8080/` with the urlconnection profiles connected to the local machine.
- A `Location` is read as browsers and okhttp read it. A backslash is a slash, as in `\\example.com\path`. After the scheme of the request, fewer than two slashes make it relative to the request URL, as in `http:get`. After two or more slashes, the host name follows them all, so `http:///example.com/` and `///example.com/` go to `example.com`. Tabs and newlines are dropped, and a first segment with a colon, such as `1abc:x`, is a path. Before, `///example.com/x` went to the path `/example.com/x` on the same host, and the other forms raised errors.
- A `Host` header that you set is the `:authority` of HTTP/2 and HTTP/3 requests with every profile, as in curl and httpx, and wins over `host_override`, as it already did over HTTP/1.1. It goes only to the host and port of the request URL: a redirect to another host or port sends that host's name, as in curl. The connection, the TLS server name, the request to an HTTP proxy, and the cookies still use the host of the URL. Before, the browser profiles sent the host name of the URL, or the `host_override`, and dropped the header.
- A `Host` header or `host_override` that is not a host name or address with an optional port, such as `a b` or `a/b`, raises `InvalidRequestError` before the request is sent. Before, HTTP/1.1 sent it as written, and HTTP/3 with such a `host_override` waited until the total timeout.
- A `Host` header spelled in other case, such as `HOST`, replaces the one that tamamo adds. Before, the request carried both.
- A request with `host_override` and a URL that cannot be parsed, such as `http://exa%zzmple.com/`, raises `InvalidRequestError` that says why. Before, it raised `RequestError` with `internal error: runtime error: invalid memory address or nil pointer dereference`.
- A cookie for an IPv6 address, such as `CookieJar.set("a", "1", domain="::1")`, is for that address in any of its forms, such as `[0:0:0:0:0:0:0:1]`, and `clear_domain("::1")` removes it. A domain with a trailing dot or a port, such as `example.test.` or `example.test:443`, is the name without them, and a domain that names no host, such as `.` or `:443`, raises `ValueError`. Before, an IPv6 domain that starts with `::` was cut to an empty one, so the cookie went to every host, another IPv6 domain matched no host, and `CookieJar` methods did not find the cookies of a domain given with a trailing dot.
- A cookie of a host without a dot, such as `localhost`, from a jar of requests is sent to that host. `http.cookiejar` stores it under `localhost.local`, and tamamo now reads that as `localhost`. Before, such a cookie was sent to no host.
- `CookieJar.get()` and `get_cookie()` take `domain` and `path`, as `RequestsCookieJar.get()` does, to choose among cookies of one name.
- An integer as the content of a file in `files=`, such as `files={"f": 5}`, is sent as its text, `5`, as in requests. Before, it was sent as five zero bytes.
- In a request with `files=`, the names of the `data=` fields and of the files, and the file names, can be `bytes` in UTF-8, as in requests, or numbers. A name of another type, or `bytes` that are not UTF-8, raises `InvalidRequestError` that names the field, such as `data= with files=: the field b'\xff': ...`. Before, a `bytes` or number name raised `TypeError` or `AttributeError`.
- Headers given as an iterator, such as `headers=iter([("X-Id", "1")])`, are sent. Before, the check for an `Idempotency-Key` header used up the iterator, so none of its headers were sent.
- `Session(cookies=...)` and `CookieJar.update()` keep the domain, path, and other attributes of the cookies in an `httpx.Cookies` or curl_cffi `Cookies` jar, as they already did for a jar of requests. Before, they took such a jar as a mapping of names to values, so its cookies went to every host.
- `CookieJar.get_cookie()` returns an `http.cookiejar.Cookie` with the cookie's path, `Secure`, expiry, `HttpOnly`, and `SameSite` in their fields, without a Domain attribute for a host-only cookie, and with the leading dot that `http.cookiejar` gives a domain cookie, so `MozillaCookieJar` saves it for the subdomains too. Before, the arguments were shifted: the path was in `domain_initial_dot`, `path` was `True`, and the expiry was lost.
- `no_proxy` and `NO_PROXY` compare a host name in the form the connection uses, an internationalized name mapped and encoded by IDNA (UTS #46), on the first request and on redirects alike: `bücher.example` covers `xn--bcher-kva.example`, and `ｅｘａｍｐｌｅ.com` is `example.com`. Before, the Unicode and `xn--` forms of a name did not match each other, so such a host went through the proxy.
- A `data=` of a type that is not a body, such as a number, raises `InvalidRequestError`, and so does `data=` that is not a form in a request with `files=`. Before, the first was sent as its `repr()`, as were a mapping other than a `dict`, a `bytearray`, and a file, and the second was dropped.
- `ClientIdentifier` is a `Literal` of the profile names that type checkers can read. Before, it was built at run time, and type checkers rejected it as an invalid type.
- `Retry(methods=..., statuses=...)` is typed to take any collection, such as `statuses={429, 503}` as in the documentation; type checkers asked for a `frozenset`. The values are still stored as frozensets, and type checkers see them as such.
- A `Proxy-Authorization` header that you set reaches only an HTTP proxy that forwards an `http://` URL, and only on the first hop. tamamo removes it from requests inside a CONNECT tunnel, over direct and SOCKS connections, and on every redirect. Before, with an `https://` target or without a proxy, it was sent to the server, which then saw the proxy credentials.
- The CONNECT request to an HTTP or HTTPS proxy carries the `User-Agent` of the request, as a browser's does, or none if the request has none. Before, it carried `User-Agent: Go-http-client/1.1`.
- Safari 18 and later and Chrome on iOS send the `Priority` that Safari gives the request's `Sec-Fetch-Dest`: `u=1, i` for `style` and `script`, `u=3, i` for `empty` (a `fetch()`), and `u=5, i` for `image`, recorded on iPhones, in the iOS Simulator, and on macOS. Safari 16 and 17 send it over HTTP/3 only, as recorded from Safari 16.6 and 17.0. Before, every request sent `u=0, i`. A `Priority` that the request or the session sets wins, even `u=0, i`.
- A `Priority` removed from `session.headers` is sent on no protocol, like `headers={"Priority": None}`, with the profiles whose default headers have one: Safari 18 and later, Chrome on iOS, Firefox, and Tor. Before, HTTP/3 added it back, and with Safari and Chrome on iOS HTTP/2 did too. With these profiles, a `session.headers` replaced by a set without `Priority` now sends none as well.
- A page reload, a GET with `Cache-Control` and `Sec-Fetch-Dest: document`, takes Safari's reload order with Safari 18 and later and Chrome on iOS, with `sec-fetch-site` first on macOS and with `safari_ios_18_0`, as recorded. Before, it took the page load order with `cache-control` after the other headers.
- `safari_ios_17_0`, `safari_ios_16_7`, and `safari_ios_16_0` send the header orders recorded from Safari 17.0 with cookies and over HTTP/1.1. A `Cookie` now counts toward the set of headers that picks the order over HTTP/2 and HTTP/1.1, on each redirect hop by its own cookies, and over HTTP/1.1 `Host` and `Connection` take the places Safari 17.0 gives them in the recorded requests instead of first and last.
- `safari_ios_17_0` over HTTP/3 places `Cookie` before `Sec-Fetch-Dest` and sends a reload (`Cache-Control`) in its own order, as recorded from Safari 17.0. Before, both went after the other headers.
- `safari_ios_18_0` is checked against Safari 18.0 in the iOS 18.0 Simulator. The TLS ClientHello and HTTP/2 SETTINGS stay those of tls-client, which Safari 18.0 sends, with the `ecdsa_sha1` signature algorithm that Safari 18.5 dropped. The HEADERS frame priority is now Safari 18's: weight 256 on stream 0, not exclusive, instead of an exclusive priority. HTTP/3 is now captured: the QUIC layer of iOS 18.0, recorded from URLSession in the same Simulator, with the HTTP/3 layer of Safari 18.6, and `http_version="3"` no longer warns.
- `safari_ios_17_0` is recorded from Safari 17.0 in the iOS 17.0 Simulator. It now sends the headers of Safari 17, with `Sec-Fetch-*` in the order of Safari 16 and 17, which depends on the set of headers, and the HEADERS frame priority of Safari before 18: weight 255 on stream 0, not exclusive. HTTP/3 and QUIC are now captured, and `http_version="3"` no longer warns. The TLS ClientHello and HTTP/2 SETTINGS were already those of Safari 17.0. Before, the profile sent the four default headers of tls-client in the order they were set.

## [0.4.0] — 2026-12-10

### Added
- `chrome_160` and `chrome_160_PSK` profiles, captured from Chrome 160.0.8195.19: the TLS ClientHello, HTTP/2, HTTP/3 and QUIC, and the default headers are checked against the capture.
- `firefox_162` profile, captured from Firefox 162.0: the TLS ClientHello, HTTP/2, HTTP/3 and QUIC, and the default headers are checked against the capture.
- `tls_resumption` session option. Profiles now resume TLS sessions when their client does: Chrome, Edge, Brave, Opera, Firefox, and Android profiles by default; Safari, Chrome on iOS, CFNetwork, Tor, and the other profiles never. The resumed ClientHello and the way tickets are kept follow captures of Chrome 160 and Firefox 162: Firefox profiles drop `session_ticket` and grow the GREASE ECH extension, a TLS 1.3 ticket is used once, and tickets are kept per host and port. `tamamo.profiles.resumes_by_default()` and `describe()["tls_resumption"]` report the default.
- HTTP/3 connections resume QUIC sessions too, with the resumed hello of Chrome 160 and Firefox 162, and Chrome, Edge, Brave, Opera, and Firefox profiles send `GET`, `HEAD`, `OPTIONS`, and `TRACE` requests as early data (0-RTT). When the server rejects the early data, the requests are sent again on the same connection, as the browsers do. `connection_info["tls_early_data"]` reports whether the server accepted it.
- `connection_info` has the TLS fields (`tls_version`, `tls_cipher`, `tls_resumed`, `alpn_negotiated`) for HTTP/3 too.
- `okhttp4_android_14`, `okhttp4_android_15`, and `okhttp4_android_16` profiles. okhttp 4.12.0 on the Android 14, 15, and 16 emulators sends the ClientHello and HTTP/2 of Android 13, byte for byte.
- `urlconnection_android_7` to `urlconnection_android_16` profiles and `header_style="urlconnection"`: Android's `HttpURLConnection` (`URL.openConnection()`), recorded on the Android 7.0 to 16 emulators. The ClientHello offers only `http/1.1`, with the platform's cipher suites, and the HTTP layer adds the Dalvik `User-Agent`, `Host`, `Connection: Keep-Alive`, `Accept-Encoding: gzip`, a form `Content-Type` for bodies, and `Content-Length`, in the platform's order. Redirects follow `HttpURLConnection`: no 307 or 308 after `POST`, none between `https://` and `http://`, and 301 to 303 turn `PUT`, `DELETE`, and the other methods with a body into `GET`. `header_style="urlconnection"` on another profile makes the session HTTP/1.1 only. `tamamo.profiles.dalvik_user_agent()` returns the User-Agent.
- `tamamo.profiles.NO_HTTP2`: `http_version="2"` raises `SessionConfigurationError` for clients that never send HTTP/2.
- `chrome_69_android`, `chrome_74_android`, `chrome_83_android`, and `chrome_91_android` profiles: Chrome 69, 74, 83, and 91 on the Android 7 to 12 emulators. The TLS ClientHello, HTTP/2 SETTINGS, TLS resumption, and default headers are checked against the captures. Chrome 69 to 91 spoke Google QUIC, and Chrome 91 also the draft `h3-29`, so `http_version="3"` raises `SessionConfigurationError` for them, and so does a `client_os` other than `"android"`.
- `chrome_113` profile: Chrome 113, captured on the Android 14 emulator. Its TLS ClientHello, HTTP/2, and HTTP/3 are those of `chrome_112`, which Chrome 113 sent.

### Changed
- `mesh_android_2` builds requests like `HttpURLConnection` on Android 9 (`header_style="urlconnection"`), because its ClientHello is that of `HttpURLConnection` on Android 9. Before, it sent okhttp headers. `http_version="2"` and `"3"` raise `SessionConfigurationError` for it.
- Chrome, Edge, Brave, Opera, and Firefox profiles resume TLS sessions on repeat connections by default, as the `_PSK` profiles did, and a `_PSK` profile is now the same as the profile without the suffix. To get a full handshake on every connection, set `tls_resumption=False`.
- `Profiles.LATEST_CHROME` (the default profile) is `"chrome_160"`.
- `Profiles.LATEST_FIREFOX` is `"firefox_162"`.
- `chrome_124` with `client_os="android"` sends the ClientHello of Chrome 124 on Android, over TCP and QUIC: no X25519Kyber768 key share, groups GREASE, X25519, P-256, and P-384, and the padding extension on hellos shorter than 512 bytes.
- `http_version="2"` no longer warns with `chrome_133` and `chrome_133_PSK`: their TCP ClientHello has no `h3` anymore.

### Fixed
- `okhttp4_android_7` to `okhttp4_android_13` send their first HTTP/2 request on stream 3, as okhttp does and as `okhttp4_conscrypt` and `conscrypt_android_latest` already did. Before, they started on stream 1. The okhttp profiles were checked against okhttp 4.12.0 on the Android 7.0 to 16 emulators.
- `okhttp4_android_7` offers only the P-256 group, as okhttp on Android 7.0 does. Before, it offered P-256, P-384, and P-521. Its JA3 is now that of the device.
- `okhttp4_android_7`, `okhttp4_android_8`, and `okhttp4_android_9` send an empty session ID in the ClientHello unless they resume with a session ticket, as Android 7.0 to 9 do. Before, they sent 32 random bytes.
- `okhttp4_android_8` does not resume TLS sessions by default: okhttp on Android 8.0 never offered a session.
- `chrome_133` and `chrome_133_PSK` offer `h2` and `http/1.1` in the ALPN of the TCP ClientHello and ALPS for `h2` only, as Chrome 133 does. Before, they also offered `h3`, which Chrome sends over QUIC only: the TCP JA4 is now `t13d1516h2_8daaf6152771_d8a2da3f94cd`, not `t13d1516h3_…`. Over QUIC, they send ALPS under the new codepoint 17613, like Chrome 133 with a field-trial configuration.
- `chrome_120` adds the padding extension to a ClientHello shorter than 512 bytes, as BoringSSL does: some connections have 17 extensions, JA4 `t13d1517h2_8daaf6152771_b1ff8ab2d16f`, as Chrome 120 on Android sent.
- `chrome_103` to `chrome_109`, `opera_89` to `opera_91`, `edge_99`, and `edge_101` send a fixed extension order: Chromium permutes the extensions from version 110 on. Before, `random_tls_extension_order=True` shuffled them.
- Chromium profiles (Chrome, Edge, Brave, and Opera) put `Content-Length`, `Cache-Control`, `Origin`, `Content-Type`, `Referer`, and `Cookie` where Chromium of their version does: `Referer` before `Accept-Encoding`, `Content-Length` and `Cache-Control` after `Host` and `Connection`, `Cookie` last, and `Origin` and `Content-Type` in the slots of Chromium before 83, 83 to 128, 129 to 147, or 148 and later. Before, these headers followed the default headers in the order they were set. Recorded from form POSTs and navigations of Chrome 69 to 113 on Android, Chrome for Testing 120 to 152, and Chrome 158.
- `client_os="android"` on Chromium profiles sends `Upgrade-Insecure-Requests` and `Sec-Fetch-User`, in the order of Windows, as Chrome on Android does on navigation. The User-Agent of Chrome 109 and older names the device (`Linux; Android 13; Pixel 7`, or `Android 12; Pixel 6` for 103 and older), as before the reduced User-Agent.

## [0.3.1] — 2026-12-10

### Added
- `safari_macos_26_6` and `safari_macos_27_2` profiles, recorded from Safari 26.6 on macOS 26.6.1 and Safari 27.2 on macOS 26.7.2 over HTTP/1.1, HTTP/2, and HTTP/3. TLS, HTTP/2, HTTP/3 and QUIC, the default headers, and their order match the Mac. `Profiles.LATEST_SAFARI_MACOS` is `"safari_macos_27_2"`.
- `safari_macos_18_0` and `safari_macos_26_0` use the HTTP/3 and QUIC layers recorded from Safari on macOS 15 and macOS 26, and no longer warn with `http_version="3"`.

### Changed
- `safari_macos_18_0` sends the TLS ClientHello and HTTP/2 of macOS 15, which are those of `safari_ios_18_5`, and `safari_macos_26_0` those of macOS 26, which are those of Safari 26 on iOS. Before, both sent the ClientHello of Safari 16.
- Safari and Chrome on iOS profiles capitalize header names over HTTP/1.1, as Safari does, and send `Connection: keep-alive` last, after any header you add. Safari 18 and later and Chrome on iOS send `Priority: u=0, i` over HTTP/1.1 too. `cfnetwork_*` and `mms_*` profiles capitalize names as well, and `mms_*` profiles send `Connection: keep-alive`. `default_headers()` returns these spellings, so the keys of `dict(default_headers(...))` change case for these profiles.
- A `chrome_*` profile with `client_os="ios"` sends `Priority: u=0, i` and, over HTTP/1.1, `Connection: keep-alive`, as Chrome on iOS does.
- A Safari 18 and later profile with `client_os="macos"` orders a request with a body like Safari on a Mac, and a `safari_macos_*` profile with `client_os="ios"` like Safari on an iPhone.
- Safari 18 and later profiles put `Cookie` after `Accept-Encoding`, where Safari puts it.
- A `safari_macos_*` request with a method other than GET and HEAD puts `Origin` before `Sec-Fetch-Site`, as Safari on a Mac does.

### Fixed
- `safari_ios_26_0` sends HTTP/2 HEADERS frames without a priority, like Safari 26.
- `safari_macos_26_0`, `safari_macos_26_6`, and `safari_macos_27_2` with `client_os="ios"` send the iOS version that Safari 26 and later freeze in the User-Agent, `18_6` or `18_7`, not the Safari version.
- Safari sends `zstd` in `Accept-Encoding` from iOS and macOS 26.4, not from Safari 26.0: `safari_ios_26_0` and `safari_macos_26_0` no longer send it.

## [0.3.0] — 2026-12-10

### Added
- `safari_ios_26_7`, `safari_ios_27_2`, `chrome_ios_26_7`, `chrome_ios_27_2`, `cfnetwork_ios_26_7`, and `cfnetwork_ios_27_2` profiles, recorded from an iPhone on iOS 26.6.1, 26.7.3, and 27.2.1: Safari, Chrome on iOS, and an app that loads URLs with URLSession. TLS, HTTP/2, HTTP/3 and QUIC, the default headers, and their order match the iPhone. `Profiles.LATEST_SAFARI_IOS`, `Profiles.LATEST_CHROME_IOS`, and `Profiles.LATEST_CFNETWORK_IOS` point to the iOS 27.2 profiles.
- `safari_ios_16_7` and `cfnetwork_ios_16_7` profiles, recorded from an iPhone 8 on iOS 16.7.8 and 16.7.16: Safari 16.6.2 and an app on URLSession. TLS, HTTP/2, HTTP/3 and QUIC, the default headers, and their order match the iPhone. Over HTTP/3, the control stream sends `MAX_PUSH_ID` like Safari 16, and server push streams are refused.
- `safari_ios_16_0` uses the HTTP/2 HEADERS priority, the header order, and the HTTP/3 and QUIC layers recorded from Safari 16.6, and no longer warns with `http_version="3"`.
- `safari_ios_18_5` uses the HTTP/3 and QUIC layers recorded from Safari 18.6 in the iOS Simulator, and no longer warns with `http_version="3"`. In the Simulator, Safari 18.5 and 18.6 send the same TLS over TCP, HTTP/2, and headers as `safari_ios_18_5`. Its QUIC transport parameters end with `0xff080808`, which Network.framework from iOS 18 to 26.2 sends after the rotating ones.
- `safari_ios_26_0` uses the HTTP/3 and QUIC layers recorded from Safari 26.6 instead of the library's defaults, and no longer warns with `http_version="3"`.
- `scripts/device_capture.py` records a phone in the local network, and `scripts/apple_capture.sh` records the iOS Simulator and macOS. For more information, see [Developing tamamo](docs/development.md#capture-an-iphone).

### Changed
- Safari 18 and later profiles send `Sec-Fetch-Dest`, `Sec-Fetch-Site`, and `Sec-Fetch-Mode`, and put their headers in Safari's order. Over HTTP/2, they add `priority: u=0, i` before `accept-encoding`. Safari 26 profiles add `zstd` to `Accept-Encoding`. A request with a method other than GET and HEAD follows the order of a Safari `fetch()` with a body.
- `client_os="ios"` on a `chrome_*` profile sends the headers of Chrome on iOS with `Sec-Fetch-*`, in WebKit's order, with `priority` before `accept-encoding`.

### Fixed
- `safari_ios_15_5`, `safari_ios_15_6`, and `safari_ios_16_0` send HTTP/2 HEADERS frames with Safari's priority, weight 255 and not exclusive, instead of Chrome's exclusive weight 256.
- A Safari or Chrome on iOS request with a body that a 301, 302, or 303 redirect turns into a GET sends the GET in Safari's page load order, not in the order of the request with a body.
- Over HTTP/3, a `header_order` that names `priority` keeps it in place with the `safari_ios_*` and `cfnetwork_ios_*` profiles recorded from an iPhone.

## [0.2.1] — 2026-12-09

### Changed
- The native library is built with Go 1.26 instead of Go 1.24, which no longer gets security fixes. The macOS wheel needs macOS 12 or later, because Go 1.26 does not run on macOS 11. Building from source needs Go 1.26 or later.

### Security
- The native library uses Go modules without known vulnerabilities in the code that tamamo calls: `andybalholm/brotli` 1.3.0, `klauspost/compress` 1.20.5, `golang.org/x/net` 0.64.0, `golang.org/x/text` 0.44.0, `golang.org/x/crypto` 0.60.0, and `cloudflare/circl` 1.6.5. With the old versions, a server could make tamamo allocate hundreds of megabytes for a small Brotli response, crash the Python process with a crafted zstd stream, or loop forever on invalid UTF-8.
- The standard library of Go 1.26 has fixes that Go 1.24 lacks, for example, `crypto/x509` rejects known compromised intermediate certificates.

## [0.2.0] — 2026-12-03

### Added
- `firefox_159` and `firefox_161` profiles, with HTTP/3, captured from Firefox 159.0 and 161.0.1. `Profiles.LATEST_FIREFOX` is `firefox_161`. Over QUIC, they leave version 2 out of the available versions, because tamamo cannot switch to it during the handshake.
- `describe()` reads the JA3, JA4, and Akamai fingerprints, the User-Agent, and the header order of a profile or a session from a request to a local server, without a network.

### Changed
- Firefox and Tor Browser profiles put `Content-Type`, `Content-Length`, `Origin`, `Alt-Used`, `Referer`, and `Cookie` where Firefox sends them, instead of after the profile's headers.

### Fixed
- The ClientHello of every `firefox_*` profile now matches stock Firefox of the same version, recorded from its first connection. Several profiles sent different cipher suites or extensions than the browser: `firefox_148` offered 19 cipher suites instead of 17, and `firefox_110`, `firefox_120`, `firefox_132`, `firefox_133`, and `firefox_135` lacked the session ticket and PSK key exchange modes extensions.

## [0.1.0] — 2026-12-02

First release.

### Added
- 93 browser and app profiles that set the TLS ClientHello, the HTTP/2 settings, and the default headers, with HTTP/3 over QUIC for 53 of them.
- `Session` and `AsyncSession` over HTTP/1.1, HTTP/2, HTTP/3, and h2c.
- HTTP, HTTPS, SOCKS4, and SOCKS5 proxies.
- Custom TLS fingerprints from a JA3 string.
- A cookie jar that saves to and loads from JSON and Netscape `cookies.txt` files.
- Automatic retries, typed errors, streaming, and separate connect, read, write, and total timeouts.
- The JA3, JA4, and Akamai fingerprints of every request on its response.
- Wheels for Windows x64, Linux x86_64 and aarch64, and macOS (universal2), for Python 3.11 and later.

[0.4.0]: https://github.com/yokai7482/tamamo/releases/tag/v0.4.0
[0.3.1]: https://github.com/yokai7482/tamamo/releases/tag/v0.3.1
[0.3.0]: https://github.com/yokai7482/tamamo/releases/tag/v0.3.0
[0.2.1]: https://github.com/yokai7482/tamamo/releases/tag/v0.2.1
[0.2.0]: https://github.com/yokai7482/tamamo/releases/tag/v0.2.0
[0.1.0]: https://github.com/yokai7482/tamamo/releases/tag/v0.1.0
