# HTTP/1.1, HTTP/2, and HTTP/3

The `http_version` session parameter controls which HTTP versions a session can use. By default, tamamo lets the server choose between HTTP/2 and HTTP/1.1, like a browser does, and uses HTTP/3 over QUIC only when you ask for it.

## About protocol selection

During the TLS handshake, the client offers a list of protocols in the ALPN extension of the ClientHello, and the server picks one of them (RFC 7301). The list comes from the profile, so the offer looks like the browser's.

If the server picks a version that the session does not allow, tamamo does not silently downgrade. It closes the connection before sending the request and raises `ProtocolError`.

A server can also refuse a request over HTTP/2 or HTTP/3 and ask for HTTP/1.1 instead, with the `HTTP_1_1_REQUIRED` or `H3_VERSION_FALLBACK` error. IIS does this for Windows authentication, and IIS and Apache do it for paths that ask for a client certificate by a TLS 1.2 renegotiation, which HTTP/2 does not allow. tamamo raises `ProtocolError` with a message that names `http_version='1.1'`. Its `stage` is usually `read`: the request went out. It is not retried, because the server would refuse it again. Browsers send it again over HTTP/1.1 by themselves; tamamo does not. For such a server, pass `http_version="1.1"`. When the server closes the whole connection with this error, the error does not say which request it refuses. As in Chrome, the other requests on the connection that are waiting for their response raise the same `ProtocolError`. Over HTTP/2, a request that the server says it did not process is first sent once more, on a new connection of its own, so that a refusal there is of this request. If the server refuses it again, it raises `ProtocolError`, with `stage="connect"` when the server again says that it did not process it. A request whose response had begun raises `ConnectionClosed` over HTTP/2 and `RequestError` over HTTP/3, as for other closes of an HTTP/3 connection. An HTTP/3 connection closed so also marks HTTP/3 as [broken](#broken-http3) for the server, and a request that can be replayed is sent again over TCP, where a server that speaks HTTP/2 can refuse it again.

Plain `http://` URLs have no TLS and no ALPN. Browsers use only HTTP/1.1 over plain HTTP, so tamamo does the same unless you ask for HTTP/2. Requests to `http://` go through the same session transport as `https://`: the same proxy, `local_address`, and cookies. Redirects between `http://` and `https://` stay in the session, and every `https://` hop uses the profile's TLS.

## Allow only HTTP/2

To require HTTP/2, pass `http_version="2"`. If the server picks HTTP/1.1 or sends no ALPN, the request fails with `ProtocolError` and is not sent.

```python
from tamamo import Session

with Session(http_version="2") as s:
    r = s.get("https://httpbin.org/get")
    print(r.http_version)                        # '2'
    print(r.connection_info["alpn_negotiated"])  # 'h2'
```

## Use HTTP/1.1

To use HTTP/1.1, pass `http_version="1.1"` or `force_http1=True`. This rewrites the ALPN list in the ClientHello to `http/1.1`, so the ClientHello differs from the browser's and has a different JA4.

To speak HTTP/1.1 and keep the browser's ClientHello, add `keep_alpn=True`. The profile's ALPN list is sent unchanged, and if the server picks `h2`, the request fails with `ProtocolError` before a single HTTP byte is sent.

> [!WARNING]
> With `keep_alpn=True`, a server that supports HTTP/2 picks `h2`, so every request to it raises `ProtocolError`. `www.google.com` is one such server. Use `keep_alpn=True` only with servers that pick `http/1.1`.

A browser uses HTTP/1.1 when the server picks `http/1.1` from its ALPN list. With the default `http_version="auto"`, tamamo does the same and keeps the browser's ClientHello. To see the JA4 of each option without a network, use [`describe()`](diagnostics.md#read-a-fingerprint-offline).

```python
from tamamo import ProtocolError, Session

# HTTP/1.1 with the browser's JA4
with Session(http_version="1.1", keep_alpn=True) as s:
    try:
        s.get("https://www.google.com/")
    except ProtocolError:
        print("the server picked h2")
```

## Use HTTP/3

To use HTTP/3, pass `http_version="3"`. The session races a QUIC connection against a TCP connection, like Chrome, and uses whichever connects first.

```python
from tamamo import Session

with Session(client_identifier="chrome_152", http_version="3") as s:
    r = s.get("https://cloudflare-quic.com/")
    print(r.http_version)  # '3' if the server supports HTTP/3
```

tamamo does not wait for an `Alt-Svc` header: it races from the first request, as Chrome does once it knows that the server supports HTTP/3. For how racing works, see [HTTP/3 and QUIC](#http3-and-quic), later in this article.

Through a proxy, HTTP/3 works only through SOCKS5: pass a `socks5://` proxy or a separate `udp_proxy`. For more information, see [Using proxies](proxies.md).

## Send HTTP/2 over plain HTTP

To use HTTP/2 without TLS (h2c), pass `http_version="2"` and an `http://` URL. The client uses prior knowledge (RFC 9113, section 3.3) and sends the HTTP/2 preface right away, like `Protocol.H2_PRIOR_KNOWLEDGE` in OkHttp or gRPC. A server that does not speak h2c gives `ProtocolError`. In this example, replace `H2C-HOST:8080` with your h2c server.

```python
from tamamo import Session

with Session(http_version="2") as s:
    r = s.get("http://H2C-HOST:8080/")
    print(r.http_version)  # '2'
```

## Check which protocol a response used

The response shows the protocol that carried it. `r.http_version` is `"1.1"`, `"2"`, or `"3"`. `r.used_protocol` and `r.connection_info["http_protocol"]` always match each other, and `r.connection_info["alpn_negotiated"]` is the protocol that the server picked.

```python
from tamamo import Session

with Session() as s:
    r = s.get("https://httpbin.org/get")
    info = r.connection_info
    print(r.http_version, r.used_protocol, info["alpn_negotiated"])
```

For more information about `connection_info`, see [Working with responses](responses.md).

## Troubleshoot a server that picks the wrong protocol

If the server gives a real app `http/1.1` but gives you `h2` with the same ClientHello, the server is looking at something other than the ALPN list, and no client setting fixes that.

1. Compare `r.fingerprint["alpn_offered"]` and `r.connection_info["alpn_negotiated"]` with a capture of the real client.
1. In TLS 1.3, the server's ALPN reply is encrypted. To see it in a tshark capture, record a keylog and run tshark with it. Replace `keys.log` with the path to your keylog file.

   ```shell
   tshark -o tls.keylog_file:keys.log \
     -Y "tls.handshake.type==8" \
     -T fields -e tls.handshake.extensions_alpn_str
   ```

## Protocol parameters

These session parameters control the protocol. Each is fixed for the lifetime of the session.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `http_version` | `str`, `int`, or `None` | `"auto"` | Which HTTP versions the session may use. See [`http_version` values](#http_version-values). |
| `force_http1` | `bool` | `False` | Use HTTP/1.1 and offer only `http/1.1` in ALPN. The same as `http_version="1.1"`. |
| `keep_alpn` | `bool` | `False` | With forced HTTP/1.1, send the profile's ALPN list unchanged. |
| `disable_http3` | `bool` | `False` | Remove `h3` from the ALPN and ALPS lists of the TCP ClientHello when the profile has it. Cannot be combined with `http_version="3"`. |
| `udp_proxy` | `str` or `None` | `None` | SOCKS5 proxy for QUIC only, when the main proxy cannot carry UDP. |

## `http_version` values

The `http_version` parameter accepts these values.

| Value | ALPN in the ClientHello | Result |
| --- | --- | --- |
| `"auto"` (default) | As in the profile, usually `h2, http/1.1` | HTTP/2 or HTTP/1.1, whichever the server picks, like a browser. |
| `"2"` | As in the profile, without `h3` | HTTP/2 only. If the server picks `http/1.1` or sends no ALPN, `ProtocolError`, and the request is not sent. Over `http://`, h2c with prior knowledge. |
| `"1.1"`, or `force_http1=True` | Rewritten to `http/1.1` | HTTP/1.1. The ClientHello differs from the browser's, and so does the JA4. |
| `"1.1"` with `keep_alpn=True` | As in the profile | HTTP/1.1 with the browser's ClientHello. If the server picks `h2`, `ProtocolError`, and no HTTP bytes are sent. |
| `"3"` | As in the profile, plus QUIC | HTTP/3 raced against TCP, like Chrome. |

The values `1`, `2`, `3`, `"1"`, `"h1"`, `"h2"`, `"h3"`, and `"quic"` are accepted too, and `None` means `"auto"`. Any other value raises `SessionConfigurationError`, for example `invalid http_version: '4'`.

## Conflicting settings

The session constructor raises `SessionConfigurationError` for these combinations, before any network access:

* `force_http1=True` with `http_version="2"` or `"3"`
* `disable_http3=True` with `http_version="3"`
* `keep_alpn=True` without `http_version="1.1"` or `force_http1=True`, with `udp_proxy`, or with `alpn_protocols` that lack `http/1.1`
* `alpn_protocols` from a custom JA3 with forced HTTP/1.1, if the list is not `["http/1.1"]`, because the ClientHello would offer something else. To keep the list, pass `keep_alpn=True`
* `http_version="2"` with `alpn_protocols` that lack `h2`
* An empty `alpn_protocols` list, with any `http_version`: `alpn_protocols must be a non-empty list of protocol names`
* `http_version="3"` with a client that has no HTTP/3 (`profiles.NO_HTTP3`), for example `http_version='3' with client_identifier='okhttp4_android_13': OkHttp 4 has no HTTP/3; this client never sends HTTP/3`
* `http_version="2"` with a client that has no HTTP/2 (`profiles.NO_HTTP2`, the `urlconnection_android_*` profiles), for example `http_version='2' with client_identifier='urlconnection_android_16': HttpURLConnection offers only http/1.1 in ALPN (HttpsHandler); this client never sends HTTP/2`

`http_version="3"` with a proxy that is not `socks5://` or `socks5h://`, such as an HTTP proxy, makes a session: `http://` requests go through the proxy over HTTP/1.1, because HTTP/3 carries only `https://`. An `https://` request through such a proxy, or a redirect to an `https://` URL through it, raises `SessionConfigurationError`, because QUIC needs UDP, which only SOCKS5 tunnels. To send it over HTTP/3, add a SOCKS5 `udp_proxy`. For more information, see [HTTP/3 routing](proxies.md#http3-routing).

## HTTP/2 fingerprint

HTTP/2 parameters come from the profile: the SETTINGS values and their order, the connection WINDOW_UPDATE, PRIORITY frames, the priority in HEADERS, and the pseudo-header order. Together they make the Akamai fingerprint, which is in `r.fingerprint["akamai_fingerprint"]`. For Chrome, it is:

```text
1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p
```

You can override these parameters only for a custom TLS fingerprint, with `ja3_string`, `h2_settings`, and related parameters. For more information, see [Custom TLS fingerprints](custom-tls.md).

The Chromium and Firefox profiles also send the PINGs of their browser: Chrome's after a request on a connection that has received nothing for 10 seconds, and Firefox's on a connection that has received nothing for 58 seconds. A connection whose server does not answer is closed, and a request on it that has not received its response is sent again on a new connection, as the browsers do. For more information, see [Limitations](limitations.md#requests-time-out-on-a-silently-dropped-connection).

They cut a request body into DATA frames as their browser does, whatever frame size the server allows: frames of 16,375 bytes under the Chromium profiles, of 2,852 bytes under Chromium 88 and earlier, and of at most 16,000 bytes under the Firefox profiles. Other profiles fill each frame up to the server's limit, as OkHttp does, but with 512 KB at most.

When a connection already has as many requests as the server allows at once (`SETTINGS_MAX_CONCURRENT_STREAMS`), the Chromium and Firefox profiles keep the next request on that connection until a stream ends, and waiting requests go out in the order they came, as the browsers do. Until the server's settings arrive, a connection takes 100 requests at once, and the Chromium profiles take at most 256 whatever the server allows, as Chrome does. Other profiles open another connection to the server instead, as OkHttp does.

## HTTP/3 and QUIC

With `http_version="3"`, tamamo uses QUIC and HTTP/3 the way Chrome does, including racing, fallback to TCP, and handling of broken HTTP/3 servers.

### Connection racing

Each request goes through these steps:

1. The session starts the QUIC handshake. After 300 ms, or right away if QUIC failed, it starts a TCP connection in parallel.
1. The request is sent **once**, over the protocol that set up a connection first, or over a connection that is already open. The winning protocol is remembered for the host.
1. After an error on the remembered protocol, the next requests race again on new connections. A request whose HTTP/2 stream is reset, by the server with any error code or by tamamo for a malformed response, a request that the server refuses with `HTTP_1_1_REQUIRED` or `H3_VERSION_FALLBACK`, and a request with a header that HTTP/2 cannot carry, which is not sent, keep the protocol, and the connection unless the server closes it, as in Chrome. A request whose HTTP/3 stream the server resets, with any error code but `H3_VERSION_FALLBACK`, goes again over TCP alone if the next step allows it, as in Chrome, and once TCP has answered it, HTTP/3 is [broken](#broken-http3) for the server. Otherwise, it fails, and the protocol and the QUIC connection stay for the next requests. Chrome sends any method again over TCP then; tamamo does not send again a request that the server may have processed. A request that an HTTP/2 `GOAWAY` refused for another reason, or that a failed PING ended, goes again through a race, as Chrome resends it through its job controller and Firefox through its connection manager, as long as the resends allow (see [Built-in connection retries](timeouts-and-errors.md#built-in-connection-retries)): a race that TCP wins counts its resends with the earlier ones. Then it fails, and since its connection is gone, the next requests race again on new connections. An HTTP/3 connection that the server closes with `H3_VERSION_FALLBACK` marks HTTP/3 as [broken](#broken-http3) instead. For HTTP/3, a timeout or a cancellation also resets the protocol, because UDP is often silently dropped. For HTTP/1.1 and HTTP/2, a timeout or a cancellation keeps the protocol and the connection.
1. A failed request is sent again through racing if it is idempotent (GET, HEAD, OPTIONS, TRACE, or a request with an `Idempotency-Key` or `X-Idempotency-Key` header) and time is left, or if it was definitely not sent, as one that the server refused with `H3_REQUEST_REJECTED`. This does not apply to the requests in the previous step that keep the protocol or that an HTTP/2 `GOAWAY` refused: they fail once the resends that the refusal allows are spent. A request whose HTTP/3 connection marked HTTP/3 as broken is covered in [Broken HTTP/3](#broken-http3).

### Broken HTTP/3

If an HTTP/3 connection is closed with an HTTP/3, QPACK, or QUIC error code, by the server or because of a protocol violation, tamamo marks HTTP/3 as broken for that address, as Chrome does. The mark lasts 5 minutes and doubles on each repeat failure, up to 48 hours. The next requests go over TCP right away. HTTP/3 is also marked broken once TCP has answered a request whose HTTP/3 stream the server reset (see [Connection racing](#connection-racing)), as Chrome does.

The failed request is sent again over TCP only if time is left and one of these is true:

* The request was not sent over HTTP/3.
* The request can be replayed: it is a `GET`, `HEAD`, `OPTIONS`, or `TRACE`, or it has an `Idempotency-Key` or `X-Idempotency-Key` header, and its body, if any, can be read again.

Otherwise, the request fails with the HTTP/3 error.

These events do not mark HTTP/3 as broken, and the next request goes over a new QUIC connection:

* A close without an error: `NO_ERROR`, `H3_NO_ERROR`, or an unknown code
* A response that is too large
* A timeout
* A connection that the server forgot, through an idle timeout or a stateless reset

A request whose HTTP/3 stream the server resets and that does not go again over TCP, or that TCP does not answer either, does not mark HTTP/3 as broken, and its QUIC connection serves the next requests.

### QUIC and HTTP/3 fingerprint

For 81 profiles, listed in `profiles.HTTP3_FINGERPRINTS`, QUIC and HTTP/3 reproduce captures of real clients: Chromium 99-160, Opera 89-91, the Edge, Brave, and Opera releases added from captures, Firefox 102-162, and Safari, Chrome, and URLSession on an iPhone with iOS 26.6-27.2, Safari and URLSession on iOS 16.7, Safari 17.0 and 18.6 and URLSession of iOS 18.0 in the iOS Simulator, and Safari 26.6 and 27.2 on macOS 15 and 26. `edge_99`, `edge_101`, `edge_131`, `edge_latest`, and `brave_146` reuse the Chromium capture of the same major version. These parts match the client:

* ClientHello inside QUIC: It differs from the TCP ClientHello: TLS 1.3 only, and no GREASE in Chromium. Extension shuffling and ECH GREASE follow the browser.
* Transport parameters: The set, values, and order, the GREASE parameter, `version_information`, `google_connection_options`, and `google_initial_rtt` on repeat connections. Safari rotates the order on every connection, and its profiles do the same.
* Initial packets: Connection ID lengths, the first packet number, the datagram size, the padding method (PADDING frames, which Safari places after the CRYPTO frames, or zeros after the packet in Firefox), the packet number length and the size of the CRYPTO frames in Safari, and the layout of the ClientHello across packets (Chromium chaos protection, Firefox 146 and later SNI slicing).
* HTTP/3: SETTINGS and their order, the GREASE frame, the order and types of QPACK streams, PRIORITY_UPDATE, the `priority` header and its position, and the pseudo-header order.
* QPACK: A decoder dynamic table, as in browsers. Without it, requests to servers that compress headers through the table fail, google.com for example.

Profiles without a capture, such as `safari_macos_17_0` and the mobile apps that are not built on okhttp, work with `http_version="3"` but emit a warning: their QUIC and HTTP/3 use the library's defaults, not the device's values. The profiles in `profiles.NO_HTTP3` (OkHttp, Conscrypt, HttpURLConnection, cloudscraper, and Tor Browser) raise `SessionConfigurationError` instead, because their client never sends HTTP/3. A custom JA3 with `fill_custom_with_chrome_defaults=True` takes the QUIC and HTTP/3 of `chrome_160`; without it, a custom JA3 gets the library's defaults and the warning. To capture a browser and add the capture, see [Developing tamamo](development.md).

For responses over HTTP/3, with or without a proxy, `r.fingerprint["source"]` is `"config"`: the QUIC ClientHello is not recorded, and the values are computed from the configuration. A session with `http_version="3"` and a `proxy` but no `udp_proxy` reports `"config"` for its HTTP/2 and HTTP/1.1 responses too: the TCP ClientHello is not recorded either.

### Timeouts with HTTP/3

Timeout stages are the same for HTTP/1.1, HTTP/2, and HTTP/3. For HTTP/3, `connect` is the QUIC handshake. A connection that resumes a session with early data (0-RTT) ends `connect` once it can send the early data, so the rest of its handshake, and an error in it, falls in the `write` and `read` stages. During racing, TCP starts after 300 ms, so a `connect` limit below 300 ms expires before TCP can start. For more information, see [Timeouts, retries, and errors](timeouts-and-errors.md).

## Further reading

* [Browser and app profiles](profiles.md)
* [Known limitations](limitations.md)
