# WebSocket

Open a WebSocket with the session's fingerprint: the connection, the TLS ClientHello, and the opening handshake look like the session's browser opening it.

## Open a WebSocket

`ws_connect()` returns an open `WebSocket`. `send()` takes a `str` (a text message) or `bytes` (a binary message), and `recv()` returns the next message in the same type.

```python
from tamamo import Session

with Session(client_identifier="chrome_160") as s:
    s.get("https://chat.example/")  # the page: its cookies, and a TLS session to resume
    with s.ws_connect("wss://chat.example/socket", subprotocols=["chat"]) as ws:
        ws.send("hello")
        print(ws.recv(timeout=10))
        for message in ws:  # until the server closes the WebSocket normally
            print(message)
```

With an `AsyncSession`, `ws_connect()` returns an `AsyncWebSocket` whose methods are awaitable:

```python
from tamamo import AsyncSession

async with AsyncSession(client_identifier="firefox_162") as s:
    async with await s.ws_connect("wss://chat.example/socket") as ws:
        await ws.send(b"\x01\x02")
        async for message in ws:
            print(message)
```

A message that arrives while no `recv()` waits is kept in a queue of `max_queue` messages (16 by default; `ws_connect(url, max_queue=...)`); when the queue is full, the connection is not read until there is room. A cancelled `recv()` loses no message.

## What the handshake sends

The WebSocket goes on a new connection of the session: through the session's proxy, with the session's ClientHello, TLS session cache, client certificate, and certificate checks. As in the browser:

* The Chromium profiles and the Safari profiles offer only `http/1.1` in ALPN, and the Chromium hello leaves ALPS out, since `http/1.1` has no settings.
* The Firefox profiles offer the profile's ALPN. When the server selects HTTP/2, the connection is closed and the WebSocket goes on a new connection that offers only `http/1.1` and leaves `compress_certificate` out, as Firefox does for a server without WebSocket over HTTP/2 (RFC 8441).
* The `okhttp` and `urlconnection` header styles offer only `http/1.1`, as OkHttp does; Android's `HttpURLConnection` has no WebSocket, so both send OkHttp's handshake.

The request head has the browser's headers in its order:

| Profiles | Handshake headers, in order |
| --- | --- |
| Chromium (Chrome, Edge, Brave, Opera), custom JA3 | `Host`, `Connection: Upgrade`, `Pragma: no-cache`, `Cache-Control: no-cache`, `User-Agent`, `Upgrade: websocket`, `Origin`, `Sec-WebSocket-Version: 13`, `Accept-Encoding`, `Accept-Language`, `Cookie`, `Sec-WebSocket-Key`, `Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits`, `Sec-WebSocket-Protocol` |
| Firefox | `Host`, `User-Agent`, `Accept: */*`, `Accept-Language`, `Accept-Encoding`, `Sec-WebSocket-Version: 13`, `Origin`, `Sec-WebSocket-Protocol`, `Sec-WebSocket-Extensions: permessage-deflate`, `Sec-WebSocket-Key`, `Connection: Upgrade`, `Cookie`, `Sec-Fetch-Dest: empty`, `Sec-Fetch-Mode: websocket`, `Sec-Fetch-Site`, `Pragma: no-cache`, `Cache-Control: no-cache`, `Upgrade: websocket` |
| Safari, Chrome on iOS | `Host`, `Sec-WebSocket-Version: 13`, `Upgrade: websocket`, `Sec-WebSocket-Key`, `Accept-Encoding`, `Origin`, `Pragma: no-cache`, `Cache-Control: no-cache`, `Sec-WebSocket-Extensions: permessage-deflate`, `Sec-WebSocket-Protocol`, `Connection: Upgrade`, `Cookie`, `Accept-Language`, `User-Agent` |
| `okhttp`, `urlconnection` | your headers, `Upgrade: websocket`, `Connection: Upgrade`, `Sec-WebSocket-Key`, `Sec-WebSocket-Version: 13`, `Sec-WebSocket-Extensions: permessage-deflate`, `Host`, `Accept-Encoding: gzip`, `Cookie`, `User-Agent: okhttp/4.12.0` |

The Chromium and Firefox orders, the hellos, and the frames are compared with Chrome 160 and Firefox 162; the OkHttp order comes from OkHttp's source. The Safari order is not recorded from Safari: treat it as an assumption.

`User-Agent`, `Accept-Language`, and `Accept-Encoding` are the session's. `Cookie` carries the jar's cookies for the URL (`ws://` as `http://`, `wss://` as `https://`) and `cookies=`; `Set-Cookie` in the 101 response goes into the jar. The session's other default headers, such as `sec-ch-ua` and `Sec-Fetch-*`, are not sent, as a browser does not send them here; headers that you set on the session or pass in `headers=` are sent after the browser's (before them with OkHttp), and `None` removes a header.

`Origin` is the URL's own origin unless you pass `origin=` (the page that opens the WebSocket); `origin=None` leaves it out. OkHttp sends no `Origin` unless you pass one. The Firefox `Sec-Fetch-Site` compares the origin with the URL: `same-site` compares the last two labels of the host names, without the public suffix list.

## Options

`ws_connect(url, **options)` takes:

| Option | Meaning |
| --- | --- |
| `headers` | Headers to add or replace; `None` removes one. |
| `cookies` | Cookies sent in place of same-name jar cookies. |
| `params` | Query parameters added to the URL. |
| `subprotocols` | The `Sec-WebSocket-Protocol` offer; `ws.subprotocol` is the one the server selected, or `None`. |
| `origin` | The page's origin; `None` leaves `Origin` out. |
| `compression` | Offer `permessage-deflate` (default `True`, as browsers do). |
| `timeout` | The handshake's timeout, as a request's; its `write` part (else its total) also bounds each write of `send()`, past which the connection is ended with `WriteTimeout`. |
| `proxy` | The proxy for this WebSocket, as a request's `proxy=`. |
| `max_message_size` | The largest message, in bytes after inflating (default 64 MiB; `None` = no limit). A larger one closes the WebSocket with 1009. |

## Messages, pings, and closing

* `send()` sends every message as one frame. With `permessage-deflate`, every message is compressed, with the compression context kept from message to message unless the server asks otherwise, as Chrome and Firefox do.
* A ping from the server is answered with a pong. `ws.ping(data)` sends a ping.
* `recv(timeout=...)` raises `ReadTimeout` when no message comes in time; the WebSocket stays open.
* `close(code=1000, reason="")` sends a close frame, waits up to `timeout` (5 seconds) for the server's, and ends the connection. A close from the server is answered with the same code; then `recv()` and `send()` raise `WebSocketClosed`, whose `code` and `reason` are the server's (1006 when the connection ended without a close frame). Iteration ends on 1000, 1001, and 1005 and raises on the others.
* A server that breaks the protocol (a masked frame, invalid UTF-8 in a text message, an unknown opcode) fails the WebSocket with 1002 or 1007, and `recv()` raises `WebSocketError`.
* Closing the session closes its open WebSockets without a close frame.

`ws.response` is the 101 response (headers, cookies, `connection_info`); a handshake that the server refuses raises `WebSocketHandshakeError` with the server's answer in `response`:

```python
from tamamo import Session, WebSocketHandshakeError

with Session() as s:
    try:
        ws = s.ws_connect("wss://chat.example/socket")
    except WebSocketHandshakeError as error:
        print(error.response.status_code, error.response.text)
```

## Limits

* WebSocket over HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220) is not supported: the WebSocket always goes on its own HTTP/1.1 connection, as in Chrome and Firefox for a server that does not enable WebSocket over HTTP/2. When the server enables it (`SETTINGS_ENABLE_CONNECT_PROTOCOL`), Chrome and Firefox open the WebSocket as a stream of their HTTP/2 connection to it, and the server sees the difference.
* Redirects are not followed, as in browsers: a 3xx raises `WebSocketHandshakeError`.
* Messages are sent unfragmented; received fragments are joined.
* A session with `keep_alpn=True` sends the profile's ClientHello unchanged, `h2` included: a server that selects `h2` fails the WebSocket with `ProtocolError`. The default session offers only `http/1.1` for a WebSocket, as browsers do.
