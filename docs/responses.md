# Working with responses

Read the status, headers, and body of a response, inspect redirects and connection details, and stream large bodies without holding them in memory.

## Read a response

A request returns a `Response` object. The body is already decompressed (gzip, deflate, br, or zstd).

```python
from tamamo import Session

with Session() as s:
    r = s.get("https://httpbin.org/json")
    r.status_code        # 200
    r.ok                 # True for 200-399
    r["Content-Type"]    # 'application/json'
    r.json()             # dict
    r.text               # str
    r.content            # bytes
    r.http_version       # '2'
    r.elapsed            # 0.148 (seconds)
```

`r.text` decodes the body with the `charset` from `Content-Type`. Without a `charset`, it uses `r.encoding`, which is `"utf-8"` by default, and you can assign another encoding. Bytes that do not decode are replaced. `r.json()` parses `r.text`, and invalid JSON raises `json.JSONDecodeError`, a subclass of `ValueError`.

`repr(r)` shows the status and duration, for example `<Response [200] 148ms>`.

## Check the status

`r.ok` is `True` for status codes 200-399. To raise an exception for any other code, call `raise_for_status()`.

```python
from tamamo import HTTPStatusError, Session

with Session() as s:
    r = s.get("https://httpbin.org/status/404")
    try:
        r.raise_for_status()
    except HTTPStatusError as e:
        print(e.response.status_code)   # 404
```

For other exceptions, see [Timeouts, retries, and errors](timeouts-and-errors.md).

## Read response headers

`r.headers` maps each header name to a list of values. To get one string, index the response itself: `r["Name"]` ignores case and joins the values with `", "`.

```python
from tamamo import Session

with Session() as s:
    r = s.get("https://httpbin.org/json")
    r.headers["Content-Type"]   # ['application/json']
    r["content-type"]           # 'application/json'
```

Header values are as the server sent them, and names are canonicalized (`x-lower-case` becomes `X-Lower-Case`). `r["Name"]` raises `KeyError` if the header is missing.

`r.headers` keeps `Content-Encoding` and the `Content-Length` of the compressed body, while `r.content` is already decompressed, as in the `requests` library. You do not need to decompress the body again.

## Inspect redirects

`r.history` lists the redirects that the request followed, from first to last, and `r.url` is the final URL.

```python
from tamamo import Session

with Session() as s:
    r = s.get("https://httpbin.org/redirect/2")
    [h.status_code for h in r.history]   # [302, 302]
    r.history[0].headers["Location"]
    r.url                                # https://httpbin.org/get
```

With `allow_redirects=False`, or when there were no redirects, `r.history` is `[]`. A 3xx response with a `Location` header has `r.is_redirect == True`, so a redirect that was not followed is the response itself and has it too.

For the attributes of each redirect, see [Redirect history items](#redirect-history-items), later in this article.

## Inspect the connection

`r.connection_info` describes the connection, TLS, addresses, and timings of the request.

```python
from tamamo import Session

with Session() as s:
    r = s.get("https://httpbin.org/get")
    info = r.connection_info
    info["tls_version"]           # '1.3'
    info["timings"]["connect"]    # 0.081
```

A typical value looks like this:

```python
{
    "connection_reused": False,
    "alpn_negotiated": "h2",
    "tls_version": "1.3",
    "tls_cipher": "TLS_AES_128_GCM_SHA256",
    "tls_resumed": False,
    "http_protocol": "HTTP/2.0",
    "remote_address": "203.0.113.5:443",
    "local_address": "192.168.1.10:51123",
    "timings": {
        "redirects": 0.0, "connect": 0.081, "proxy": None,
        "write": 0.0002, "wait": 0.064, "body": 0.003,
        "first_byte": 0.145, "total": 0.148,
    },
}
```

For the fields, see [Connection information fields](#connection-information-fields), later in this article.

## Check the fingerprint of a request

`r.fingerprint` is the fingerprint of the connection that the request went over. It is computed from the ClientHello bytes that went into the socket, and it matches what Wireshark or tshark show (`tls.handshake.ja3` and `tls.handshake.ja4`).

```python
from tamamo import Session

with Session() as s:
    r = s.get("https://httpbin.org/get")
    print(r.fingerprint["ja4"])
    for name, value in r.fingerprint["request_headers"]:
        print(name, value)
```

To compare a fingerprint with a reference, use `fingerprint_diff()`. For a redacted description of a request, call `r.trace()`. For more information, see [Diagnostics and fingerprint checks](diagnostics.md).

## Stream a response

Pass `stream=True` to get the response as soon as the headers arrive. The body stays in the native layer until you read it, so memory use is bounded by the chunk size.

```python
from tamamo import Session

url = "https://httpbin.org/bytes/1048576"
with Session() as s:
    with s.get(url, stream=True) as r:
        r.raise_for_status()
        with open("file.bin", "wb") as f:
            for chunk in r.iter_bytes(256 * 1024):
                f.write(chunk)
```

Leaving an `iter_bytes()` loop, including with `break` or an exception, closes the stream. Reading a closed stream again raises `StreamClosed`. For a sync response, reading `r.content` reads the rest of the body.

## Stream a response in asyncio

In an `AsyncSession`, iterate with `async for` over `aiter_bytes()`.

```python
import asyncio
from tamamo import AsyncSession

async def main():
    url = "https://httpbin.org/bytes/1048576"
    async with AsyncSession() as s:
        r = await s.get(url, stream=True)
        async with r:
            async for chunk in r.aiter_bytes():
                print(len(chunk))

asyncio.run(main())
```

To read the whole body of an async stream, call `await r.aread()` first. Without it, `r.content` raises `StreamClosed` with `kind="stream_not_read"`. Cancelling the task that reads the stream aborts the read in progress.

## Limit the response size

To protect against very large responses and compression bombs, pass `max_content_size` in bytes to the session or to a request. The limit applies to the decompressed body: a gigabyte of zeros compressed with gzip takes about a megabyte on the wire. A larger body raises `ResponseTooLarge`, also while you read a stream.

```python
from tamamo import ResponseTooLarge, Session

with Session(max_content_size=10_000_000) as s:
    try:
        s.get("https://httpbin.org/bytes/20000000")
    except ResponseTooLarge as e:
        print(e)
    # A different limit for this request
    s.get("https://httpbin.org/bytes/20000000", max_content_size=2**30)
```

By default, there is no limit. `max_content_size=None` on a request means the session's limit.

## Response attributes

These attributes are available on every response.

| Attribute | Type | Description |
|---|---|---|
| `status_code`, `status` | `int` | Response status code. |
| `ok` | `bool` | `True` if `200 <= status_code < 400`. |
| `headers` | `dict[str, list[str]]` | Response headers: name to list of values. Values are as the server sent them. Names are canonicalized. |
| `cookies` | `dict[str, str]` | Cookies for the final URL after the exchange: the matching session and request cookies plus the cookies set by responses (`Set-Cookie` of every redirect), minus deleted ones. The whole jar is in `s.cookies`. |
| `content` | `bytes` | The decompressed body. |
| `text` | `str` | The body as text, decoded with the `charset` from `Content-Type` or with `encoding`. Errors are replaced. |
| `encoding` | `str` | The encoding for `text` when the server did not specify one. Default `"utf-8"`. You can assign it. |
| `url` | `str` | The final URL after redirects. |
| `history` | `list[Response]` | Followed redirects, from first to last. |
| `is_redirect` | `bool` | `True` for a 3xx response with `Location`. A redirect that was not followed is the response itself; followed redirects are in `history`. |
| `elapsed` | `float` | Request duration in seconds, including redirects. Without `stream=True`, it includes reading the body. With `stream=True`, it ends at the headers. |
| `http_version` | `str` | `"1.1"`, `"2"`, or `"3"`. |
| `used_protocol` | `str` | The protocol string of the transport: `"HTTP/1.1"`, `"HTTP/2.0"`, or `"HTTP/3.0"`. |
| `connection_info` | `dict` | Connection, TLS, addresses, and timings. |
| `fingerprint` | `dict` | The fingerprint of what went out on the wire. |
| `request_id` | `str` | The request ID in the native layer. Exceptions have it too. |
| `attempts` | `int` | How many times the request was sent: `1`, or more with retries. |
| `is_stream_consumed` | `bool` | `True` when the body was read to the end or closed. |

## Response methods

Use these methods to read the body, check the status, and describe the request.

| Method | Description |
|---|---|
| `r["Name"]` | Header values joined with `", "`. Ignores case. Raises `KeyError` if the header is missing. |
| `json()` | `json.loads(r.text)`. Invalid JSON raises `json.JSONDecodeError`. |
| `raise_for_status()` | Raises `HTTPStatusError` for codes outside 200-399. The response is in `e.response`. |
| `trace(*, redact=(), values=True, redact_query=True)` | A JSON-safe description of the request without secrets. |
| `iter_bytes(chunk_size=65536)` | Chunks of up to `chunk_size` bytes. |
| `iter_content(chunk_size=65536, decode_unicode=False)` | Same as in the `requests` library. With `decode_unicode=True`, yields strings. |
| `read()` | Reads the rest of a stream into `content`. |
| `close()` | Closes the stream without reading the rest. |
| `aiter_bytes(chunk_size=65536)` | Async version of `iter_bytes()`. |
| `aread()` | Async version of `read()`. |
| `aclose()` | Async version of `close()`. |

A response is a context manager: `with r:` calls `close()` on exit, and `async with r:` calls `aclose()`.

## Redirect history items

Each item of `r.history` is a `Response` with these attributes:

* `content`: The decompressed redirect body.
* `cookies`: The cookies from the `Set-Cookie` headers of this redirect.
* `elapsed`: The time from sending this request to its response headers.
* `headers`: The response headers.
* `status_code`: The status code.
* `url`: The URL of this request.
* `used_protocol`: The protocol string of the transport.

tamamo reads a redirect body only while it arrives quickly. `content` is `b""`, and the redirect is still followed, in these cases:

* The body is larger than 64 KiB.
* The server is silent for longer than 0.5 seconds, or longer than the `read` timeout if that is smaller.
* Reading takes more than 2 seconds.

If the body arrives in full but does not decompress, `content` holds the bytes as received.

## Connection information fields

Every field of `r.connection_info` refers to the last request, after redirects.

| Field | Type | Description |
|---|---|---|
| `connection_reused` | `bool` | `True` if the request went over an open connection: keep-alive, or HTTP/2 or HTTP/3 multiplexing. |
| `alpn_negotiated` | `str` | The Application-Layer Protocol Negotiation (ALPN) value the server chose. `""` means no ALPN was sent. |
| `tls_version` | `str` | The TLS version. |
| `tls_cipher` | `str` | The TLS cipher suite. |
| `tls_resumed` | `bool` | `True` if the TLS session was resumed. See [Resume TLS sessions](sessions.md#resume-tls-sessions). |
| `tls_early_data` | `bool` | HTTP/3 only. `True` if the server accepted the 0-RTT data of the connection. See [Resume TLS sessions](sessions.md#resume-tls-sessions). |
| `http_protocol` | `str` | The protocol of the response. |
| `remote_address` | `str` | The server address. Through a proxy, the address of the proxy. |
| `local_address` | `str` | The local address of the connection. |
| `timings` | `dict` | Stage timings in seconds. |

For `http://`, there are no TLS fields and no `alpn_negotiated`.

### Timing fields

All timings are in seconds.

| Field | What it measures |
|---|---|
| `redirects` | The time until the start of the last request: previous redirects and request preparation. |
| `connect` | DNS, proxy, TCP (or QUIC), and TLS of the last request. `None` if the connection was reused. |
| `proxy` | The part of `connect` spent on the path through the proxy: TCP to the proxy, and CONNECT or SOCKS. `None` without a proxy or when the connection was reused. |
| `write` | Sending the headers and the body. |
| `wait` | Waiting for the response headers after sending. |
| `body` | Reading the body. |
| `first_byte` | From the start of the request to the response headers. |
| `total` | The whole request: `redirects + connect + write + wait + body`. |

## Fingerprint fields

A reused connection had no ClientHello, so its TLS fields describe the handshake that opened the connection.

| Field | Type | Description |
|---|---|---|
| `ja3`, `ja3_hash_md5` | `str` | JA3 and its MD5 hash. |
| `ja4`, `ja4_r` | `str` | JA4 (FoxIO) and its raw form. |
| `tls_extensions` | `list` | ClientHello extensions in order, GREASE included. |
| `alpn_offered` | `list` | ALPN values offered in the ClientHello. |
| `akamai_fingerprint`, `akamai_hash_sha256_96` | `str` | HTTP/2 fingerprint: SETTINGS, WINDOW_UPDATE, PRIORITY, and pseudo-headers. |
| `http_protocol` | `str` | The protocol of the response. |
| `connection_reused` | `bool` | `True` if the request went over an open connection. |
| `request_headers` | `list` | `[[name, value], ...]`: headers in the order and case that the transport wrote them to the connection. For HTTP/2 and HTTP/3, pseudo-headers are included. |
| `source` | `str` | `"wire"`: Computed from the recorded TCP ClientHello. `"config"`: There was none (a request over `http://`, any response over HTTP/3, or any response of an `http_version="3"` session with a `proxy` and no `udp_proxy`), so the values are computed from the configuration. |

## Streaming behavior

These rules apply to responses requested with `stream=True`.

* With `stream=True`, the `total` timeout ends at the headers. After that, the `read` timeout limits the pause between chunks.
* `max_content_size` applies to streams too. Exceeding it raises `ResponseTooLarge` while you read.
* `iter_bytes()` and `aiter_bytes()` also work on a response without `stream=True`. They yield chunks of `content`.
* Closing the session closes its open streams.
* The garbage collector releases an abandoned stream, but until then the connection stays busy, so close streams explicitly.
* A module-level function such as `tamamo.get(url, stream=True)` closes its session together with the response.

## Further reading

* [Making requests](requests.md)
* [Sessions](sessions.md)
* [Cookies](cookies.md)
