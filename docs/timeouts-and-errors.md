# Timeouts, retries, and errors

You can limit how long each stage of a request takes, repeat requests that fail, and handle the exceptions that tamamo raises when a request fails.

## About timeouts, retries, and errors

Every request has a time limit. By default, the whole exchange gets 30 seconds. You set the limit for a session with `Session(timeout=...)` and override it for one request with `timeout=`. The timeout is not part of the session's transport settings, so a different timeout on a request does not open new connections.

When a request fails, tamamo raises a subclass of `RequestError`. Its attributes tell you what failed (`kind`), at which stage (`stage`), and whether the error is temporary (`retryable`). Responses with 4xx and 5xx status codes are not exceptions: you get a `Response` and check its status yourself.

A `retryable` error means that the same request may succeed if you send it again. It does not mean that sending it again is safe: after a `connection_closed`, `read_timeout`, or `timeout` error, the server may already have processed the request. tamamo repeats failed requests only when you turn on retries with `retries=`.

## Set a timeout for the whole request

To limit the whole exchange, including redirects and reading the body, pass a number of seconds.

```python
from tamamo import Session

with Session(timeout=10) as s:
    s.get("https://httpbin.org/get")
    # A longer limit for one request
    s.get("https://httpbin.org/delay/15", timeout=20)
```

## Set connect and read timeouts

To limit stages separately, pass a `(connect, read)` tuple or a `TimeoutConfig` with any combination of `total`, `connect`, `read`, and `write`. The `read` limit applies to the wait for the response headers and to each pause between body chunks, so a slow but live response is not cut off. An informational response that comes after the request has been sent, such as `103 Early Hints`, starts the wait for the final headers over. A response can be preceded by at most five informational responses; a sixth fails the request with `RequestError`.

```python
from tamamo import Session, TimeoutConfig

timeouts = TimeoutConfig(connect=5, read=30, total=120)
with Session(timeout=timeouts) as s:
    s.get("https://httpbin.org/get")
    # 5 s to connect, at most 2 s of silence while the body arrives
    s.get("https://httpbin.org/drip?duration=20", timeout=(5, 2))
```

A tuple sets no overall limit, and `None` inside the tuple means no limit for that stage. For every accepted value, see [Timeout values](#timeout-values), later in this article.

## Remove time limits

To turn off all limits for a session, pass `timeout=None`. For a single request, pass `TimeoutConfig()`, because `timeout=None` on a request means "use the session's timeout."

```python
from tamamo import Session, TimeoutConfig

with Session(timeout=None) as s:
    s.get("https://httpbin.org/get")

with Session() as s:
    s.get("https://httpbin.org/delay/40", timeout=TimeoutConfig())
```

## Retry failed requests

To repeat failed requests automatically, pass `retries=` to the session. A number sets how many times a request is repeated after the first attempt. A `Retry` object also sets the pause and the status codes to repeat.

```python
from tamamo import Retry, Session

with Session(retries=3) as s:
    s.get("https://httpbin.org/get")

policy = Retry(total=5, backoff=1, statuses={429, 502, 503, 504})
with Session(retries=policy) as s:
    r = s.get("https://httpbin.org/status/503")
    print(r.status_code, r.attempts)
```

To change retries for one request, pass `retries=` to the request. `retries=0` turns them off.

```python
from tamamo import Session

with Session(retries=3) as s:
    s.get("https://httpbin.org/get", retries=0)
```

By default, a request that may have reached the server is repeated only for idempotent methods. For the exact rules, see [Automatic retries](#automatic-retries), later in this article.

## Retry POST requests

A POST that failed after it was sent may already have been processed. To let tamamo repeat it, send an `Idempotency-Key` header that the server understands, or allow every method with `Retry(methods=None)`.

```python
import uuid

from tamamo import Retry, Session

with Session(retries=3) as s:
    key = {"Idempotency-Key": str(uuid.uuid4())}
    s.post("https://httpbin.org/post", json={"id": 1}, headers=key)

    # Every method; the server may process the request twice
    s.post("https://httpbin.org/post", json={"id": 2},
           retries=Retry(total=3, methods=None))
```

## Write your own retry loop

For rules that `Retry` does not cover, such as a time budget for all attempts or logging each attempt, write a loop around `s.request(...)` and use the `retryable` attribute of the error. The [errors_and_retries.py](../examples/errors_and_retries.py) example shows both automatic retries and a custom loop.

```python
import time

from tamamo import RequestError, Session

with Session() as s:
    for attempt in range(1, 4):
        try:
            r = s.request("GET", "https://httpbin.org/get")
            break
        except RequestError as e:
            if not e.retryable or attempt == 3:
                raise
            print(f"attempt {attempt}: {e.kind}, retrying")
            time.sleep(attempt)
```

## Handle errors

To react to a type of failure, catch its exception class. Catch the more specific classes first, because `ProxyError` and `TLSError` are subclasses of `ConnectError`.

```python
import tamamo

with tamamo.Session() as s:
    try:
        r = s.get("https://httpbin.org/status/503")
        r.raise_for_status()
    except tamamo.Timeout as e:        # ConnectTimeout, ReadTimeout, ...
        print("slow:", e.stage, e.elapsed)
    except tamamo.ProxyError as e:     # proxy unreachable, refused, or its certificate failed
        print("proxy:", e)
    except tamamo.ConnectError as e:   # DNS, refused connection, TLS
        print("connect:", e.kind)
    except tamamo.HTTPStatusError as e:
        print("status:", e.response.status_code)
    except tamamo.RequestError as e:   # any other request error
        print(e.kind, e)
```

The exceptions also inherit from built-in classes, so `except TimeoutError`, `except ConnectionError`, and `except ValueError` work too. For the full tree, see [Exception hierarchy](#exception-hierarchy), later in this article.

## Check the HTTP status code

To treat 4xx and 5xx responses as errors, call `raise_for_status()`. It raises `HTTPStatusError` for any status code outside 200-399, and the exception carries the response in `e.response`.

```python
from tamamo import HTTPStatusError, Session

with Session() as s:
    r = s.get("https://httpbin.org/status/404")
    print(r.ok)  # False: ok is True for 200-399
    try:
        r.raise_for_status()
    except HTTPStatusError as e:
        print(e, e.response.status_code)
```

## Cancel a request

How you cancel a request depends on how you run it:

* asyncio: Cancelling the task (`task.cancel()`, `asyncio.wait_for`, `asyncio.timeout`, or a `TaskGroup`) aborts the native request right away, at any stage: DNS, connecting, TLS, waiting for the response, or reading the body. The connection is closed, and the task gets `asyncio.CancelledError`.
* Closing the session: `close(grace=5.0)` waits `grace` seconds for requests in flight, then cancels them with `RequestCancelled`. With `grace=None`, `close()` waits until every request finishes. A new request on a closed session raises `SessionConfigurationError` with the message `session is closed`.
* Ctrl+C: In synchronous code on the main thread, `KeyboardInterrupt` stops a request or a stream read right away instead of after the response arrives. The native request is cancelled too, and the connection is closed.

This example cancels a slow request after one second.

```python
import asyncio

from tamamo import AsyncSession

async def main():
    async with AsyncSession() as s:
        try:
            await asyncio.wait_for(
                s.get("https://httpbin.org/delay/10"), 1)
        except asyncio.TimeoutError:
            print("cancelled after 1 s, connection closed")

asyncio.run(main())
```

## Limit the response size

To protect against very large responses and compression bombs, set `max_content_size` on the session or on a request: a decompressed body larger than the limit raises `ResponseTooLarge`. For more information, see [Working with responses](responses.md).

## Timeout values

The `timeout=` parameter of a session or a request accepts these values. All times are positive numbers of seconds.

| Value | Meaning |
| --- | --- |
| `30` (session default) | `total` is 30 seconds for the whole exchange. |
| A number `x` | `total` is `x` seconds. |
| `(connect, read)` | Limits for the two stages and no overall limit. `None` in the tuple means no limit for that stage. |
| `TimeoutConfig(total=..., connect=..., read=..., write=...)` | Any combination of limits. A field left as `None` has no limit. |
| `TimeoutConfig()` | No limits. |
| `None` | On a session: no limits. On a request: the session's timeout. |

Zero, negative numbers, strings, and tuples of another length raise `SessionConfigurationError`, for example `timeout total must be a positive number or None, got 0`.

## Timeout stages

Each `TimeoutConfig` field limits one stage of the exchange.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `connect` | `float` or `None` | `None` | DNS, connecting to the proxy, the CONNECT request or SOCKS handshake, TCP, and TLS. Counted separately for each new connection, including redirect hops. |
| `write` | `float` or `None` | `None` | Sending the request headers and body once a connection is available. |
| `read` | `float` or `None` | `None` | Waiting for the response headers, and each pause between body chunks. |
| `total` | `float` or `None` | `None` | The whole exchange, including redirects and reading the body. |

These rules also apply:

* Streaming: With `stream=True`, `total` ends when the headers arrive. After that, each pause in the body is limited by `read` or, if `read` is not set, by a pause as long as `total`. The total download time is not limited.
* Protocols: The stages are the same for HTTP/1.1, HTTP/2, and HTTP/3. For HTTP/3, `connect` is the QUIC handshake. A connection that resumes a session with early data (0-RTT) ends `connect` once it can send the early data, so the rest of its handshake, and an error in it, falls in the `write` and `read` stages. When HTTP/3 races TCP (`http_version="3"`), the TCP connection starts after 300 ms, so a `connect` limit below 300 ms expires before TCP can start.
* Reused connections: A request on a connection from the pool skips the `connect` stage.
* Built-in cap: Even without timeouts, opening a TCP connection (with DNS) and the CONNECT exchange with an HTTP or HTTPS proxy each take at most 240 seconds. A `connect` limit above 240 seconds does not extend these steps.

The exception shows which limit expired: `ConnectTimeout`, `WriteTimeout`, `ReadTimeout`, or `Timeout` for `total`. For a `ReadTimeout`, `stage` is `read` when it waited for the headers and `body` when it waited for the next body chunk.

## Automatic retries

The `retries=` parameter of a session or a request accepts an `int`, a `Retry`, or `None`. A session has `retries=0` by default. `retries=N` is the same as `Retry(total=N)`, and `None` means no retries.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `total` | `int` | `3` | How many times a request is repeated after the first attempt. |
| `backoff` | `float` | `0.5` | The pause before retry `n` is `backoff * 2 ** (n - 1)` seconds, chosen at random between half of that and all of it. |
| `max_backoff` | `float` | `30.0` | The longest pause, in seconds. |
| `methods` | Collection of `str` or `None` | `GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT`, `DELETE` | Methods that are repeated after a failure that may have happened after sending, and for `statuses`. `None` means every method. |
| `statuses` | Collection of `int` | Empty | Response status codes to repeat, for example `{429, 503}`. When the retries run out, the last response is returned. |
| `respect_retry_after` | `bool` | `True` | For a repeated status, the `Retry-After` header sets the pause. A pause longer than `max_backoff` ends the retries, and the response is returned. |

Invalid values raise `SessionConfigurationError`, for example `retries: total must be an int >= 0, got -1`.

### Which failures are retried

A failed request is repeated in these cases:

* Retryable errors: Errors with `retryable=True` are repeated: timeouts (including the wait for the response headers), dropped connections (`ConnectionClosed`, for example `EOF`), and connection, DNS, and proxy failures. Other errors, such as an invalid request, TLS and protocol errors, too many redirects, and `RequestCancelled`, are raised at once. So are proxy failures that another attempt cannot fix: the proxy rejected the credentials, the certificate of an `https://` proxy failed the check, or the TLS connection with an `https://` proxy failed in a way that would repeat, such as a refused handshake or a TLS 1.2 renegotiation that tamamo declines. Repeated wrong credentials can lock an account.
* Failures while connecting: A retryable failure with `stage == "connect"` is repeated for every method, because the server did not process the request: nothing was sent, or over HTTP/2 the server said that it did not process it. The exception is a request that already followed a redirect: it reached the first server, so the next rule applies.
* Other failures: Any other failure, and any status in `statuses`, is repeated only for `methods` or for a request with an `Idempotency-Key` header. A POST that timed out waiting for the headers may already have been processed, so it is not repeated unless you pass `Retry(methods=None)` or an `Idempotency-Key`.

### How attempts work

Retries follow these rules:

* Every attempt gets the full `timeout`.
* `r.attempts` on the response and `e.attempts` on the error count the attempts: 1 for the first send, plus one for each repeat by `retries=`. The [built-in connection retries](#built-in-connection-retries) are not counted.
* File objects in `files=` are read once, so every attempt sends the same content.
* With `stream=True`, only failures before the headers arrive are repeated, not errors while reading the body.
* Cancelling the task, pressing Ctrl+C, or closing the session during a pause ends the retries.

## Built-in connection retries

Regardless of `retries=`, tamamo repeats a request in the same situations as a browser:

* Stale pooled connection: If the server already closed a connection from the pool, the request is sent again on a new connection. This happens for any method when nothing was written to the old connection (the body is sent again), and for idempotent requests otherwise.
* HTTP/3 failure: With `http_version="3"`, if the HTTP/3 connection did not open or closed before the request was sent, the request goes through protocol racing again. For more information, see [HTTP/1.1, HTTP/2, and HTTP/3](protocols.md).
* Reset HTTP/3 request: With `http_version="3"`, a request whose HTTP/3 stream the server resets goes again over TCP alone if it is idempotent or the server refused it unprocessed (`H3_REQUEST_REJECTED`), as Chrome does, and once TCP has answered it, HTTP/3 is broken for the server. Chrome sends any method again then; tamamo does not, because the server may have processed it. For more information, see [Connection racing](protocols.md#connection-racing).
* Failed HTTP/2 PING: Under the Chromium and Firefox profiles, a request on a connection that was closed because the server did not answer a PING is sent again on a new connection if its response has not begun: up to 2 times under the Chromium profiles and up to 9 times under the Firefox profiles. For more information, see [Known limitations](limitations.md#requests-time-out-on-a-silently-dropped-connection).
* Refused HTTP/2 request: A request that the server refuses without processing it is sent again at once: on the same connection after a `REFUSED_STREAM` reset, and on a new connection after a `GOAWAY` without an error code, such as from a server that shuts down. This happens up to 2 times, and up to 9 times under the Firefox profiles, as in the browsers. These repeats and those after a failed PING count together. If the server refuses the request every time, it raises `ConnectError` with `stage="connect"`, which `retries=` repeats for every method. A `GOAWAY` with an error code, such as `ENHANCE_YOUR_CALM`, raises that `ConnectError` at once, as Chrome fails the request then; under the Firefox profiles it is a refusal like any other, and the request is sent again, as Firefox does. With `http_version="3"`, a request sent again after a `GOAWAY` or a failed PING goes through a race between HTTP/3 and TCP, as the browsers choose the protocol again, so it can go over HTTP/3.

The built-in retries repeat a request that may have reached the server only if it is idempotent: GET, HEAD, OPTIONS, TRACE, or a request with an `Idempotency-Key` header. This matches Go's `net/http`, so PUT and DELETE are not repeated by the built-in retries. The exceptions are a failed PING and a refused HTTP/2 request: Chrome and Firefox send every method again then, and so does tamamo.

## Exception hierarchy

Every exception is a subclass of `TLSClientError`. Where a class also inherits from a built-in exception, the built-in class is shown in parentheses.

* `TLSClientError` (`RuntimeError`): Base class of every library error
  * `SessionConfigurationError` (`ValueError`): Invalid session parameters, raised before any network access; also by a request, or a redirect hop, whose route conflicts with the session
  * `RequestError`: A specific request failed
    * `InvalidRequestError` (`ValueError`): The request was rejected before it was sent, or a redirect before that hop was sent
    * `ConnectError` (`ConnectionError`): The connection was not established
      * `ProxyError`
      * `TLSError`
      * `ProtocolError`
      * `ConnectTimeout` (also a `Timeout`)
    * `ConnectionClosed` (`ConnectionError`): The connection dropped after it was established
    * `Timeout` (`TimeoutError`)
      * `ConnectTimeout`
      * `ReadTimeout`
      * `WriteTimeout`
    * `RequestCancelled`: The request was cancelled
    * `ResponseTooLarge`: The body is larger than `max_content_size`
    * `TooManyRedirects`: More than 20 redirects
    * `StreamClosed`: The stream was already read or closed
    * `HTTPStatusError`: Raised by `Response.raise_for_status()`

## Error kinds

The `kind` attribute of a `RequestError` names the failure. Each kind maps to one class.

| Class | `kind` | Raised when |
| --- | --- | --- |
| `ConnectError` | `connect`, `dns` | The connection was refused, the host was not found, or the network is unreachable. Also a request that the server refused over HTTP/2 without processing it, with `REFUSED_STREAM` or `GOAWAY`, after the [built-in retries](#built-in-connection-retries). |
| `ProxyError` | `proxy` | The proxy is unreachable, the TLS handshake with an `https://` proxy failed, for example because its certificate failed the check or it wants a client certificate (`proxy_cert`), the TLS connection with it failed after the handshake in a way that another attempt would meet again, or the proxy refused the CONNECT request or SOCKS handshake, rejected the credentials, or asks for a scheme that `proxy_auth` does not answer. |
| `TLSError` | `tls` | The handshake failed, the server's certificate failed verification, the server rejected the ClientHello, or the server wants a client certificate (`cert`) that it did not get or does not accept. Also a TLS failure after the handshake that another attempt would meet again, such as a TLS 1.2 renegotiation that tamamo declines. When the server closes the connection before its alert is read, the request raises `ConnectionClosed` or `ConnectError` instead. |
| `ProtocolError` | `protocol` | The server picked a protocol the session does not allow: HTTP/1.1 with `http_version="2"`, `h2` with `keep_alpn`, or no h2c support. The request was not sent. Also a request that the server refused over HTTP/2 or HTTP/3 with `HTTP_1_1_REQUIRED` or `H3_VERSION_FALLBACK`: the message names `http_version='1.1'`, and its `stage` is `connect` when the server did not process the request. For more information, see [HTTP/1.1, HTTP/2, and HTTP/3](protocols.md#about-protocol-selection). |
| `ConnectionClosed` | `connection_closed` | The connection was closed or reset after it was established, its TLS broke after the handshake (a damaged record, or the server's `internal_error` alert, which usually comes from a loaded server but can also come from a server that fails the same way each time), or the server cut off the response. |
| `Timeout` | `timeout` | The `total` limit expired. |
| `ConnectTimeout` | `connect_timeout` | The `connect` limit expired. |
| `ReadTimeout` | `read_timeout` | The `read` limit expired. |
| `WriteTimeout` | `write_timeout` | The `write` limit expired. |
| `RequestCancelled` | `cancelled` | `close(grace=...)` closed the session while the request was in flight. A cancelled asyncio task gets `asyncio.CancelledError` instead. |
| `ResponseTooLarge` | `body_too_large` | The decompressed body is larger than `max_content_size`. |
| `TooManyRedirects` | `too_many_redirects` | The request was redirected more than 20 times in a row, the limit of the Fetch standard. |
| `InvalidRequestError` | `invalid_request`, `configuration` | The URL, method, or a header is invalid, or the native session cannot be built, for example for a JA3 string with an unsupported extension. For a redirect, the message starts with `redirect to URL: ...`. |
| `StreamClosed` | `stream_closed`, `stream_not_read` | You read a stream that is already closed, or read `r.content` of an async stream before `await r.aread()`. |
| `HTTPStatusError` | `http_status` | `r.raise_for_status()` found a status code outside 200-399. |

A `ConnectError` usually means that the request did not go out, or that it went out over HTTP/2 and the server said that it did not process it. The exception is a `TLSError` or `ProxyError` whose `stage` is `write`, `read`, or `body`: its TLS failed after the handshake, when the request may already be going out. For example, over TLS 1.3 a server or an `https://` proxy refuses a client certificate after the handshake, over TLS 1.2 a renegotiation that the server starts after it has read the request fails, and over HTTP/3 with 0-RTT the server's certificate can fail the check after the request has gone out. A `ProtocolError` of `write` or `read` went out too: the server asked for HTTP/1.1. One of `connect` that names `http_version='1.1'` may have gone out, but the server said that it did not process it. The `stage` tells you how far the request got.

## RequestError attributes

Every `RequestError` carries these attributes.

| Attribute | Type | Description |
| --- | --- | --- |
| `kind` | `str` | Machine-readable error kind. See [Error kinds](#error-kinds). |
| `stage` | `str` or `None` | Where the request failed: `connect`, `write`, `read`, `body`, or `request` (a problem with the request itself, such as an invalid URL or method, or too many redirects). |
| `method` | `str` or `None` | The request method. |
| `url` | `str` or `None` | The request URL, with the username and password removed. |
| `elapsed` | `float` or `None` | Seconds from the start of the request to the error. |
| `request_id` | `str` or `None` | Native request ID, the same as `Response.request_id`. |
| `attempts` | `int` | How many times the request was sent, counting automatic retries. |
| `retryable` | `bool` | `True` for timeouts and for the `connect`, `dns`, `proxy`, and `connection_closed` kinds, except a proxy that rejected the credentials, whose certificate failed the check, or that refused the TLS handshake. |
| `detail` | `str` | The error text without the request context. |
| `response` | `Response` or `None` | The response, only for `HTTPStatusError`. |
| `__cause__` | Exception | The original error text from the native library. |

Usernames, passwords, and `Basic`, `Bearer`, `NTLM`, and `Negotiate` tokens are removed from the error text, so you can write the message to a log.

## Configuration errors

`SessionConfigurationError` is a subclass of `ValueError`. The session constructor raises it, before any network access, for an unknown profile or OS, conflicting protocol settings, a malformed `ja3_string`, invalid TLS parameter values, an invalid proxy environment variable, a `verify` file that cannot be read, or a `cert` or `proxy_cert` file that cannot be used. A request raises it when its route conflicts with the session, for example an `https://` request of an `http_version="3"` session through an HTTP proxy from `HTTPS_PROXY`, and so does a redirect to such a URL, with the message `redirect to URL: ...`. The message names the parameter and suggests a fix:

* Unknown profile: `unknown client_identifier 'chrome_999'; did you mean: chrome_109, chrome_160, chrome_152`
* Conflicting protocol settings: `force_http1=True conflicts with http_version='2'`
* Option that needs a custom JA3: `grease requires ja3_string`

If the native library is not found, the first request raises `TLSClientError` with the path where tamamo looked for it. For more information, see [Installing tamamo](installation.md).

## Further reading

* [Sessions](sessions.md)
* [Making requests](requests.md)
* [Using proxies](proxies.md)
* [Diagnostics and fingerprint checks](diagnostics.md)
