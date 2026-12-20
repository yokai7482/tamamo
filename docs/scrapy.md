# Using tamamo with Scrapy

`tamamo.adapters.scrapy.TamamoDownloadHandler` is a Scrapy download handler. With it, a spider's `http://` and `https://` requests go out through a `tamamo.AsyncSession`, with the TLS, HTTP/2, HTTP/3, and header fingerprint of a browser profile. Scrapy's middlewares keep their jobs: redirects, cookies, retries, decompression, proxies from the environment, and download timeouts work as in any Scrapy project.

The handler supports Scrapy 2.11 and later. On Scrapy 2.14 and later it uses the coroutine download handler API (`async def download_request(request)`), and on older versions the Deferred API (`download_request(request, spider)`).

## Setup

Install the extra, which pulls in Scrapy:

```bash
pip install "tamamo[scrapy]"
```

Then set the handler for both schemes in `settings.py`:

```python
TWISTED_REACTOR = "twisted.internet.asyncioreactor.AsyncioSelectorReactor"
DOWNLOAD_HANDLERS = {
    "http": "tamamo.adapters.scrapy.TamamoDownloadHandler",
    "https": "tamamo.adapters.scrapy.TamamoDownloadHandler",
}
TAMAMO_PROFILE = "chrome_160"
TAMAMO_SESSION_OPTIONS = {"http_version": "2", "client_os": "windows"}
```

The handler runs on asyncio, so it needs the asyncio reactor, which is the default `TWISTED_REACTOR` in current Scrapy versions. With another reactor, the handler logs `TamamoDownloadHandler needs TWISTED_REACTOR = 'twisted.internet.asyncioreactor.AsyncioSelectorReactor'` when the crawler starts and raises `NotConfigured`. Scrapy then fails every request for the scheme with `NotSupported` and the same message.

| Setting | Default | Description |
|---|---|---|
| `TAMAMO_PROFILE` | tamamo's default profile | The profile name, passed to the session as `client_identifier`. See [Profiles](profiles.md). |
| `TAMAMO_SESSION_OPTIONS` | `{}` | Other `Session` options, such as `client_os`, `http_version`, `verify`, `resolve`, `dns`, or `proxy`. See [Sessions](sessions.md). `cookies` is not allowed, because `CookiesMiddleware` owns cookies. |

The handler creates its session when the crawler starts, so Scrapy logs a wrong option, such as an unknown profile, at once, and then fails every request for the scheme with `NotSupported`. The handler closes the session when the crawler stops.

## What Scrapy owns and what tamamo owns

tamamo sends one request and returns one response. Everything around it stays in Scrapy:

* **Redirects.** Every request is sent with `allow_redirects=False`. A `3xx` reaches `RedirectMiddleware`, which follows it as a new request.
* **Cookies.** The session's cookie jar is disabled: it stores nothing, so a request carries only the `Cookie` header that `CookiesMiddleware` built, and every `Set-Cookie` header reaches the middleware.
* **Retries.** tamamo's `retries` stay at `0`. Network errors are raised as the exceptions that `RetryMiddleware` retries. See [Errors and retries](#errors-and-retries). Do not set `retries` in `TAMAMO_SESSION_OPTIONS`: each Scrapy retry would then send several requests.
* **Decompression.** tamamo sends the profile's `Accept-Encoding` and decodes `gzip`, `br`, `deflate`, and `zstd` bodies itself. The handler removes the decoded coding from `Content-Encoding` and sets `Content-Length` to the size of the decoded body, so `HttpCompressionMiddleware` does not decode the body a second time. A body with another coding keeps its `Content-Encoding` and reaches the middleware as it came.
* **Proxies.** `HttpProxyMiddleware` reads the proxy environment variables and sets `request.meta["proxy"]`. tamamo does not read the environment again: without `meta["proxy"]`, a request goes directly, unless `TAMAMO_SESSION_OPTIONS` sets `proxy`.

tamamo owns the connection: the profile's TLS handshake, the HTTP/2 or HTTP/3 settings, the header order, connection reuse, and certificate verification.

## Request headers

Scrapy adds headers of its own to every request: `Accept` and `Accept-Language` from `DEFAULT_REQUEST_HEADERS`, the `User-Agent` `Scrapy/VERSION (+https://scrapy.org)` from `UserAgentMiddleware`, and the `Accept-Encoding` of `HttpCompressionMiddleware`. With them, every request would have Scrapy's headers in the middle of a browser's fingerprint.

So the handler drops a request header when its value is exactly Scrapy's built-in default, as `scrapy.settings.default_settings` and `HttpCompressionMiddleware` define it. The profile's own `User-Agent`, `Accept`, `Accept-Language`, and `Accept-Encoding` then go out, in the profile's order.

Every other header goes out as the spider or a middleware set it:

* A header with another value, for example `headers={"Accept-Language": "de-DE"}` on a request, or a project's own `USER_AGENT` or `DEFAULT_REQUEST_HEADERS`, replaces the profile's header in its place. A header that the profile does not have goes after the profile's headers. For more information, see [Making requests](requests.md).
* A header set to `None`, for example `headers={"Accept-Language": None}`, is not sent at all, not even the profile's.
* Several values of one header are joined with `, `, and those of `Cookie` with `; `.
* `Content-Length` is dropped, because tamamo computes it from the body. An empty `POST` is sent with `Content-Length: 0`, as by Scrapy's own handler.
* `Proxy-Authorization` is never sent to the server. See [Request meta keys](#request-meta-keys).

## Request meta keys

| Meta key or setting | Effect |
|---|---|
| `proxy` | The proxy for the request. The `Basic` credentials that `HttpProxyMiddleware` puts into `Proxy-Authorization` go into the proxy URL, decoded with `HTTPPROXY_AUTH_ENCODING`. An empty value sends the request directly. See [Using proxies](proxies.md). |
| `download_timeout`, `DOWNLOAD_TIMEOUT` | The total timeout of the request, from the start of the connection to the end of the body. `DownloadTimeoutMiddleware` sets the key on every request, so a `timeout` in `TAMAMO_SESSION_OPTIONS` applies only when the key is `0`. With `0` and no `timeout` there, tamamo's default applies: 30 seconds for the whole request. See [Timeouts, retries, and errors](timeouts-and-errors.md). |
| `download_maxsize`, `DOWNLOAD_MAXSIZE` | tamamo's `max_content_size`: a larger body cancels the download with a warning, as in Scrapy, and is not retried. `0` means no limit. tamamo counts the decoded body, while Scrapy counts the compressed bytes in its handler and the decoded bytes in `HttpCompressionMiddleware`. |
| `download_warnsize`, `DOWNLOAD_WARNSIZE` | A body of this size or larger is logged as a warning when the download ends. |
| `bindaddress`, `DOWNLOAD_BIND_ADDRESS` | tamamo's `local_address`: a host, or a `(host, port)` pair. Each other address in `bindaddress` gets a session of its own, with its own connection pool. |

The spider attributes `download_maxsize` and `download_warnsize` apply too, as in Scrapy. The handler sets `request.meta["download_latency"]` to the time of the whole download, body included.

## Responses

The handler builds the response class that `scrapy.responsetypes` picks from the headers, URL, and body, so an HTML page becomes an `HtmlResponse`. The response has:

* `url`: the request URL, because the handler does not follow redirects.
* `status`, `headers`, and the decoded `body`.
* `protocol`: `HTTP/1.1`, `h2`, or `h3`.
* `ip_address`: the address that tamamo connected to. Through a proxy, this is the address of the proxy.
* `flags`: empty, and `certificate`: `None`.

## Errors and retries

The handler raises the exceptions that Scrapy's own handlers raise, so `RetryMiddleware` and errbacks see what they expect. Newer Scrapy versions have their own download exceptions in `scrapy.exceptions`. Older versions get the Twisted exceptions in the last column. The tamamo exception is the `__cause__` of the raised one.

| tamamo exception | Scrapy exception | Before Scrapy's own exceptions | Retried |
|---|---|---|---|
| `ConnectTimeout` | `DownloadTimeoutError` | `twisted.internet.error.TCPTimedOutError` | Yes |
| Other `Timeout` | `DownloadTimeoutError` | `twisted.internet.error.TimeoutError` | Yes |
| `ConnectError` with `kind="dns"` | `CannotResolveHostError` | `twisted.internet.error.DNSLookupError` | Yes |
| `ConnectError` with `kind="connect"`, `ProxyError` | `DownloadConnectionRefusedError` | `twisted.internet.error.ConnectionRefusedError` | Yes |
| `ResponseTooLarge` | `DownloadCancelledError` | `twisted.internet.defer.CancelledError` | No |
| `RequestCancelled` | `DownloadCancelledError` | `twisted.internet.defer.CancelledError` | No |
| `InvalidRequestError`, `SessionConfigurationError` | Raised as they are | Raised as they are | No |
| Other errors, such as `TLSError`, `ProtocolError`, and `ConnectionClosed` | `DownloadFailedError` | `twisted.internet.error.ConnectionLost` | Yes |

The message of a timeout is Scrapy's: `Getting URL took longer than N seconds.` Other messages are tamamo's, which name the method and the URL. For tamamo's exceptions, see [Timeouts, retries, and errors](timeouts-and-errors.md).

## Limitations

* The whole body is read before Scrapy sees the response. The `headers_received` and `bytes_received` signals are not sent, so `StopDownload` from their handlers has no effect, and the `body_file` meta key is not supported.
* A body that ends before its `Content-Length` fails the download with `DownloadFailedError`. `DOWNLOAD_FAIL_ON_DATALOSS` is not read, and there is no partial response with the `dataloss` flag.
* Scrapy's TLS settings, such as `DOWNLOAD_VERIFY_CERTIFICATES`, `DOWNLOADER_CLIENT_TLS_METHOD`, and `DOWNLOADER_CLIENTCONTEXTFACTORY`, are not read. The TLS handshake is the profile's. tamamo verifies certificates by default, while Scrapy's own handler does not; to turn verification off, set `"verify": False` in `TAMAMO_SESSION_OPTIONS`.
* A header that the spider sets to exactly Scrapy's default value cannot be told from the default, so it is dropped too.
* Header values are sent as UTF-8 text. A request with a header value that is not valid UTF-8 fails with `ValueError`; Scrapy's own handler sends the bytes as they are. A `Basic` `Proxy-Authorization` that is not valid base64 fails the same way.
* Only `Basic` credentials in `Proxy-Authorization` reach the proxy. Another scheme in that header is dropped; give such credentials to tamamo with `proxy` and `proxy_auth` in `TAMAMO_SESSION_OPTIONS`.
* HTTP/3 connections are not bound to `bindaddress` or `DOWNLOAD_BIND_ADDRESS`. See [Limitations](limitations.md).
