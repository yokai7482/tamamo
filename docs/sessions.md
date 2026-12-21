# Sessions

Use a session to send a series of requests with one browser identity, shared connections, and a shared cookie jar. This page explains how to create, configure, and close `Session` and `AsyncSession` objects.

## About sessions

A session combines a client profile (TLS, HTTP/2, HTTP/3, and default headers), a connection pool, a cookie jar, and a set of default parameters. Requests in one session reuse connections and cookies, like tabs of one browser.

tamamo has two session classes. They are facades over the same engine, so parameters, headers, cookies, and transport behavior are the same.

| Task | `Session` | `AsyncSession` |
|---|---|---|
| Send a request | `r = s.get(url)` | `r = await s.get(url)` |
| Use as a context manager | `with Session() as s:` | `async with AsyncSession() as s:` |
| Run requests concurrently | Threads (`concurrent.futures`) | `asyncio.gather`, `TaskGroup` |
| Where the request runs | In the calling thread | In the native library, no thread waits for it |
| Close | `s.close(grace=5.0)` | `await s.close(grace=5.0)` |
| Open new connections | `s.reset_connection()` | `await s.reset_connection()` |

In asyncio code, use only `AsyncSession`. A `Session` blocks the event loop for the whole request.

`Session` is thread-safe. You can use one session from several threads, and the requests run in parallel over a shared connection pool.

## Reuse a session

Create one session for a series of requests to the same site. The session keeps the connections, cookies, and headers between requests.

```python
from tamamo import Session

with Session(client_identifier="chrome_152", timeout=20) as s:
    s.get("https://example.com/login")
    r = s.post(
        "https://example.com/login",
        data={"user": "USERNAME", "password": "PASSWORD"},
    )
    # The login cookie is already in the session
    r = s.get("https://example.com/account")
```

Replace `USERNAME` and `PASSWORD` with your credentials for the site.

Both session classes have the methods `request(method, url, **kwargs)`, `get`, `head`, `post`, `put`, `patch`, `delete`, and `options`. For the parameters of a single request, see [Making requests](requests.md).

## Send requests concurrently with asyncio

Use `AsyncSession` with the same parameters and methods, and `await` every request.

```python
import asyncio
from tamamo import AsyncSession

async def main():
    async with AsyncSession(timeout=20) as s:
        pages = await asyncio.gather(*(
            s.get(f"https://httpbin.org/get?page={i}")
            for i in range(10)
        ))
        print([r.status_code for r in pages])

asyncio.run(main())
```

## Send a single request without a session

For a single request, call a module-level function. It accepts both session parameters and request parameters.

```python
import tamamo

r = tamamo.get(
    "https://httpbin.org/get",
    client_identifier="firefox_148",
    timeout=10,
)
r = tamamo.post("https://httpbin.org/post", json={"a": 1})

async def main():
    r = await tamamo.aget("https://httpbin.org/get")
```

The sync functions are `request`, `get`, `head`, `post`, `put`, `patch`, `delete`, and `options`. The async functions are `arequest`, `aget`, `ahead`, `apost`, `aput`, `apatch`, `adelete`, and `aoptions`.

Each call creates a session and closes it after the response. With `stream=True`, the session is closed together with the response.

For a series of requests to one site, one-shot functions are slower and easier to detect. Every call opens a new connection with a full TLS handshake, and cookies are not kept.

## Change headers and cookies on a live session

The transport of a session is fixed when you create it: the profile, protocol, proxy, TLS parameters, default timeout, and every other constructor parameter except `headers` and `cookies`. Assigning such an attribute raises `AttributeError` instead of being silently ignored.

```python
from tamamo import Session

s = Session()
s.proxy = "socks5://127.0.0.1:1080"
# AttributeError: 'proxy' is fixed for the lifetime of a session
```

The settings of `requests.Session` that tamamo does not have raise `AttributeError` too, instead of being stored without effect: `proxies` (pass `proxy=` instead), `auth` (set the `Authorization` header), `params` and `stream` (pass them to each request), `hooks`, and `max_redirects`, and so do the names of curl_cffi and httpx: `impersonate` (choose `client_identifier=`), `ja3` (pass `ja3_string=`), `http2` (choose `http_version=`), and `follow_redirects` (pass `allow_redirects=` to a request). A subclass of `Session` can use these names for its own attributes.

You can change the session headers and the contents of the cookie jar at any time:

* `s.headers`: Change it with `s.headers.update(...)`, `s.headers["X"] = ...`, or `del s.headers["X"]`, or replace the whole set with `s.headers = {...}`.
* `s.cookies`: Change the contents of the `CookieJar`. For more information, see [Cookies](cookies.md).

```python
from tamamo import Session

with Session() as s:
    s.headers["Referer"] = "https://example.com/"
    s.cookies.set("consent", "yes", domain="example.com")
```

For a different configuration, create a new session. To move the identity (profile, headers, and TLS parameters) into a session with a different proxy, use `Session.from_profile(s.export_profile(), proxy=...)`. For more information, see [Diagnostics and fingerprint checks](diagnostics.md).

A single request accepts `proxy=`, `timeout=`, `headers=`, `cookies=`, `header_order=`, `allow_redirects=`, `stream=`, `max_content_size=`, `host_override=`, and `retries=`. A request with `proxy=` goes through a separate native client with its own connection pool. That proxy carries all the redirects of the request, and `no_proxy` does not apply to it. The profile, headers, and cookies still come from the session.

## Close a session

A `with` or `async with` block closes the session automatically. To close a session explicitly, call `close()`.

```python
from tamamo import AsyncSession, Session

s = Session()
s.close()

async def main():
    a = AsyncSession()
    await a.close()
```

`close(grace=5.0)` gives requests that are still running in other threads or tasks `grace` seconds to finish, and then cancels them with `RequestCancelled`. With `grace=None`, `close()` waits until they finish.

Closing a session also closes its open streaming responses and releases its connections. After that, every request raises `SessionConfigurationError("session is closed")`. Calling `close()` again does nothing.

A session that you do not close releases its connections when the garbage collector collects it. You cannot predict when that happens, so close sessions explicitly.

## Open new connections

To make the next request open a new connection with a new handshake, call `reset_connection()`. The cookies and headers stay in the session.

```python
from tamamo import Session

with Session() as s:
    s.get("https://httpbin.org/get")
    s.reset_connection()
    s.get("https://httpbin.org/get")   # new connection
```

In an `AsyncSession`, use `await a.reset_connection()`. This is useful after a network change, or when a connection stops responding without a reset (RST). For more information, see [Known limitations](limitations.md).

`reset_connection()` also forgets the session tickets, so the next handshake is a full one.

A failed request does not reset the session. As in a browser, only the connection that failed is closed, and the session keeps its other connections, its tickets, and the servers where HTTP/3 does not work. With `http_version="3"` or `"auto"`, the next request to that host races the protocols again (see [Connection racing](protocols.md#connection-racing)).

## Resume TLS sessions

A browser that has connected to a server before keeps the session ticket the server sent and resumes the TLS session on the next connection: the ClientHello carries the ticket in the `pre_shared_key` extension, and the handshake is shorter. A session does the same when its profile's client does. Chrome, Edge, Brave, Opera, Firefox, and the Android profiles resume, except `okhttp4_android_8`: okhttp on Android 8.0 never offered a session. Safari, Chrome on iOS, and apps on CFNetwork never offer a session, and neither do Tor Browser and Python `requests` (`cloudscraper`), so their profiles always do a full handshake. To change this, set `tls_resumption`:

```python
from tamamo import Session

s = Session(client_identifier="chrome_160", tls_resumption=False)      # a full handshake every time
s = Session(client_identifier="safari_ios_27_2", tls_resumption=True)  # resume, although Safari does not
```

`Response.fingerprint["tls_resumed"]` is `True` when the response came over a connection that resumed a session. A session reuses its open connections, so only a new connection to a server resumes. A resumed ClientHello is the one the browser sends, checked against captures of Chrome 160 and Firefox 162:

* `pre_shared_key` is the last extension. In Chrome profiles it follows the trailing GREASE extension, and `session_ticket` stays in the hello, empty. Firefox profiles leave `session_ticket` out, and their GREASE ECH extension grows with the ticket, as in Firefox. The okhttp profiles of modern Android drop the padding.
* A TLS 1.3 ticket is used once, and tickets are kept separately for each host and port. Chrome profiles use the newest ticket and keep reusing a TLS 1.2 ticket. Firefox profiles use the oldest ticket first and use a TLS 1.2 ticket once too.
* Tickets live as long as the session. `reset_connection()` and a new session start without them.

HTTP/3 connections resume too, with the hello the browser sends when it resumes a QUIC session. Chrome, Edge, Brave, Opera, and Firefox profiles also send early data (0-RTT), as Chrome 160 and Firefox 162 do:

* `GET`, `HEAD`, `OPTIONS`, and `TRACE` requests go out as 0-RTT data, before the handshake completes. Requests with other methods wait for the handshake.
* If the server rejects the early data, the connection sends the requests again after the handshake, on the same connection, as the browsers do.
* `r.connection_info["tls_early_data"]` is `True` when the server accepted the 0-RTT data.

Safari, Chrome on iOS, and URLSession were not recorded resuming over QUIC. With `tls_resumption=True`, these profiles resume HTTP/3 connections without early data. Over TCP, no profile sends early data. For more information, see [Known limitations](limitations.md#some-details-of-session-resumption-are-not-emulated).

## Trust a private CA

By default, the server's certificate must chain to a root that the system trusts. For a server with a certificate from a private CA, such as a test server or a corporate service, pass the path of a PEM file with the CA certificates as `verify=`. The certificate is then checked against the CAs in the file instead of the system roots, over HTTP/1.1, HTTP/2, and HTTP/3:

```python
from tamamo import Session

with Session(verify="corp-ca.pem") as s:
    s.get("https://intranet.example/")
```

The CAs of the file apply to an `https://` proxy too, unless you pass `proxy_verify=`. For more information, see [Verify the certificate of an HTTPS proxy](proxies.md#verify-the-certificate-of-an-https-proxy).

tamamo reads the file once, when you create the session, so changing or removing it later does not affect the session. A file that cannot be read or holds no certificate raises `SessionConfigurationError`, for example `verify: 'ca.pem' holds no PEM certificate`. A directory of CA certificates, which requests accepts, raises `SessionConfigurationError`: give a single PEM file. `verify` takes `True`, `False`, or a path: other values, such as `None`, raise `SessionConfigurationError`.

## Authenticate with a client certificate

Some servers ask the client for a certificate during the TLS handshake (mutual TLS), such as an API that identifies clients by certificate or a corporate service. Pass the client certificate and its private key as `cert=`, as in requests: either the path of one PEM file with both, or a `(certificate file, key file)` pair:

```python
from tamamo import Session

with Session(cert="client.pem") as s:
    s.get("https://api.example/")

with Session(cert=("client.crt", "client.key")) as s:
    s.get("https://api.example/")
```

The certificate goes to every server that asks for one, the hosts of redirects included, as in requests, over HTTP/1.1, HTTP/2, and HTTP/3, and to a TLS 1.2 server that asks for it by a renegotiation after it has read the request, over HTTP/1.1 (see [Known limitations](limitations.md#tls-12-renegotiates-once-per-connection)). A server that does not ask gets nothing, so the TLS handshake and the fingerprint do not change. A server can name the CAs that it accepts. The certificate is sent even when none of them issued it, and the server decides, as with requests and with curl built with OpenSSL. A server that asks for a certificate but does not require one can then refuse the connection or answer with a 400 instead of serving you anonymously, as Apache does with `SSLVerifyClient optional` and nginx with `ssl_verify_client optional`. Browsers offer only the certificates of the CAs that the server names, or all of them when it names none. The key can be RSA, ECDSA, or Ed25519, in PKCS #8, PKCS #1, or SEC 1 form. The file can also hold intermediate CA certificates, which are sent with the client certificate. The client certificate goes first, then its issuer and so on, even when the file lists the CAs before it.

The key must not be encrypted. To remove the password, run `openssl pkey -in client.key -out client-plain.key`. A PKCS #12 file (`.p12` or `.pfx`) must be converted to PEM first, for example with `openssl pkcs12 -in client.p12 -out client.pem -noenc`. Before OpenSSL 3, the option is `-nodes`. For an old file that OpenSSL 3 cannot read, add `-legacy`.

tamamo reads the files once, when you create the session, so changing or removing them later does not affect the session. A file that cannot be used raises `SessionConfigurationError` with the reason, for example `cert: 'client.key' holds a private key that does not match the certificate` or `cert: 'client.key' holds an encrypted private key; give the key without a password`. A server that requires a certificate and gets none, or rejects it, ends the connection. The request raises `TLSError` with the server's alert, or `ConnectionClosed` or `ConnectError` when the connection closes before tamamo reads the alert. Over TLS 1.3, the alert comes after the handshake, when the request may be going out, so the error's `stage` can be `write` or `read`. Some servers, such as nginx, answer with a `400` response instead. A server that asks for a certificate only after a TLS 1.3 handshake gets none. For more information, see [Limitations](limitations.md#a-certificate-asked-for-after-the-handshake-is-not-sent).

`cert` is not sent to a proxy. For an `https://` proxy that asks for a certificate, pass `proxy_cert=`. For more information, see [Present a client certificate to an HTTPS proxy](proxies.md#present-a-client-certificate-to-an-https-proxy).

## Change the size of the AsyncSession thread pool

Requests and reads of a streamed body don't use a thread pool: they run in the native library, and one thread per process hands their results to the event loop. A shared pool of 64 threads runs the work that would block the event loop: reading files for `files=` or a file object in `data=`, closing the streams and the responses of cancelled requests, and WebSocket calls. The rest of a request is prepared on the event loop, so a large `json=` body is encoded there. To change the pool size, call `configure_executor()` before the pool runs its first work.

```python
from tamamo import AsyncSession

AsyncSession.configure_executor(256)
```

After the pool has run work, `configure_executor()` raises `SessionConfigurationError`. Optionally, call `await tamamo.close_runtime()` when the program exits to stop the pool.

## Cancel a request

Cancelling an asyncio task, or pressing Ctrl+C in the main thread during a sync request, stops the native request at any stage. For more information about cancellation, timeouts, and retries, see [Timeouts, retries, and errors](timeouts-and-errors.md).

## Handle configuration errors

The constructor validates every parameter before any network activity. These problems raise `SessionConfigurationError`, a subclass of `ValueError`, with an explanation:

* An unknown profile or OS
* Conflicting protocol settings, such as `force_http1=True` with `http_version="2"`
* Custom TLS fingerprint parameters without `ja3_string`, or a malformed `ja3_string`
* An invalid proxy environment variable, such as `HTTPS_PROXY` or `NO_PROXY`; `proxy=` or `trust_env=False` skips the environment
* A `verify` or `proxy_verify` file that cannot be read or holds no PEM certificate
* A `cert` or `proxy_cert` file that cannot be read, holds no PEM certificate or key, holds an encrypted key, or holds a key that does not match the certificate
* Invalid values

An unknown keyword argument raises `TypeError`, as with any Python function, before any network activity. The message names a close match for a typo, tells a request option passed to the constructor from a session option passed to a request, and names the tamamo way for a `requests` argument such as `proxies` or `auth`:

```python
from tamamo import Session

with Session() as s:
    s.get("https://example.com/", verify=False)
# TypeError: Session.request() got an unexpected keyword argument 'verify': verify is a session option,
# fixed for the lifetime of a session: pass it to Session()
```

A request raises `SessionConfigurationError` too when its route conflicts with the session: for example, with `http_version="3"`, when an `https://` request goes through an HTTP proxy, from the session's `proxy=`, `HTTPS_PROXY` or `ALL_PROXY`, or the request's own `proxy=`. A redirect to such a URL raises it before that hop is sent. For a proxy from the environment, the message names the variable.

```python
from tamamo import Session, SessionConfigurationError

try:
    Session(client_identifier="chrome_999")
except SessionConfigurationError as e:
    print(e)
# unknown client_identifier 'chrome_999'; did you mean: chrome_109, chrome_160, chrome_152
```

## Constructor parameters

`Session` and `AsyncSession` take the same parameters. All parameters are keyword-only. The defaults make the session look like a current Chrome on Windows. For type checkers and editors, the `SessionOptions` typed dictionary describes them, and `RequestOptions` describes the [request parameters](requests.md#request-parameters).

### Profile and header parameters

These parameters choose the client to impersonate and the headers it sends.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `client_identifier` | `str` | `"chrome_160"` | Client profile: TLS ClientHello, HTTP/2, HTTP/3, and default headers. For the list, see [Browser and app profiles](profiles.md). |
| `client_os` | `str` | From the profile | `"windows"`, `"macos"`, `"android"`, or `"ios"`. Changes only the default headers (`User-Agent` and client hints), not TLS. |
| `header_style` | `str` | From the profile | `"okhttp"`: The okhttp 4.x HTTP layer, the default for `okhttp4_*` and Conscrypt profiles. `"urlconnection"`: The HTTP layer of Android's `HttpURLConnection`, the default for `urlconnection_android_*`. `"raw"`: Headers exactly as you pass them. |
| `headers` | `dict` or list of pairs | `None` | Session headers, merged into the profile's default headers with `update()`. To replace the whole set, assign `s.headers = {...}` after you create the session. |
| `header_order` | `list[str]` | `None` | Header order on the wire. By default, the insertion order of `s.headers`, except for profiles with an order of their own: Firefox, Tor Browser, Safari 16 and 17 on iOS, Safari 18 and later, Chrome on iOS, and URLSession. For more information, see [Making requests](requests.md#header-order). |
| `cookies` | `dict`, `list[dict]`, `CookieJar`, or `http.cookiejar.CookieJar` | `None` | Initial cookies: a `dict`, a list of dicts (a browser export), a jar of `requests`, `httpx`, or `curl_cffi`, or anything else `CookieJar` accepts. A `CookieJar` is used as is, so the session shares it. |
| `random_tls_extension_order` | `bool` | `True` | Shuffle the ClientHello extensions for each connection, like Chromium. Has no effect on non-Chromium profiles. Applies to `ja3_string` sessions too. |

### Protocol parameters

These parameters control which HTTP versions the session uses. For more information, see [HTTP/1.1, HTTP/2, and HTTP/3](protocols.md).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `http_version` | `str`, `int`, or `None` | `"auto"` | `"auto"`, `"1.1"`, `"2"`, or `"3"`. Also accepts `1`, `2`, `3`, `"1"`, `"h1"`, `"h2"`, `"h3"`, and `"quic"`. `None` means `"auto"`. `"1.1"` offers only `http/1.1` in the ClientHello, which changes the JA4, unless `keep_alpn=True`. |
| `force_http1` | `bool` | `False` | Same as `http_version="1.1"`. |
| `keep_alpn` | `bool` | `False` | With `http_version="1.1"`, keep the profile's Application-Layer Protocol Negotiation (ALPN) list (`h2,http/1.1`) in the ClientHello. If the server picks `h2`, the request raises `ProtocolError` before any HTTP data is sent. Many servers do, for example `www.google.com`. |
| `disable_http3` | `bool` | `False` | Remove `h3` from the ALPN and ALPS lists of the TCP ClientHello when the profile has it. Cannot be combined with `http_version="3"`. |
| `tls_resumption` | `bool` or `None` | `None` | Resume TLS sessions on repeat connections, like the client of the profile. `None` uses the profile's default: on for Chrome, Edge, Brave, Opera, Firefox, and Android profiles, off for Safari, Chrome on iOS, CFNetwork, Tor, and the other profiles. See [Resume TLS sessions](#resume-tls-sessions). |
| `disable_session_tickets` | `bool` | `False` | Same as `tls_resumption=False`. Cannot be combined with `tls_resumption=True`. |

### Network parameters

These parameters control proxies, timeouts, certificates, and limits.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `proxy` | `str` or `None` | `None` | Proxy URL: `http://`, `https://`, `socks5://`, `socks5h://`, `socks4://`, or `socks4a://`, optionally with `user:pass@`. `None` uses the proxy from the environment, `""` connects directly. See [Using proxies](proxies.md). |
| `proxy_auth` | `str` | `"basic"` | Authentication with an HTTP or HTTPS proxy: `"basic"`, `"digest"`, `"ntlm"`, `"negotiate"`, or `"auto"`. See [Authenticate with Digest, NTLM, or Negotiate](proxies.md#authenticate-with-digest-ntlm-or-negotiate). |
| `proxy_verify` | `bool`, `str`, path, or `None` | `None` | Check of an HTTPS proxy's certificate: `True`, `False`, or a PEM file of CA certificates. `None` follows `verify`. |
| `proxy_cert` | `str`, path, pair, or `None` | `None` | Client certificate for an HTTPS proxy that asks for one, as for `cert`. See [Present a client certificate to an HTTPS proxy](proxies.md#present-a-client-certificate-to-an-https-proxy). |
| `trust_env` | `bool` | `True` | Use the proxy from `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY` when `proxy` is not given. Lowercase names are read too. The variables are read when the session is created, and an invalid value raises `SessionConfigurationError`. |
| `no_proxy` | `str`, list, or `None` | `None` | Hosts that bypass the session's proxy, from `proxy` or the environment, such as `"localhost,10.0.0.0/8"`. Replaces `NO_PROXY`. A request's own `proxy=` ignores it. |
| `udp_proxy` | `str` or `None` | `None` | A separate proxy for QUIC: `socks5://` or `socks5h://`. Cannot be combined with `keep_alpn`. |
| `timeout` | `float`, `tuple` or list of two, `TimeoutConfig`, or `None` | `30` | A number limits the whole exchange. A `(connect, read)` tuple or a `TimeoutConfig` sets limits per stage. `None` sets no limits. |
| `verify` | `bool`, `str`, or path | `True` | Verify the server certificate: `True`, `False`, or a PEM file of CA certificates to trust instead of the system roots. See [Trust a private CA](#trust-a-private-ca). |
| `cert` | `str`, path, pair, or `None` | `None` | Client certificate for the servers that ask for one: a PEM file with the certificate and its unencrypted key, or a `(certificate file, key file)` pair. See [Authenticate with a client certificate](#authenticate-with-a-client-certificate). |
| `server_name_overwrite` | `str` | `None` | Name to send in the Server Name Indication (SNI) instead of the host from the URL. The certificate is verified for this name. |
| `local_address` | `str` | `None` | Local address for outgoing TCP connections, `"IP:port"`. Port `0` means any port. QUIC is not bound. |
| `resolve` | `dict` | `None` | Addresses of host names, `{"host": "IP"}` or `{"host": ["IP", ...]}`, used instead of DNS. See [Resolve host names yourself](proxies.md#resolve-host-names-yourself). |
| `dns` | `str` | `None` | DNS server for the names not in `resolve`: a DNS over HTTPS URL (`"https://1.1.1.1/dns-query"`) or a DNS server address (`"8.8.8.8"`, `"IP:port"`). |
| `tcp_syn` | `str` | `None` | The OS whose TCP SYN the session's connections send: `"profile"` (the OS that the profile claims), `"windows"`, `"macos"`, `"ios"`, `"linux"`, or `"android"`. Windows only, with the WinDivert driver and administrator rights, and not through a proxy. See [Send the TCP SYN of another OS](tcp-syn.md). |
| `max_content_size` | `int` | `None` | Maximum size of the decompressed response body in bytes. A larger body raises `ResponseTooLarge`. |
| `retries` | `int` or `Retry` | `0` | Automatic retries of failed requests. |

### Custom TLS fingerprint parameters

These parameters work only together with `ja3_string`, and `ja3_string` cannot be combined with `client_identifier`: `ja3_string`, `supported_signature_algorithms`, `supported_versions`, `key_share_curves`, `key_share_data`, `alpn_protocols`, `alps_protocols`, `cert_compression_algos`, `trust_anchors_payload`, `tls_extension_order`, `ech_config_list`, `grease`, `psk_mode`, `h2_settings`, `h2_settings_order`, `connection_flow`, `pseudo_header_order`, `priority_frames`, and `header_priority`.

Without `ja3_string`, these parameters raise `SessionConfigurationError`. `fill_custom_with_chrome_defaults` (default `True`) applies only to `ja3_string` sessions. For details, see [Custom TLS fingerprints](custom-tls.md).

## Session attributes

`Session` and `AsyncSession` have the same read-only attributes, except `headers`, which you can assign.

| Attribute | Type | Description |
|---|---|---|
| `client_identifier` | `str` | The profile. `""` for a `ja3_string` session. |
| `client_os` | `str` | The OS of the default headers. |
| `header_style` | `str` | `"okhttp"`, `"urlconnection"`, or `"raw"`. |
| `headers` | `Headers` | Session headers, a case-insensitive `dict`. |
| `cookies` | `CookieJar` | The session cookie jar. |

## Session methods

In `AsyncSession`, every method in this table except `export_profile()` and the class methods is a coroutine, so call it with `await`.

| Method | Description |
|---|---|
| `request(method, url, **kwargs)` | Send a request with any method. |
| `get`, `head`, `post`, `put`, `patch`, `delete`, `options` | Send a request with this method: `get(url, **kwargs)`. |
| `close(grace=5.0)` | Close the session. Running requests get `grace` seconds, then they are cancelled. `None` waits for them. |
| `reset_connection()` | Close the session's connections. The next request opens a new one. |
| `export_profile(*, include_fingerprint=True, include_secrets=False)` | A JSON-safe snapshot of the session's TLS and HTTP identity. |
| `from_profile(profile, **overrides)` | Class method. A new session from the output of `export_profile()`. `overrides` go to the constructor. |
| `configure_executor(workers=64)` | `AsyncSession` class method. Set the size of the shared thread pool that reads files and runs WebSocket calls. |

## Further reading

* [Working with responses](responses.md)
* [Examples](../examples/README.md)
