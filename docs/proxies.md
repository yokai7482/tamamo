# Using proxies

You can send a session's requests, or a single request, through an HTTP, HTTPS, SOCKS4, or SOCKS5 proxy. Through SOCKS5, HTTP/3 traffic goes through the proxy too.

## About proxies in tamamo

You give a proxy as a URL, either for the whole session with `Session(proxy=...)` or for one request with `proxy=` on the request. tamamo uses a proxy only when you pass it: the environment variables `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY` are not read, and there is no exception list.

A proxy does not change the fingerprint that the server sees. For an `https://` target, the client opens a tunnel through the proxy and runs the TLS handshake with the server inside it, using the profile's fingerprint. The proxy sees the same ClientHello as the server.

The session keeps a separate native client, with its own connections, for each proxy it uses. TLS sessions, the HTTP/3 protocol cache, and the connection pool are not shared between proxies. Cookies are shared, because a session has one cookie jar.

## Use a proxy for a session

To send every request of a session through a proxy, pass its URL as `proxy=`. Replace `PROXY-HOST` with the host name or IP address of your proxy, and `USER` and `PASSWORD` with your credentials.

```python
from tamamo import Session

with Session(proxy="http://USER:PASSWORD@PROXY-HOST:3128") as s:
    print(s.get("https://httpbin.org/ip").json())
```

The URL is checked when you create the session. An invalid URL raises `SessionConfigurationError`, and nothing is sent. For the accepted schemes, see [Proxy URL schemes](#proxy-url-schemes), later in this article.

## Pass credentials with special characters

The username and password go in the URL as `scheme://USER:PASSWORD@PROXY-HOST:PORT`. Percent-encode special characters in them: for example, the password `p@ss` becomes `p%40ss`.

```python
from urllib.parse import quote

from tamamo import Session

password = quote("p@ss", safe="")
proxy = f"socks5://USER:{password}@PROXY-HOST:1080"
with Session(proxy=proxy) as s:
    s.get("https://httpbin.org/ip")
```

## Use a different proxy for one request

To send one request through another proxy, pass `proxy=` to the request. To send it directly, without the session's proxy, pass an empty string.

```python
from tamamo import Session

with Session(proxy="socks5://127.0.0.1:1080") as s:
    # Through 127.0.0.1:1080
    s.get("https://example.com/")
    # Through another proxy
    s.get("https://example.com/", proxy="http://10.0.0.2:3128")
    # Direct connection
    s.get("https://example.com/", proxy="")
```

A per-request proxy URL is checked the same way as the session's. Because there is no exception list, pass `proxy=""` in each request that must bypass the proxy.

## Route HTTP/3 through a SOCKS5 proxy

QUIC runs over UDP, and only SOCKS5 can carry UDP, through its UDP ASSOCIATE command. To send HTTP/3 through a proxy, use a `socks5://` or `socks5h://` proxy. TCP connections and QUIC then both go through it.

```python
from tamamo import Session

with Session(client_identifier="chrome_144", http_version="3",
             proxy="socks5://USER:PASSWORD@PROXY-HOST:1080") as s:
    r = s.get("https://cloudflare-quic.com/")
    print(r.http_version)
```

The QUIC fingerprint through the proxy is the same as without one, including the connection ID length, the transport parameters, and the first packet. For more information about HTTP/3, see [HTTP/1.1, HTTP/2, and HTTP/3](protocols.md).

## Send QUIC through a separate SOCKS5 proxy

If your main proxy is an HTTP proxy, pass a SOCKS5 proxy as `udp_proxy=` for QUIC. TCP connections, including the TCP side of protocol racing and the HTTP/2 fallback, go through `proxy`, and QUIC goes through `udp_proxy`. Replace `HTTP-PROXY-HOST` and `SOCKS-PROXY-HOST` with your two proxies.

```python
from tamamo import Session

with Session(client_identifier="chrome_144", http_version="3",
             proxy="http://USER:PASSWORD@HTTP-PROXY-HOST:3128",
             udp_proxy="socks5://USER:PASSWORD@SOCKS-PROXY-HOST:1080",
             ) as s:
    r = s.get("https://cloudflare-quic.com/")
    print(r.http_version)
```

Without `udp_proxy`, `http_version="3"` with an HTTP proxy raises `SessionConfigurationError`. For all combinations, see [HTTP/3 routing](#http3-routing), later in this article.

## Bind connections to a local address

To send outgoing TCP connections from a specific local address, pass `local_address="IP:PORT"`. Port `0` means any free port. With a proxy, the connection to the proxy is bound. This works with every proxy scheme.

```python
from tamamo import Session

with Session(local_address="192.0.2.15:0") as s:
    s.get("https://example.com/")
```

## Check the connection through the proxy

The response's `connection_info` shows where the connection went and how long the proxy took. `remote_address` is the address that tamamo connected to, which is the proxy's address when you use a proxy. `timings["proxy"]` is the time in seconds to set up the tunnel with CONNECT or the SOCKS handshake, or `None` without a proxy.

```python
from tamamo import Session

with Session(proxy="socks5://127.0.0.1:1080") as s:
    r = s.get("https://httpbin.org/ip")
    info = r.connection_info
    print(info["remote_address"], info["timings"]["proxy"])
```

For a runnable script, see [proxies.py](../examples/proxies.py). For more information about `connection_info`, see [Working with responses](responses.md).

## Handle proxy errors

When the proxy refuses the connection, rejects the credentials, or does not open the tunnel, the request raises `ProxyError`. Its `kind` is `proxy`, its `stage` is `connect`, and `retryable` is `True`. The original error text is in `str(exc)`, with credentials hidden, and in `exc.__cause__`.

```python
from tamamo import ProxyError, Session

try:
    with Session(proxy="http://127.0.0.1:1") as s:
        s.get("https://example.com/")
except ProxyError as exc:
    print(exc.kind, exc.stage, exc.retryable)  # proxy connect True
```

A proxy that accepts the connection but does not answer raises a timeout instead: `ConnectTimeout` when the `connect` limit expires, or `Timeout` for the `total` limit. `ProxyError` and `ConnectTimeout` are both subclasses of `ConnectError`, so `except ConnectError` catches both. For more information about errors and retries, see [Timeouts, retries, and errors](timeouts-and-errors.md).

## Proxy URL schemes

The scheme of the proxy URL selects the proxy protocol.

| URL | Protocol | Who resolves the target host name | Authentication |
| --- | --- | --- | --- |
| `http://PROXY-HOST:PORT` | HTTP proxy: CONNECT for `https://` targets, absolute-form requests for `http://` targets | The proxy | Basic (`Proxy-Authorization`) |
| `https://PROXY-HOST:PORT` | The same as `http://`, over TLS to the proxy | The proxy | Basic |
| `socks5://PROXY-HOST:PORT` | SOCKS5 (RFC 1928) | The proxy, which receives the name | Username and password (RFC 1929) |
| `socks5h://PROXY-HOST:PORT` | The same as `socks5://` | The proxy | Username and password |
| `socks4://PROXY-HOST:PORT` | SOCKS4 | Your machine; the proxy receives an IPv4 address | None |
| `socks4a://PROXY-HOST:PORT` | SOCKS4a | The proxy | None |

These rules also apply:

* `socks5://` and `socks5h://` behave the same: TCP connections send the host name to the proxy, and there is no local DNS lookup. QUIC through SOCKS5 is the exception, because the UDP relay needs an IP address.
* A SOCKS proxy URL needs a port. For `http://` and `https://` without a port, tamamo uses 80 and 443.

## Proxy parameters

These session parameters control proxies and the local address. Each is fixed for the lifetime of the session.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `proxy` | `str` or `None` | `None` | Proxy URL for every request of the session. `None` or `""` means a direct connection |
| `udp_proxy` | `str` or `None` | `None` | SOCKS5 proxy for QUIC (HTTP/3) only. Accepts only `socks5://` and `socks5h://`, and cannot be combined with `keep_alpn` |
| `local_address` | `str` or `None` | `None` | Local `IP:PORT` for outgoing TCP connections. Port `0` means any free port |

## Per-request proxy values

The `proxy=` parameter of a request accepts these values.

| Value | Result |
| --- | --- |
| Not passed, or `None` | The session's proxy, or a direct connection if the session has none |
| A proxy URL, such as `"socks5://..."` or `"http://..."` | The given proxy |
| `""` | A direct connection, even if the session has a proxy |

## HTTP/3 routing

The proxy settings decide where TCP connections and QUIC connections go.

| Settings | TCP (HTTP/1.1, HTTP/2) | QUIC (HTTP/3) |
| --- | --- | --- |
| `proxy="socks5://..."` | Through the proxy | Through the same proxy's UDP relay |
| `proxy="http://..."` | Through the proxy | `SessionConfigurationError` with `http_version="3"` |
| `proxy="http://..."` and `udp_proxy="socks5://..."` | Through `proxy` | Through `udp_proxy` |
| `udp_proxy="socks5://..."` without `proxy` | Direct | Through `udp_proxy` |

These rules also apply:

* Local DNS for QUIC: The SOCKS5 UDP relay takes a destination address, not a name, so for QUIC the host name is resolved on your machine and the proxy gets the IP address. TCP connections of the same session still send the name to the proxy.
* Clients without HTTP/3: Profiles in `profiles.NO_HTTP3` (OkHttp, Conscrypt, cloudscraper, and Tor Browser) do not use QUIC, with or without a proxy.

With an HTTP proxy and no `udp_proxy`, the error message explains the options: `HTTP/3 with a http:// proxy: QUIC needs UDP, which only SOCKS5 tunnels. Use a socks5:// proxy, add udp_proxy='socks5://...' for QUIC, or disable HTTP/3`.

## Proxy URL errors

tamamo checks the proxy URL when you create the session and in every request with `proxy=`. An invalid URL raises `SessionConfigurationError`, a subclass of `ValueError`, before anything is sent. Credentials are hidden in the message. The message names the problem and the fix:

* No scheme: `proxy '127.0.0.1:8080' has no scheme; write it as http://host:port (or https://, socks5://, socks5h://, socks4://, socks4a://)`
* Unsupported scheme: `proxy 'ftp://127.0.0.1:21': unsupported scheme 'ftp'; use one of http://, https://, socks5://, socks5h://, socks4://, socks4a://`
* SOCKS proxy without a port: `proxy 'socks5://127.0.0.1': a SOCKS proxy needs a port (usually 1080)`

## HTTP and HTTPS proxy behavior

HTTP and HTTPS proxies handle requests in these ways:

* `https://` targets: The client opens a tunnel with `CONNECT example.com:443 HTTP/1.1`. The request carries the host name, not the IP address. The TLS handshake with the server runs inside the tunnel with the profile's fingerprint.
* `http://` targets: The whole request goes to the proxy in absolute form, for example `GET http://example.com/path HTTP/1.1`. The headers and their order are the profile's.
* Authentication: If the URL contains a username and password, the `Proxy-Authorization: Basic ...` header is sent with the first request, without waiting for a 407 response. Digest, NTLM, and Negotiate are not supported.
* 407 responses: For an `https://` target, the tunnel does not open, and the request fails with `ProxyError`: `Proxy responded with non 200 code: 407 Proxy Authentication Required`. For an `http://` target, the 407 arrives as a normal response with `r.status_code == 407`, as in requests.
* HTTPS proxy certificate: The certificate of an HTTPS proxy is not verified, with either `verify=True` or `verify=False`. Most clients do the same, because you choose the proxy yourself and proxy certificates are often issued for a name rather than an IP address. The target server's certificate is verified according to `verify` as usual.

## SOCKS proxy behavior

SOCKS proxies handle requests in these ways:

* SOCKS5 authentication: SOCKS5 supports anonymous access and a username and password. A wrong password raises `ProxyError` with the message `username/password authentication failed`.
* SOCKS4 DNS: SOCKS4 passes only an IPv4 address to the proxy, so the host name is resolved by your local DNS. If the local resolver must not see the name, use `socks4a://` or `socks5://`.
* SOCKS4 user ID: The user ID field is always `nobody@0.0.0.0`. A username in a SOCKS4 URL is ignored.
* `http://` targets: Requests to `http://` URLs go through the SOCKS tunnel like `https://` requests.

## Further reading

* [Sessions](sessions.md)
* [Known limitations](limitations.md)
