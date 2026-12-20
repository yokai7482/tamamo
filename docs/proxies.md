# Using proxies

You can send a session's requests, or a single request, through an HTTP, HTTPS, SOCKS4, or SOCKS5 proxy. HTTP proxies can ask for Basic, Digest, NTLM, or Negotiate (Kerberos) authentication. Through SOCKS5, HTTP/3 traffic goes through the proxy too.

## About proxies in tamamo

You give a proxy as a URL, either for the whole session with `Session(proxy=...)` or for one request with `proxy=` on the request. Without `proxy=`, a session uses the proxy from the environment variables `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY`, and skips it for the hosts in `NO_PROXY`, as curl, requests, and httpx do. To ignore the environment, pass `trust_env=False`.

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

The username and password go in the URL as `scheme://USER:PASSWORD@PROXY-HOST:PORT`. Percent-encode special characters in them: for example, the password `p@ss` becomes `p%40ss`. A character that cannot appear there, such as a space, `/`, `#`, or `\`, raises `SessionConfigurationError` when you create the session, and the message gives its encoding, such as `%20` for a space.

```python
from urllib.parse import quote

from tamamo import Session

password = quote("p@ss", safe="")
proxy = f"socks5://USER:{password}@PROXY-HOST:1080"
with Session(proxy=proxy) as s:
    s.get("https://httpbin.org/ip")
```

## Authenticate with Digest, NTLM, or Negotiate

By default, the credentials from the URL of an HTTP or HTTPS proxy go in a `Proxy-Authorization: Basic ...` header with the first request. For a proxy that asks for another scheme, pass `proxy_auth=`:

* `"digest"`: Digest authentication (RFC 7616) with MD5, SHA-256, or SHA-512/256. The password is not sent; the answer to the proxy's challenge is.
* `"ntlm"`: NTLMv2, the scheme of many corporate Windows proxies. Write the username as `DOMAIN\user`, percent-encoded as `DOMAIN%5Cuser`, or as `user@domain`.
* `"negotiate"`: Negotiate (SPNEGO), which uses Kerberos, or NTLM where Kerberos cannot be used, through the operating system, as Chrome does. Leave the credentials out of the proxy URL to authenticate with those of the logged-on user: on Windows, the Windows logon, through SSPI; on Linux and macOS, the Kerberos ticket cache that `kinit` fills, through the system's GSSAPI library (MIT Kerberos's `libgssapi_krb5.so.2`, Heimdal's `libgssapi.so`, or the GSS framework of macOS), which tamamo loads when it first needs it. On Windows, credentials in the proxy URL are used instead, written as for NTLM. On Linux and macOS, they make the request fail with `proxy_auth='negotiate' takes the credentials of the Kerberos ticket cache (kinit) on this platform, as Chrome does: leave them out of the proxy URL`. The Kerberos service is `HTTP/` and the proxy's host name after its CNAME records, as in Chrome, and the credentials are not delegated to the proxy.
* `"auto"`: The first request goes without credentials, and tamamo answers the scheme that the proxy names in its 407 response, preferring Digest, then NTLM, then Basic. On Windows, where Negotiate can take the URL's credentials, it prefers Negotiate to them all, and when the Negotiate context cannot start or the proxy refuses it, tamamo answers the next scheme that the proxy offers, as Chrome does. Use it when you don't know the proxy's scheme. If the proxy offers a Digest variant that tamamo does not support, such as `algorithm=SHA-1` or only `qop="auth-int"`, the request fails without trying the other schemes; name the scheme with `proxy_auth=`. If the proxy offers only Basic, the password goes out in a form that anyone who can read the traffic can decode. On an `http://` proxy, an attacker on the network path can strip the other schemes from the 407 response, so name the scheme if you know it.

```python
from tamamo import Session

with Session(proxy="http://CORP%5CUSER:PASSWORD@PROXY-HOST:8080", proxy_auth="ntlm") as s:
    s.get("https://example.com/")

# Kerberos: the Windows logon, or the ticket of kinit on Linux and macOS
with Session(proxy="http://PROXY-HOST:8080", proxy_auth="negotiate") as s:
    s.get("https://example.com/")
```

The session keeps what it learns: the Digest challenge, so later connections authenticate without a 407 round trip, and with `"auto"`, the scheme that the proxy accepted. For details, see [HTTP and HTTPS proxy behavior](#http-and-https-proxy-behavior), later in this article.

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

A per-request proxy URL is checked the same way as the session's. A request with its own `proxy=` uses the session's `proxy_auth` and `proxy_verify`.

## Use the proxy from the environment

A session without `proxy=` reads the proxy variables when you create it:

* `HTTP_PROXY` for `http://` and `ws://` URLs, and `HTTPS_PROXY` for `https://` and `wss://` URLs
* `ALL_PROXY` for URLs that have no variable of their own
* `NO_PROXY` for the hosts that bypass the proxy, in the format of [no_proxy rules](#no_proxy-rules), later in this article

These rules also apply:

* Lowercase names, such as `https_proxy`, take precedence over uppercase ones. An empty lowercase variable turns off the uppercase one. On Windows, variable names are not case-sensitive, so this rule does not apply.
* A value without a scheme, such as `proxy.example.com:3128`, is an HTTP proxy.
* `HTTP_PROXY` in uppercase is ignored when `REQUEST_METHOD` is set, as in requests and urllib: in a CGI program, a request's `Proxy:` header arrives as `HTTP_PROXY` ([httpoxy](https://httpoxy.org/)). On Windows, where variable names are not case-sensitive, `http_proxy` is ignored too.
* A session with `proxy=` does not read the environment, and `NO_PROXY` does not apply to its proxy. `Session(proxy="")` means direct connections, without the environment.
* Each redirect takes the route of its own URL. If `https://intranet.example/` is in `NO_PROXY` and redirects to an external site, the external site is requested through the proxy. A redirect from `http://` to `https://` goes through the proxy in `HTTPS_PROXY`.
* An invalid variable raises `SessionConfigurationError` when you create the session. The message names the variable, for example `HTTPS_PROXY 'ftp://proxy:21': unsupported scheme 'ftp'; ... (an environment variable; trust_env=False ignores it)`. `NO_PROXY` is read only when one of the proxy variables is set.

```python
from tamamo import Session

# HTTPS_PROXY=http://proxy.example.com:3128, NO_PROXY=localhost,.internal
with Session() as s:
    s.get("https://example.com/")             # through proxy.example.com
    s.get("https://wiki.internal/")           # direct
with Session(trust_env=False) as s:
    s.get("https://example.com/")             # direct
```

## Bypass the proxy for some hosts

To send requests to some hosts directly, pass `no_proxy=` with the rules as a comma-separated string or a list. It applies to the session's proxy and to the proxy from the environment, and it replaces `NO_PROXY`.

```python
from tamamo import Session

with Session(proxy="http://PROXY-HOST:3128", no_proxy=["localhost", "10.0.0.0/8", ".corp.example"]) as s:
    s.get("https://example.com/")       # through the proxy
    s.get("https://git.corp.example/")  # direct
```

A request with its own `proxy=` ignores `no_proxy`, and its redirects go through the same proxy. The redirects of other requests are checked against `no_proxy` one by one: a redirect from a bypassed host to another host goes through the proxy, and a redirect to a bypassed host goes direct. Each route has its own connection pool. The cookies of the request carry over from hop to hop. A redirect to a route that cannot carry the request, such as an `https://` URL through an HTTP proxy with `http_version="3"`, raises `SessionConfigurationError` before anything is sent on that route, as the same request to that URL does.

## Verify the certificate of an HTTPS proxy

The TLS connection to an `https://` proxy is verified like the connection to the server: the certificate must be valid for the proxy's host name, and it must chain to a trusted root. By default, `proxy_verify` follows `verify`: `verify=False` turns off both checks, and `verify="ca.pem"` checks both certificates against the CAs in the file. To set them apart, pass `proxy_verify=`:

* `False`: The proxy's certificate is not checked. The server's certificate is still checked according to `verify`.
* `True`: The proxy's certificate is checked against the system roots, even with `verify=False` or `verify="ca.pem"`.
* A path to a PEM file: The proxy's certificate is checked against the CA certificates in the file instead of the system roots. Use it for a proxy with a certificate from a private CA. tamamo reads the file when you create the session, so changing or removing it later does not affect the session.

```python
from tamamo import Session

with Session(proxy="https://PROXY-HOST:443", proxy_verify="corp-ca.pem") as s:
    s.get("https://example.com/")
```

A certificate that fails the check raises `ProxyError`, and the message contains `the proxy's certificate: ... (proxy_verify=False skips this check, proxy_verify='ca.pem' trusts a private CA)`. The request is not retried.

## Present a client certificate to an HTTPS proxy

An `https://` proxy can ask for a client certificate in the TLS handshake with it, or over TLS 1.2 by a renegotiation after it has read the request, once per connection. Pass the certificate and its key as `proxy_cert=`, in the same forms as `cert=`: the path of one PEM file with both, or a `(certificate file, key file)` pair:

```python
from tamamo import Session

with Session(proxy="https://PROXY-HOST:443", proxy_cert="proxy-client.pem") as s:
    s.get("https://example.com/")
```

The proxy gets only `proxy_cert`, and the servers behind it get only `cert`: `proxy_cert` does not follow `cert`, because the two usually identify you to different parties. A request's own `proxy=` of an `https://` proxy uses `proxy_cert` too. An `http://` or SOCKS proxy has no TLS connection, so `proxy_cert` has no effect with it. For more information about the files and their errors, see [Authenticate with a client certificate](sessions.md#authenticate-with-a-client-certificate).

A proxy that requires a certificate and gets none, or rejects it, ends the TLS connection. The request raises `ProxyError`, which is not retried. Over TLS 1.3, the proxy sends its alert after the handshake. For an `http://` URL, whose request goes out as soon as the connection is made, the error's `stage` is then `write` or `read`. The proxy can also reset the connection after its alert, and the reset can discard the alert before tamamo reads it. Then the request raises a retryable error: `ProxyError`, or `ConnectionClosed` for an `http://` URL.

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

Without `udp_proxy`, an `https://` request of an `http_version="3"` session through an HTTP, HTTPS, or SOCKS4 proxy raises `SessionConfigurationError`. Its `http://` requests go through the proxy over HTTP/1.1, as they do without a proxy. For all combinations, see [HTTP/3 routing](#http3-routing), later in this article.

## Bind connections to a local address

To send outgoing TCP connections from a specific local address, pass `local_address="IP:PORT"`. Port `0` means any free port. With a proxy, the connection to the proxy is bound. This works with every proxy scheme. QUIC is not bound: the UDP socket of HTTP/3 and, through SOCKS5, the TCP connection of the UDP ASSOCIATE command use the local address that the system chooses.

```python
from tamamo import Session

with Session(local_address="192.0.2.15:0") as s:
    s.get("https://example.com/")
```

## Resolve host names yourself

By default, tamamo finds the addresses of a host through the system resolver. Two session options change that for every connection of the session, WebSocket and HTTP/3 included:

* `resolve` maps host names to addresses, as curl's `--resolve` does for every port: `{"api.example.com": "192.0.2.10"}` or a list of addresses, IPv4 and IPv6. A name that is not ASCII is encoded as the connection encodes it (IDNA, UTS #46), and an IP address is not a name. The URL, the Server Name Indication, the `Host` header, cookies, and certificate verification keep the name. Other names go to `dns` or to the system resolver.
* `dns` sends the queries for the other names to a server of your choice. An `https://` URL is a DNS over HTTPS (DoH) server, as with Chrome's secure DNS: tamamo sends each query as a `POST` of `application/dns-message` (RFC 8484), or as a `GET` when the URL is a template that ends with `{?dns}`, such as `https://dns.example/dns-query{?dns}`. The DoH request uses the TLS and HTTP/2 of the session's profile, `verify`, and `local_address`, but not its client certificate, cookies, or `ech_config_list`, which belong to the sites, and it carries only the headers Chrome's DoH requests carry: `Accept: application/dns-message`, `Accept-Language: *`, `User-Agent: Chrome`, and `Accept-Encoding: identity`. It goes directly to the DoH server and finds the server's own name through `resolve` or the system resolver. As in Chrome, each query is padded to a multiple of 128 bytes (RFC 8467), so that its length does not give the name away, and an answer that is not `application/dns-message`, such as the page of a captive portal, is an error. An IP address, `IP:PORT`, `[IPv6]:PORT`, or `udp://IP[:PORT]` is a plain DNS server (port 53 by default), asked from `local_address` over UDP, twice at most, 2.5 seconds each, and, for a long answer, over TCP.

```python
from tamamo import Session

with Session(resolve={"api.example.com": ["192.0.2.10", "2001:db8::10"]},
             dns="https://1.1.1.1/dns-query") as s:
    s.get("https://api.example.com/")      # 192.0.2.10 or 2001:db8::10
    s.get("https://www.example.org/")      # the address from 1.1.1.1
```

Each name is one A and one AAAA query to the `dns` server and to no other, without the search suffixes of the system; connections that need the same name at the same time share the queries. The lookup counts toward the session's `timeout` for connecting. The answers are kept for one minute per session. When one family has answered and the other has not a second later, the connection goes on with the addresses it has, and they are not kept. An answer must repeat the query's question, so that a spoofed answer that only guesses the query ID is not taken. `localhost` and the names under it, such as `app.localhost`, are the loopback addresses and never asked, and names in the system's hosts file are answered from it before `dns` is asked, as in Chrome. When a name has IPv4 and IPv6 addresses, tamamo tries them in their order, and the addresses of the other family 300 ms later or as soon as the first ones fail (Happy Eyeballs), as browsers do.

With a proxy, the proxy resolves the target's name, so `resolve` and `dns` apply to the proxy's own name, the canonical name that `proxy_auth="negotiate"` looks up included, to the target of a `socks4://` proxy, which takes an IPv4 address, and to the target of QUIC through SOCKS5, which takes an address too (see [QUIC through SOCKS5 resolves DNS locally](limitations.md#quic-through-socks5-resolves-dns-locally)). A target in `resolve` goes to a SOCKS5 proxy as its address, the first IPv4 one if any, over TCP as over QUIC, so that both reach the same server. `resolve` and `dns` need a profile or a JA3 string, as the other transport options do.

## Check the connection through the proxy

The response's `connection_info` shows where the connection went and how long the proxy took. `remote_address` is the address that tamamo connected to, which is the proxy's address when you use a proxy. `timings["proxy"]` is the time in seconds to set up the tunnel with CONNECT or the SOCKS handshake, authentication included. It is `None` when no tunnel is set up: without a proxy, and for an `http://` target that an HTTP proxy forwards.

```python
from tamamo import Session

with Session(proxy="socks5://127.0.0.1:1080") as s:
    r = s.get("https://httpbin.org/ip")
    info = r.connection_info
    print(info["remote_address"], info["timings"]["proxy"])
```

For a runnable script, see [proxies.py](../examples/proxies.py). For more information about `connection_info`, see [Working with responses](responses.md).

## Handle proxy errors

When the proxy cannot be reached, refuses the connection, or does not open the tunnel, the request raises `ProxyError`. Its `kind` is `proxy` and its `stage` is `connect`, because the request has not gone out. A proxy that refuses a client certificate over TLS 1.3 can fail a request at a later stage; see [Present a client certificate to an HTTPS proxy](#present-a-client-certificate-to-an-https-proxy). The original error text is in `str(exc)`, with credentials hidden, and in `exc.__cause__`.

Unless the proxy uses NTLM or Negotiate, an `http://` request goes through an HTTP or `https://` proxy without a tunnel. When the TLS connection to an `https://` proxy breaks after the request has gone out, the proxy may have forwarded it, so the request raises `ConnectionClosed` of that stage, as for a connection that closed. `retries=` repeats it only for the methods that it may repeat.

A connection failure has `retryable` set to `True`, and `retries=` repeats the request. A failure that another attempt cannot fix has `retryable` set to `False` and is not retried, because repeated wrong credentials can lock an account:

* The proxy rejected the credentials, or asks for a scheme that `proxy_auth` does not answer.
* The certificate of an `https://` proxy failed the check.
* An `https://` proxy refused the TLS handshake, for example because it requires a client certificate (`proxy_cert`).

For an `http://` target, a 407 from the proxy arrives as a response instead. For more information, see [HTTP and HTTPS proxy behavior](#http-and-https-proxy-behavior), later in this article.

```python
from tamamo import ProxyError, Session

try:
    with Session(proxy="http://127.0.0.1:1") as s:
        s.get("https://example.com/")
except ProxyError as exc:
    print(exc.kind, exc.stage, exc.retryable)  # proxy connect True
```

A proxy that accepts the connection but does not answer raises a timeout instead: `ConnectTimeout` when the `connect` limit expires, or `Timeout` for the `total` limit. For an `http://` target that an HTTP proxy forwards, there is no tunnel: the request goes out right after the TCP connection, so a silent proxy raises `ReadTimeout`. `ProxyError` and `ConnectTimeout` are both subclasses of `ConnectError`, so `except ConnectError` catches both. For more information about errors and retries, see [Timeouts, retries, and errors](timeouts-and-errors.md).

## Proxy URL schemes

The scheme of the proxy URL selects the proxy protocol.

| URL | Protocol | Who resolves the target host name | Authentication |
| --- | --- | --- | --- |
| `http://PROXY-HOST:PORT` | HTTP proxy: CONNECT for `https://` targets, absolute-form requests for `http://` targets | The proxy | Basic, Digest, NTLM, or Negotiate (`proxy_auth`) |
| `https://PROXY-HOST:PORT` | The same as `http://`, over TLS to the proxy | The proxy | Basic, Digest, NTLM, or Negotiate |
| `socks5://PROXY-HOST:PORT` | SOCKS5 (RFC 1928) | The proxy, which receives the name | Username and password (RFC 1929) |
| `socks5h://PROXY-HOST:PORT` | The same as `socks5://` | The proxy | Username and password |
| `socks4://PROXY-HOST:PORT` | SOCKS4 | Your machine; the proxy receives an IPv4 address | The username as the user ID |
| `socks4a://PROXY-HOST:PORT` | SOCKS4a | The proxy | The username as the user ID |

These rules also apply:

* `socks5://` and `socks5h://` behave the same: TCP connections send the host name to the proxy, and there is no local DNS lookup. QUIC through SOCKS5 is the exception, because the UDP relay needs an IP address.
* A SOCKS proxy URL needs a port. For `http://` and `https://` without a port, tamamo uses 80 and 443.

## Proxy parameters

These session parameters control proxies and the local address. Each is fixed for the lifetime of the session.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `proxy` | `str` or `None` | `None` | Proxy URL for every request of the session. `None` means the proxy from the environment, if any; `""` means direct connections |
| `proxy_auth` | `str` | `"basic"` | Authentication with an HTTP or HTTPS proxy: `"basic"`, `"digest"`, `"ntlm"`, `"negotiate"`, or `"auto"` |
| `proxy_verify` | `bool`, `str`, path, or `None` | `None` | Check of an HTTPS proxy's certificate: `True`, `False`, or a PEM file of CA certificates. `None` follows `verify` |
| `proxy_cert` | `str`, path, pair, or `None` | `None` | Client certificate for an HTTPS proxy that asks for one: a PEM file with the certificate and its unencrypted key, or a `(certificate file, key file)` pair |
| `trust_env` | `bool` | `True` | Read `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY` when the session has no `proxy` |
| `no_proxy` | `str`, list, or `None` | `None` | Hosts that bypass the session's proxy, from `proxy` or the environment. Replaces `NO_PROXY`. A request's own `proxy=` ignores it |
| `udp_proxy` | `str` or `None` | `None` | SOCKS5 proxy for QUIC (HTTP/3) only. Accepts only `socks5://` and `socks5h://`, and cannot be combined with `keep_alpn` |
| `local_address` | `str` or `None` | `None` | Local `IP:PORT` for outgoing TCP connections. Port `0` means any free port |
| `resolve` | `dict` or `None` | `None` | Addresses of host names: `{"host": "IP"}` or `{"host": ["IP", ...]}`. See [Resolve host names yourself](#resolve-host-names-yourself) |
| `dns` | `str` or `None` | `None` | DNS server for the other names: a DoH URL (`https://...`) or a DNS server address (`IP`, `IP:PORT`, `udp://IP[:PORT]`) |

## Per-request proxy values

The `proxy=` parameter of a request accepts these values.

| Value | Result |
| --- | --- |
| Not passed, or `None` | The session's proxy or the proxy from the environment, unless `no_proxy` names the host; otherwise a direct connection |
| A proxy URL, such as `"socks5://..."` or `"http://..."` | The given proxy |
| `""` | A direct connection, even if the session has a proxy |

## no_proxy rules

`no_proxy=` and `NO_PROXY` take entries separated by commas or spaces:

| Entry | Matches |
| --- | --- |
| `*` | Every host |
| `example.com`, `.example.com`, or `*.example.com` | `example.com` and its subdomains, such as `api.example.com` |
| `192.168.1.10` or `::1` | That IP address |
| `10.0.0.0/8` or `[fe80::]/10` | The IP addresses in the block |
| `example.com:8443` or `[::1]:8080` | The host on that port only |

Names are compared without case and without a trailing dot. An internationalized name is compared in the form that the connection uses, mapped and encoded by IDNA (UTS #46), so it matches in its Unicode form and in its `xn--` (Punycode) form: `bücher.example` covers `xn--bcher-kva.example`, and the other way around, and `ｅｘａｍｐｌｅ.com` is `example.com`. An address written with full-width digits, such as `１２７.0.0.1`, is that address. A name does not match an IP address: `localhost` does not cover `127.0.0.1`, so list both if you need both. An IPv4 address and its IPv4-mapped form, such as `127.0.0.1` and `::ffff:127.0.0.1`, are different addresses. In okhttp style, a URL with the IPv4-mapped form, such as `http://[::ffff:7f00:1]/`, has the IPv4 address (see [okhttp HTTP layer details](profiles.md#okhttp-http-layer-details)). So `no_proxy` matches it as `127.0.0.1`: `127.0.0.1` and `127.0.0.0/8` cover it, and `::ffff:127.0.0.1` and `::ffff:0:0/96` do not. An invalid entry, such as a port that is not a number or the network `10.0.0.0/33`, raises `SessionConfigurationError`.

## HTTP/3 routing

The proxy settings decide where TCP connections and QUIC connections go.

| Settings | TCP (HTTP/1.1, HTTP/2) | QUIC (HTTP/3) |
| --- | --- | --- |
| `proxy="socks5://..."` | Through the proxy | Through the same proxy's UDP relay |
| `proxy="http://..."`, `"https://..."`, `"socks4://..."`, or `"socks4a://..."` | Through the proxy | With `http_version="3"`, an `https://` request raises `SessionConfigurationError` |
| `proxy="http://..."` and `udp_proxy="socks5://..."` | Through `proxy` | Through `udp_proxy` |
| `udp_proxy="socks5://..."` without `proxy` | Direct, or through the proxy from the environment | Through `udp_proxy` |

These rules also apply:

* Local DNS for QUIC: The SOCKS5 UDP relay takes a destination address, not a name, so for QUIC the host name is resolved on your machine and the proxy gets the IP address. TCP connections of the same session still send the name to the proxy.
* Clients without HTTP/3: Profiles in `profiles.NO_HTTP3` (OkHttp, Conscrypt, cloudscraper, and Tor Browser) do not use QUIC, with or without a proxy.
* HTTP/3 never carries `http://` URLs, so an `http_version="3"` session sends them over HTTP/1.1, through any proxy. Through a proxy without UDP, its native client for that proxy has no HTTP/3.
* A proxy from the environment or from a request's `proxy=` follows the same rules. With `http_version="3"`, an HTTP proxy from `HTTPS_PROXY` or `ALL_PROXY` makes an `https://` request raise `SessionConfigurationError`, and the message names the variable. A redirect to an `https://` URL through such a proxy raises it too, before that hop is sent, with the message `redirect to URL: ...`.

With an HTTP proxy and no `udp_proxy`, the error message explains the options: `HTTP/3 for an https:// URL through the http:// proxy: QUIC needs UDP, which only SOCKS5 tunnels. Use a socks5:// proxy, add udp_proxy='socks5://...' for QUIC, or disable HTTP/3`.

## Proxy URL errors

tamamo checks the proxy URL when you create the session and in every request with `proxy=`. An invalid URL raises `SessionConfigurationError`, a subclass of `ValueError`, before anything is sent. Credentials are hidden in the message. The message names the problem and the fix:

* No scheme: `proxy '127.0.0.1:8080' has no scheme; write it as http://host:port (or https://, socks5://, socks5h://, socks4://, socks4a://)`
* Unsupported scheme: `proxy 'ftp://127.0.0.1:21': unsupported scheme 'ftp'; use one of http://, https://, socks5://, socks5h://, socks4://, socks4a://`
* SOCKS proxy without a port: `proxy 'socks5://127.0.0.1': a SOCKS proxy needs a port (usually 1080)`
* A character that the username or password cannot hold: `proxy 'http://***@127.0.0.1:3128': the user name or password holds a space; write it as %20`
* A `%` that does not start a percent-escape: `proxy 'http://***@127.0.0.1:3128': invalid percent-escape; write % as %25`

`proxy_auth`, `proxy_verify`, and `no_proxy` are checked when you create the session too. For example, `proxy_auth="kerberos"` raises `proxy_auth must be one of 'basic', 'digest', 'ntlm', 'negotiate', 'auto', got 'kerberos'`, and a `proxy_verify` file without a certificate raises `proxy_verify: 'ca.pem' holds no PEM certificate`.

## HTTP and HTTPS proxy behavior

HTTP and HTTPS proxies handle requests in these ways:

* `https://` targets: The client opens a tunnel with `CONNECT example.com:443 HTTP/1.1`. The CONNECT request carries the host name, not the IP address. It also carries the `User-Agent` of the request, as a browser's CONNECT does, or none if the request has none. The TLS handshake with the server runs inside the tunnel with the profile's fingerprint.
* `http://` targets: The whole request goes to the proxy in absolute form, for example `GET http://example.com/path HTTP/1.1`. The headers and their order are the profile's. With NTLM and Negotiate, `http://` targets go through a CONNECT tunnel instead, because these schemes authenticate a connection, not a request. A proxy that allows CONNECT only to port 443 refuses them.
* Basic: If the URL contains a username and password, the `Proxy-Authorization: Basic ...` header is sent with the first request, without waiting for a 407 response.
* Digest: The first request goes without credentials, and the answer to the 407 challenge goes with the second. Later connections reuse the challenge with a new counter, until the proxy marks it as stale; tamamo then answers the new challenge once. Connections that open at the same time share the counter, so a proxy can receive the counters out of order and ask again; tamamo then answers with the next counter. Only `qop="auth"` is supported, not `auth-int`.
* NTLM: The handshake takes two round trips on one connection, before the tunnel opens. tamamo sends NTLMv2 responses without a message integrity code, so a proxy that requires one rejects them.
* Negotiate: The first token goes with the first CONNECT request, without waiting for a 407 response, and the handshake goes on over the same connection. When the context cannot start, for example without a Kerberos ticket, the message of the `ProxyError` carries the reason from SSPI or GSSAPI, such as `Negotiate: gss_init_sec_context: ...`. A proxy that answers a token with a bare `Negotiate` has refused it: the request fails with `(the proxy rejected the credentials)`.
* 407 responses: For an `https://` target, the tunnel does not open, and the request fails with `ProxyError`, which is not retried. The message keeps the status and adds the reason, for example `Proxy responded with non 200 code: 407 Proxy Authentication Required (the proxy rejected the credentials)`, or `(the proxy offers Digest; proxy_auth='basic')` when `proxy_auth` names a scheme that the proxy does not offer. Without credentials in the proxy URL, tamamo sends none, and the message has no reason. For an `http://` target, a 407 that tamamo cannot answer arrives as a normal response with `r.status_code == 407`, as in requests.
* Request bodies: To answer a 407 for an `http://` target, tamamo sends the request again with its body. The proxy sees the body twice, the first time without credentials; with `proxy_auth="basic"`, it sees it once, and with Digest, it sees it twice only until the session knows the challenge.
* A `Proxy-Authorization` header you set: It reaches the proxy only with an `http://` target that the proxy forwards, on the first hop, when the proxy URL has no credentials. tamamo removes it from every other request, so that it never reaches a server: inside a tunnel, over a direct or SOCKS connection, and on every redirect. Put the proxy credentials in the proxy URL instead.
* HTTPS proxy certificate: Checked according to `proxy_verify`, which follows `verify` by default. For more information, see [Verify the certificate of an HTTPS proxy](#verify-the-certificate-of-an-https-proxy), earlier in this article.

## SOCKS proxy behavior

SOCKS proxies handle requests in these ways:

* SOCKS5 authentication: SOCKS5 supports anonymous access and a username and password. A wrong password raises `ProxyError` with the message `username/password authentication failed`.
* SOCKS4 DNS: SOCKS4 passes only an IPv4 address to the proxy, so the host name is resolved by your local DNS, and an IPv6 address cannot be reached. If the local resolver must not see the name, use `socks4a://` or `socks5://`.
* SOCKS4 user ID: The username of the URL goes in the user ID field, for example `socks4://alice@PROXY-HOST:1080`; without a username, the field is empty. A password in a SOCKS4 URL is ignored.
* `http://` targets: Requests to `http://` URLs go through the SOCKS tunnel like `https://` requests.

## Further reading

* [Sessions](sessions.md)
* [Known limitations](limitations.md)
