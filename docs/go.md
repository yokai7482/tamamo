# Using tamamo from Go

Send requests from Go that look like a browser or an app on the wire, with the engine behind the Python package. This page explains how to install the Go package, send requests through `net/http` types, and map the Python options to Go.

## About the Go package

The package `github.com/yokai7482/tamamo` is the Go face of the engine that the Python package loads as a native library. It sends the same requests: the same TLS ClientHello, HTTP/2 and HTTP/3 frames, default headers, and header order for each profile. CI checks this by building thousands of request payloads in both packages and comparing them.

The Go package works with `net/http` types. A `Session` returns an `*http.Client`, takes an `*http.Request`, and returns an `*http.Response`, so code that uses `net/http` today needs few changes.

The Go package needs no cgo and no native library. It builds with `CGO_ENABLED=0` for Linux, macOS, and Windows.

## Install the package

Add the package to your module:

```shell
go get github.com/yokai7482/tamamo@latest
```

The package needs Go 1.26 or later. Its versions are the tags of the repository, the same as the Python package's releases.

To build without cgo, for example for a static Linux binary, set `CGO_ENABLED=0`:

```shell
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...
```

## Send your first request

Create a session with a profile, and send requests through its `http.Client`:

```go
package main

import (
	"fmt"
	"io"
	"log"

	"github.com/yokai7482/tamamo"
)

func main() {
	s, err := tamamo.NewSession(tamamo.WithProfile("chrome_160"))
	if err != nil {
		log.Fatal(err)
	}
	defer s.Close()

	resp, err := s.Client().Get("https://httpbin.org/get?q=tamamo")
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Println(resp.StatusCode, resp.Proto)
	fmt.Println(string(body))
}
```

`NewSession` returns an error for an invalid configuration, such as an unknown profile name. Without `WithProfile`, the session impersonates the latest Chrome. `tamamo.Profiles()` returns the names of all profiles.

A session keeps connections and cookies between requests, like the tabs of one browser. It is safe for concurrent use: send requests from several goroutines through one session. Close the session when you are done with it. `Close` also ends what is still running: a request waiting for its response fails with an `*Error` of kind `cancelled`, a response body being read with kind `stream_closed`, a request waiting to be retried with kind `session_closed`, and an open WebSocket with kind `websocket_closed`.

## Sessions, clients, and transports

There are three ways to send a request:

* `s.Client()` returns an `*http.Client` that sends through the session. Use it in most code.
* `s.Do(req)` sends one `*http.Request` and returns the response. The client calls it.
* `tamamo.NewTransport(opts...)` returns an `http.RoundTripper` for an `http.Client` of your own.

A session follows redirects with the browser's rules: which method and body a redirect keeps, which headers it drops, and the header order of the next request. It stores the cookies that responses set. Because the session does this itself, the client's `Jar` is nil and its `CheckRedirect` is never called.

A `Transport` sends one request per call. It doesn't follow redirects and keeps no cookies, as `net/http` expects of a transport. An `http.Client` over it follows redirects with the rules of `net/http`, not the browser's. Prefer `Session.Client()`, and use a `Transport` when you need a client that doesn't follow redirects, or when a library asks for an `http.RoundTripper`.

## Set headers

The session sends the profile's default headers in the profile's order. Headers that you set on a request are merged into them:

* A header that the profile has, such as `Accept-Language`, keeps its place and takes your value.
* A new header follows the profile's headers.
* A header with an empty value slice is removed, also one that the transport would add.

```go
req, _ := http.NewRequest(http.MethodGet, "https://httpbin.org/headers", nil)
req.Header.Set("Accept-Language", "de-DE,de;q=0.9")
req.Header.Set("X-Request-Id", "42")
req.Header["Sec-Ch-Ua-Platform"] = nil // remove a default header
resp, err := s.Client().Do(req)
```

To change the headers of every request, pass `WithHeaders` to `NewSession`. `DefaultHeaders(profile, os)` and `s.Headers()` return the default headers and their order.

An `http.Header` has no order. The profile's headers go out in the profile's order, also when you change their values. Headers that you add go out after them in sorted order, where Python keeps the order of its `headers=` dict. To choose the order of the headers you add, use `tamamo.ContextWithExtraHeaderOrder`: the headers you name follow the profile's headers in that order, and the other added headers follow in sorted order.

```go
ctx := tamamo.ContextWithExtraHeaderOrder(context.Background(), "X-Request-Id", "X-Client")
req, _ := http.NewRequestWithContext(ctx, "GET", "https://example.com/", nil)
```

To replace the whole order, use `tamamo.ContextWithHeaderOrder` for one request or `WithHeaderOrder` for the session, as `header_order=` does in Python. The headers you list go first, in that order. The others follow in sorted order, and the profile's order isn't kept.

## Set options for one request

Options for one request travel in the request's context:

| Function | What it sets | Python |
|---|---|---|
| `ContextWithTimeouts(ctx, Timeouts{...})` | The time limits of the request | `timeout=` of a request |
| `ContextWithHeaderOrder(ctx, names...)` | The order of the request's headers | `header_order=` of a request |
| `ContextWithExtraHeaderOrder(ctx, names...)` | The order of the headers the request adds, after the profile's | The order of a `headers=` dict |
| `ContextWithRetry(ctx, Retry{...})` | Retries for the request | `retries=` of a request |

```go
ctx := tamamo.ContextWithTimeouts(context.Background(), tamamo.Timeouts{Connect: 5 * time.Second, Read: 10 * time.Second})
ctx = tamamo.ContextWithHeaderOrder(ctx, "user-agent", "accept")
req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", nil)
resp, err := s.Client().Do(req)
```

Canceling the context cancels the request, and also a response body that is still being read. A deadline of the context lowers the `Total` time limit to the time that is left.

Other request settings use the fields of `http.Request`: the URL's query for `params=`, `req.Host` for `host_override=`, and a `Cookie` header for `cookies=`.

## Send a request body

The Go package doesn't encode bodies. Encode them with the standard library and set `Content-Type` yourself:

```go
payload, _ := json.Marshal(map[string]any{"name": "tamamo"})
req, _ := http.NewRequest(http.MethodPost, "https://httpbin.org/post", bytes.NewReader(payload))
req.Header.Set("Content-Type", "application/json")
resp, err := s.Client().Do(req)
```

For a form, use `s.Client().PostForm(url, values)`. For a file upload, build the body with `mime/multipart`.

A body from `bytes.Reader`, `bytes.Buffer`, or `strings.Reader` (anything that sets `GetBody`) of up to 1 MiB is sent from memory, and a redirect can send it again. Larger bodies and other bodies are streamed. A retry sends a body with `GetBody` again whatever its size, as Python retries a `bytes` body. A request whose body has no `GetBody` (a pipe, a file, your own `io.Reader`) is sent only once and isn't retried, as Python doesn't retry an iterator body.

## Read the response

The response body streams from the connection. Close it when you are done. The body is already decompressed: `Content-Encoding` and `Content-Length` are removed, and `resp.Uncompressed` is true.

To limit the size of a body, pass `WithMaxContentSize(n)`. A larger body fails with an `*Error` of kind `body_too_large`.

`tamamo.Info(resp)` returns what the engine reports about the response beyond the fields of `http.Response`:

```go
info := tamamo.Info(resp)
fmt.Println(info.Protocol, info.TLSVersion, info.ALPN, info.ConnectionReused)
fmt.Println(info.Timings["total"], info.Attempts, len(info.History))
```

| Field | What it holds | Python |
|---|---|---|
| `Protocol` | `"HTTP/1.1"`, `"HTTP/2.0"`, or `"HTTP/3.0"` | `r.http_version` |
| `URL` and `History` | The final URL, and the redirects that led to it | `r.url`, `r.history` |
| `Attempts` | How many times the request was sent | `r.attempts` |
| `RemoteAddress`, `LocalAddress`, `ConnectionReused` | The final connection | `r.connection_info` |
| `TLSVersion`, `TLSCipher`, `ALPN`, `TLSResumed` | The TLS connection | `r.connection_info` |
| `Timings` | `total`, `redirects`, `connect`, `write`, and `wait` | `r.connection_info["timings"]` |
| `ConnectionInfo` | The engine's connection details as they are | `r.connection_info` |
| `Fingerprint` | The ClientHello, HTTP/2 frames, and headers that were sent | `r.fingerprint` |

`resp.TLS` is set for an HTTPS response, with the version, cipher suite, ALPN protocol, and server name. Its `PeerCertificates` and `VerifiedChains` are empty: the engine doesn't report the server's certificates.

## Use cookies

The session stores the cookies that responses set and sends them with later requests, as a browser does. A `Session` is an `http.CookieJar`:

```go
u, _ := url.Parse("https://example.com/")
s.SetCookies(u, []*http.Cookie{{Name: "theme", Value: "dark"}})
for _, c := range s.Cookies(u) {
	fmt.Println(c.Name, c.Value)
}
```

| Method | What it does | Python |
|---|---|---|
| `Cookies(u)` | The cookies that a request to `u` sends | `s.cookies.for_url(url)` |
| `SetCookies(u, cookies)` | Stores cookies as if a response from `u` set them, with the same rules: a `Domain` that doesn't match `u`'s host or that is a public suffix (`com`, `co.uk`, `github.io`) is refused | `s.cookies.set(...)` |
| `SetCookie(Cookie{...})` | Stores one cookie with all of its attributes | `s.cookies.set(...)` |
| `AllCookies()` | Every cookie in the jar | `list(s.cookies)` |
| `ClearCookies()` | Removes every cookie | `s.cookies.clear()` |
| `SaveCookies(path)` | Writes the cookies to a JSON or Netscape `cookies.txt` file | `s.cookies.save(path)` |
| `LoadCookies(path)` | Adds the cookies of a file | `s.cookies.load_file(path)` |

You don't need to set the `Jar` of an `http.Client` over a session: the session already sends and stores the cookies, and `Session.Client()` leaves `Jar` nil. A client with `Jar: s` still works. The session recognizes that client, so it doesn't send the jar's cookies twice or store a response's cookies a second time under the first URL of a redirect.

`SaveCookies` and `LoadCookies` use the same file formats as the Python package, so the two packages can read each other's files. `LoadCookies` also reads the exports of browser extensions, Playwright, Selenium, curl, and yt-dlp. For more information, see [Cookies](cookies.md).

## Use a proxy

Pass the proxy URL to the session:

```go
s, err := tamamo.NewSession(tamamo.WithProxy("socks5h://user:password@proxy.example:1080"))
```

The proxy schemes are `http://`, `https://`, `socks5://`, `socks5h://`, `socks4://`, and `socks4a://`. Without `WithProxy`, the session reads `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY` from the environment, as the Python package does. `WithTrustEnv(false)` ignores the environment, and `WithProxy("")` connects directly. `WithNoProxy` lists the hosts that bypass the proxy instead of `NO_PROXY`.

A session has one proxy. To send some requests through another proxy, use another session. For more information, see [Using proxies](proxies.md).

## Set timeouts and retries

`WithTimeout` sets the time limits of every request. The default is a `Total` of 30 seconds. A zero field means no limit, so `Timeouts{}` turns the limits off.

```go
retry := tamamo.NewRetry(3)
retry.Statuses = []int{429, 502, 503, 504}
s, err := tamamo.NewSession(
	tamamo.WithTimeout(tamamo.Timeouts{Total: 20 * time.Second, Connect: 5 * time.Second}),
	tamamo.WithRetry(retry),
)
```

`Retry` follows the Python `tamamo.Retry`. A request is sent again after a temporary failure, such as a timeout or a closed connection, and after a response with one of `Statuses`. A request that failed while connecting is sent again for every method. Otherwise, only the methods in `Methods` are sent again (by default `GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT`, and `DELETE`), and requests with an `Idempotency-Key` header. `AllMethods` allows `POST` and `PATCH` too. A `Retry-After` header sets the pause before a repeated status. Build the policy with `NewRetry(n)` and change the fields you need: it returns the Python defaults of `Retry(total=n)`, a `Backoff` of 0.5 seconds and a `MaxBackoff` of 30 seconds. The zero values of a `Retry` literal differ from Python: `Backoff: 0` means no pause, and `MaxBackoff: 0` means 30 seconds. For more information, see [Timeouts, retries, and errors](timeouts-and-errors.md).

## Handle errors

A request that fails returns an `*tamamo.Error`. Its `Kind` names the failure, with the same values as the Python package's `error_kind`:

```go
resp, err := s.Client().Get("https://example.com/")
var e *tamamo.Error
if errors.As(err, &e) {
	fmt.Println(e.Kind, e.Stage, e.Message, e.Temporary(), e.Attempts)
}
```

| Kind | Meaning |
|---|---|
| `timeout`, `connect_timeout`, `read_timeout`, `write_timeout` | A time limit ran out |
| `connect`, `dns`, `proxy`, `tls`, `connection_closed` | The connection failed or closed |
| `cancelled` | The request's context was canceled |
| `body_too_large` | The body is larger than `WithMaxContentSize` |
| `too_many_redirects` | The redirect limit was reached |
| `invalid_request`, `configuration`, `session_configuration` | The request or the session options are invalid |
| `stream_closed`, `protocol` | The server broke the protocol |
| `session_closed` | The session was closed |
| `websocket_handshake`, `websocket_closed`, `websocket_protocol` | A WebSocket failed or closed |

`e.Timeout()` and `e.Temporary()` say whether the failure is a timeout and whether sending the request again can succeed. An error from a canceled context unwraps to `context.Canceled` or `context.DeadlineExceeded`, so `errors.Is` works.

A response with an error status, such as 404 or 503, isn't an error, as in `net/http`. Check `resp.StatusCode`.

## Open a WebSocket

`s.DialWebSocket` opens a WebSocket with the handshake of the session's browser: Chrome's headers in Chrome's order, the browser's `permessage-deflate` offer, and the session's TLS fingerprint, proxy, and cookies.

```go
ws, err := s.DialWebSocket(ctx, "wss://chat.example/socket", nil, tamamo.WebSocketSubprotocols("chat"))
if err != nil {
	log.Fatal(err)
}
defer ws.Close(1000, "")

if err := ws.Write(ctx, tamamo.TextMessage, []byte("hello")); err != nil {
	log.Fatal(err)
}
typ, data, err := ws.Read(ctx)
```

* `Read` returns the next text or binary message. It answers pings, and a close from the server ends the WebSocket with an `*Error` of kind `websocket_closed` that holds `CloseCode` and `CloseReason`. A context that runs out returns an error, and the WebSocket stays open.
* `Write` sends a message, `Ping` sends a ping, and `Close(code, reason)` closes the WebSocket with a code of 1000 or 3000-4999. One goroutine can read while others write.
* `WebSocketSubprotocols`, `WebSocketOrigin`, `WebSocketCompression`, and `WebSocketMaxMessageSize` set the options of the Python `ws_connect`. The default maximum message size is 64 MiB.
* A server that refuses the handshake returns an `*Error` of kind `websocket_handshake` whose `Response` holds its answer.
* A `wss://` WebSocket of a Chromium or Firefox profile goes over HTTP/2 when the server allows it, as in the browser: `ws.Response()` is then a 200 to a `CONNECT` request, with `ProtoMajor` 2. `WithForceHTTP1` keeps it on HTTP/1.1.

The `header` argument adds headers to the handshake or replaces the browser's. For more information about the handshake, see [WebSocket](websocket.md).

## Python options in Go

Each keyword of the Python `Session` has a Go option:

| Python `Session` keyword | Go |
|---|---|
| `client_identifier` | `WithProfile(name)` |
| `client_os` | `WithOS(name)` |
| `header_style` | `WithHeaderStyle(style)` |
| `headers` | `WithHeaders(h)` |
| `header_order` | `WithHeaderOrder(names...)` |
| `cookies` | `s.SetCookie`, `s.SetCookies`, or `s.LoadCookies` after `NewSession` |
| `timeout` | `WithTimeout(Timeouts{...})` |
| `retries` | `WithRetry(Retry{...})` or `WithRetry(NewRetry(n))` |
| `max_content_size` | `WithMaxContentSize(n)` |
| `http_version` | `WithHTTPVersion("auto" or "1.1" or "2" or "3")` |
| `force_http1` | `WithForceHTTP1()` |
| `disable_http3` | `WithDisableHTTP3()` |
| `keep_alpn` | `WithKeepALPN()` |
| `random_tls_extension_order` | `WithRandomExtensionOrder(on)` |
| `disable_session_tickets` | `WithDisableSessionTickets()` |
| `tls_resumption` | `WithTLSResumption(on)` |
| `verify=False` | `WithVerify(false)` |
| `verify="ca.pem"` | `WithCAFile("ca.pem")` |
| `cert` | `WithClientCert(certFile, keyFile)` |
| `server_name_overwrite` | `WithServerName(name)` |
| `local_address` | `WithLocalAddress(addr)` |
| `resolve` | `WithResolve(map[string][]string{...})` |
| `dns` | `WithDNS(server)` |
| `tcp_syn` | `WithTCPSyn(os)` |
| `proxy` | `WithProxy(url)` |
| `proxy_auth` | `WithProxyAuth(scheme)` |
| `proxy_verify=False` | `WithProxyVerify(false)` |
| `proxy_verify="ca.pem"` | `WithProxyCAFile("ca.pem")` |
| `proxy_cert` | `WithProxyCert(certFile, keyFile)` |
| `udp_proxy` | `WithUDPProxy(url)` |
| `trust_env` | `WithTrustEnv(on)` |
| `no_proxy` | `WithNoProxy(hosts...)` |
| `ja3_string` | `WithJA3(CustomTLS{JA3: ...})` |
| `supported_signature_algorithms` | `CustomTLS.SignatureAlgorithms` |
| `key_share_curves` | `CustomTLS.KeyShareCurves` |
| `key_share_data` | `CustomTLS.KeyShareData` |
| `supported_versions` | `CustomTLS.SupportedVersions` |
| `alpn_protocols` | `CustomTLS.ALPNProtocols` |
| `alps_protocols` | `CustomTLS.ALPSProtocols` |
| `cert_compression_algos` | `CustomTLS.CertCompressionAlgos` |
| `trust_anchors_payload` | `CustomTLS.TrustAnchorsPayload` |
| `h2_settings`, `h2_settings_order` | `CustomTLS.H2Settings`, in the order they are sent |
| `connection_flow` | `CustomTLS.ConnectionFlow` |
| `pseudo_header_order` | `CustomTLS.PseudoHeaderOrder` |
| `priority_frames` | `CustomTLS.PriorityFrames` |
| `header_priority` | `CustomTLS.HeaderPriority` |
| `fill_custom_with_chrome_defaults=False` | `CustomTLS.NoChromeDefaults` |
| `tls_extension_order` | `CustomTLS.ExtensionOrder` |
| `ech_config_list` | `CustomTLS.ECHConfigList` |
| `grease` | `CustomTLS.GREASE` |
| `psk_mode` | `CustomTLS.PSKMode` |

The keywords of a Python request map to Go as follows:

| Python request keyword | Go |
|---|---|
| `params` | The query of the request URL (`url.Values`) |
| `headers` | `req.Header`; `ContextWithExtraHeaderOrder` for the order of the headers it adds |
| `cookies` | A `Cookie` header |
| `data`, `json`, `files` | A body that you encode (see [Send a request body](#send-a-request-body)) |
| `timeout` | `ContextWithTimeouts` |
| `header_order` | `ContextWithHeaderOrder` |
| `retries` | `ContextWithRetry` |
| `allow_redirects=False` | An `http.Client` over `NewTransport`, or a `CheckRedirect` that returns `http.ErrUseLastResponse` on that client |
| `host_override` | `req.Host` |
| `stream` | Always: the body streams |
| `proxy`, `max_content_size` | Session options only: use another session |

## What the Go package doesn't provide

The Go package covers the session, the transport, cookies, proxies, retries, and WebSocket. It leaves out the parts of the Python package that Go code does differently:

* Body encoding for `data=`, `json=`, and `files=`: `encoding/json`, `net/url`, and `mime/multipart` do it.
* Hooks and the adapters for requests, httpx, and Scrapy: wrap the `http.Client` or its transport instead.
* The async API: use goroutines. A session is safe for concurrent use.
* The command line tool and the module-level functions such as `tamamo.get`.
* Fingerprint tools such as `fingerprint_diff()` and profile export: read `Info(resp).Fingerprint` for what was sent.

Other differences:

* `resp.TLS.PeerCertificates` is empty, because the engine doesn't report the server's certificates.
* Negotiate proxy authentication (`WithProxyAuth("negotiate")`) uses SSPI on Windows. On Linux and macOS it needs a build with cgo, which loads the system's GSSAPI library. A build with `CGO_ENABLED=0` returns an error for Negotiate there. The other schemes work without cgo.
* An `http.Client` over `NewTransport` follows redirects with the rules of `net/http`. Use `Session.Client()` to follow them as the browser does.

The packages `github.com/yokai7482/tamamo/native` (the engine) and `github.com/yokai7482/tamamo/native/third_party/...` (patched copies of the TLS, HTTP/2, and QUIC modules) can be imported, but their APIs can change in any release. Use the package `github.com/yokai7482/tamamo`.

## Examples

The folder [examples/go](https://github.com/yokai7482/tamamo/tree/main/examples/go) is a Go module with two programs, which CI builds and runs against a local server:

* [basic](https://github.com/yokai7482/tamamo/blob/main/examples/go/basic/main.go): a session, GET and POST requests, per-request headers and time limits, cookies, retries, `Info`, and errors.
* [websocket](https://github.com/yokai7482/tamamo/blob/main/examples/go/websocket/main.go): a WebSocket with the browser's handshake, messages, a ping, and closing.

Run them from `examples/go`:

```shell
cd examples/go
go run ./basic
go run ./websocket
```

## Further reading

* [Browser and app profiles](profiles.md): the available profiles and their default headers.
* [Custom TLS fingerprints](custom-tls.md): the options of `CustomTLS`, explained for the Python package.
* [Using proxies](proxies.md): proxy schemes, authentication, and the environment variables.
* [Package documentation](https://pkg.go.dev/github.com/yokai7482/tamamo): every type and function of the Go package.
