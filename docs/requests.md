# Making requests

Send requests with query parameters, form, JSON, and file bodies, custom headers, and per-request cookies, and control how tamamo follows redirects.

## About request methods

`request(method, url, **kwargs)` and the wrapper methods `get`, `head`, `post`, `put`, `patch`, `delete`, and `options` exist on `Session`, on `AsyncSession` (with `await`), and at module level (`tamamo.get(...)` and `await tamamo.aget(...)`).

```python
from tamamo import Session

with Session() as s:
    r = s.request(
        "GET",
        "https://httpbin.org/get",
        params={"q": "tamamo"},
        timeout=10,
    )
    r = s.post("https://httpbin.org/post", json={"name": "tamamo"})
```

The method can be any token, such as `"PROPFIND"` or `"PURGE"`. tamamo sends it in upper case.

## Add query parameters

Pass `params` as a `dict` or a list of pairs. A list of values expands into repeated parameters, and the query is appended to any query string already in the URL. A `str`, or ASCII `bytes`, is appended as it is, already encoded.

```python
from tamamo import Session

with Session() as s:
    r = s.get(
        "https://httpbin.org/get?page=1",
        params={"q": "text", "tag": ["a", "b"]},
    )
    print(r.url)
# https://httpbin.org/get?page=1&q=text&tag=a&tag=b
```

## Send a form

Pass `data` as a `dict` or a list of pairs to send an `application/x-www-form-urlencoded` body. Use a list of pairs to repeat a field.

```python
from tamamo import Session

url = "https://httpbin.org/post"
with Session() as s:
    s.post(url, data={"login": "tamamo", "remember": "1"})
    s.post(url, data=[("tag", "a"), ("tag", "b")])
```

## Send JSON

Pass any JSON-serializable object as `json`. tamamo encodes it without spaces, like `JSON.stringify`, and sets `Content-Type: application/json`.

```python
from tamamo import Session

with Session() as s:
    s.post("https://httpbin.org/post", json={"items": [1, 2, 3]})
    # body: {"items":[1,2,3]}
```

## Send raw bytes or text

Pass `bytes` or `str` as `data`. Bytes get `Content-Type: application/octet-stream` unless you set your own type, and text is sent as UTF-8 without a `Content-Type`.

```python
from tamamo import Session

url = "https://httpbin.org/post"
with Session() as s:
    s.post(url, data=b"\x00\x01binary")
    s.post(url, data="plain text")
    s.post(
        url,
        data=b"PNG-BYTES",
        headers={"Content-Type": "image/png"},
    )
```

The transport computes `Content-Length`; a `Content-Length` that you set for a body is replaced by it, so it goes out once.

## Stream an upload

To send a body while it is read, without holding it in memory, pass an iterator of chunks or a file object opened in binary mode as `data`. The chunks go to the native library one at a time, from a thread of their own: the next chunk is read once the transport has taken the previous one.

```python
from tamamo import AsyncSession, Session

def chunks():
    for part in range(3):
        yield f"part {part}\n".encode()

with Session() as s:
    s.put("https://httpbin.org/put", data=chunks())  # HTTP/1.1: Transfer-Encoding: chunked
    with open("backup.tar", "rb") as f:
        s.put("https://httpbin.org/put", data=f)  # Content-Length: the size from where the file stands

async def main():
    async def produce():
        yield b"a"
        yield b"b"
    async with AsyncSession() as s:
        await s.post("https://httpbin.org/post", data=produce())
```

* An iterator yields `bytes`, `bytearray`, `memoryview`, or `str` (sent as UTF-8). Its length is not known, so over HTTP/1.1 the body is sent with `Transfer-Encoding: chunked`; set `headers={"Content-Length": "..."}` to send it with that length instead. Over HTTP/2 and HTTP/3 the body is a series of DATA frames either way.
* `AsyncSession` also takes an async iterator; it is read on the event loop.
* A file larger than 1 MiB is read in chunks of 1 MiB from where it stands, and its remaining size is the `Content-Length` when the file can seek. A smaller file, a file opened in text mode, and any file in a request with `retries=` are read whole before the request.
* An exception raised by the iterator or the file ends the request and is raised by the call.
* A streamed body is sent once: `retries=` does not apply to an iterator, and a redirect that keeps the body is not followed and returns the redirect response. As in browsers, 307 and 308 keep the body, and so do 301 and 302 for a method other than `POST`, such as `PUT`.
* With a `Content-Length` header, the body must have that length: a longer or a shorter one fails the request over every HTTP version. The header must be a non-negative integer.
* Each streamed body is read on a thread of its own while it is sent, so many uploads at once use as many threads.
* With the `okhttp` and `urlconnection` header styles, a body with a `Content-Length` of 8 MiB or less is read whole before it is sent, as OkHttp and HttpURLConnection send it in one piece.

## Upload files

Pass `files` to send a `multipart/form-data` body. You can pass `data` in the same request, and its fields come before the files.

```python
from tamamo import Session

url = "https://httpbin.org/post"
with Session() as s, open("report.pdf", "rb") as f:
    r = s.post(url, data={"title": "Report"}, files={"file": f})
```

To keep the order of parts or repeat a field name, pass a list of pairs. Each file can be a tuple with a file name, content, a content type, and extra part headers.

```python
from tamamo import Session

url = "https://httpbin.org/post"
jpg, other = b"JPEG-1", b"JPEG-2"
with Session() as s:
    r = s.post(url, files=[
        ("photos", ("a.jpg", jpg, "image/jpeg")),
        ("photos", ("b.jpg", other, "image/jpeg")),
        ("meta", ("meta.json", b'{"v": 1}',
                  "application/json", {"X-Part": "1"})),
    ])
```

For the accepted file values, see [File specifications](#file-specifications), later in this article.

To build a multipart body without sending it, use `encode_multipart()`. It returns the body and the `Content-Type` value with the boundary. `choose_boundary()` returns a new boundary.

```python
from tamamo import encode_multipart

body, content_type = encode_multipart(
    {"a": "1"}, {"file": ("x.txt", b"hi")}
)
```

## Change the session headers

From the first request, a session has the profile's default headers, for Chrome: `User-Agent`, `sec-ch-ua`, `Accept`, `Sec-Fetch-*`, `Accept-Encoding`, and `Accept-Language`. These are the headers the browser sends when it navigates to a page, in the browser's order. Profiles with `header_style="okhttp"` or `"urlconnection"` start with no headers. For the default headers of each profile, see [Browser and app profiles](profiles.md).

Change `s.headers` to change the headers of all following requests. Assigning a value to an existing header keeps its position, and a new header goes to the end.

```python
from tamamo import Session

with Session(client_identifier="chrome_152") as s:
    print(s.headers["user-agent"])     # names ignore case
    s.headers["Accept"] = "application/json"   # same position
    s.headers.update({"X-Token": "abc"})       # added at the end
    del s.headers["Upgrade-Insecure-Requests"]
    s.headers = {"User-Agent": "my-app/1.0"}   # whole new set
```

To see the default headers of a profile without a session, call `tamamo.default_headers("firefox_148")`.

## Set headers for one request

Pass `headers` to change headers for one request only. A header that the session already has keeps its position on the wire and gets the new value, so a request never sends the same header twice. A new header goes after the session headers.

```python
from tamamo import Session

with Session() as s:
    s.get("https://httpbin.org/get", headers={"X-Request-Id": "42"})
```

Because request headers replace the profile's headers in place, you can impersonate a different browser version without changing the header order. `tamamo.profiles.sec_ch_ua(major)` builds the `sec-ch-ua` brand string that Chromium `major` sends.

```python
from tamamo import Session
from tamamo.profiles import sec_ch_ua

ua = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
      "AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/150.0.0.0 Safari/537.36")
with Session(client_identifier="chrome_152") as s:
    r = s.get(
        "https://httpbin.org/headers",
        headers={"sec-ch-ua": sec_ch_ua(150), "user-agent": ua},
    )
```

## Remove a header

Set a header to `None` in the request or session headers to leave it out entirely, including headers that the transport would add on its own.

```python
from tamamo import Session

url = "https://httpbin.org/get"
with Session() as s:
    s.get(url, headers={"User-Agent": None})
    s.get(url, headers={"Accept-Encoding": None})
```

For the headers that `None` does not remove, see [Header removal](#header-removal), later in this article.

## Change the header order

Pass `header_order` to a request or the session to list the headers that go first. Headers not in the list follow in alphabetical order, so list every header to control the full order.

```python
from tamamo import Session

with Session() as s:
    s.get(
        "https://httpbin.org/get",
        header_order=["Accept", "User-Agent"],
    )
```

The headers that went out are in `r.fingerprint["request_headers"]`, a list of pairs in wire order and wire case. For more information, see [Working with responses](responses.md).

## Send cookies with one request

To send cookies with one request without saving them in the session jar, pass `cookies`. For more information, see [Cookies](cookies.md).

## Stop following redirects

A request follows redirects by default. Pass `allow_redirects=False` to get the 3xx response itself.

```python
from tamamo import Session

with Session() as s:
    r = s.get(
        "https://httpbin.org/redirect/2",
        allow_redirects=False,
    )
    print(r.status_code, r.headers["Location"])
```

For how tamamo follows redirects, see [Redirect behavior](#redirect-behavior), later in this article.

## Request parameters

`request()`, the wrapper methods, and the module-level functions accept these keyword parameters, which the `RequestOptions` typed dictionary describes for type checkers. An unknown parameter raises `TypeError` with a hint, for example `verify is a session option ... pass it to Session()`. The module-level functions also accept the session parameters; for more information, see [Send a single request without a session](sessions.md#send-a-single-request-without-a-session).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `params` | `dict` or other mapping, list or other iterable of pairs, `str`, or `bytes` | `None` | Query string. Lists of values expand (`{"a": [1, 2]}` becomes `a=1&a=2`), a `None` value is left out, and the pairs are appended to an existing `?`. A `str` or `bytes` is appended as it is. |
| `data` | `dict` or other mapping, list or tuple of pairs, `bytes`, `bytearray`, `memoryview`, `str`, or an open file | `None` | Body: a form, raw bytes, text, or the content of a file. In a form, a `None` value is left out. See [Request body encoding](#request-body-encoding). |
| `json` | Any JSON-serializable object | `None` | JSON body with `Content-Type: application/json`. Takes precedence over `data`. |
| `files` | `dict` or list of pairs | `None` | Files for a `multipart/form-data` body. |
| `headers` | `dict` or list of pairs | `None` | Headers for this request on top of the session headers. `None` as a value removes a header. |
| `cookies` | `dict`, list of dicts, `CookieJar`, `http.cookiejar.CookieJar`, or list of cookies | `None` | Cookies for this request only. They do not go into the session jar. From a jar (yours, or the one of `requests`, `httpx`, or `curl_cffi`) or a list of cookies (dicts in a browser export format, `http.cookiejar.Cookie`, or `JarCookie` objects), the request gets the cookies for its URL; a dict without a `domain` goes to any URL. |
| `timeout` | `float`, `tuple` or list of two, `TimeoutConfig`, or `None` | Session timeout | Replaces the session timeout. See [Timeouts, retries, and errors](timeouts-and-errors.md). |
| `proxy` | `str` | The session's route | A proxy for this request and all its redirects; `no_proxy` does not apply to it. `""` sends the request directly, even when the session or the environment has a proxy. See [Using proxies](proxies.md). |
| `allow_redirects` | `bool` | `True` | Follow redirects. |
| `header_order` | `list[str]` | Session header order | Header order for this request. |
| `host_override` | `str` | `None` | Value of the `Host` header (`:authority` for HTTP/2 and HTTP/3); a name that is not ASCII is sent in its IDNA form (`xn--...`). The connection, Server Name Indication (SNI), and certificate verification use the host from the URL. A `Host` header that you set wins over it. It goes to every redirect to the host and port of the request URL. A value that is not a host name or address with an optional port, such as `a b`, `a/b`, or `example.com:0`, raises `InvalidRequestError`. |
| `stream` | `bool` | `False` | Return the response when the headers arrive, and read the body later. |
| `max_content_size` | `int` | Session limit | Limit on the decompressed body for this request. |
| `retries` | `int` or `Retry` | Session retries | Replaces the session's retries for this request. |

An invalid URL raises `InvalidRequestError` (`kind="invalid_request"`, `stage="request"`) before any network access. A URL is invalid when its scheme is not `http://` or `https://`, it has no host, or it has an invalid port or control characters. An invalid method or header also raises `InvalidRequestError`.

## Request body encoding

The type of `data` or `json` sets the default `Content-Type` and the encoding of the body.

| Body | Default `Content-Type` | Encoding |
|---|---|---|
| `json=` | `application/json` | `json.dumps` without spaces, like `JSON.stringify` |
| `data=` as a `dict` or list of pairs | `application/x-www-form-urlencoded` | `urlencode(doseq=True)` |
| `data=` as `bytes`, `bytearray`, or `memoryview` | `application/octet-stream`, none in okhttp style | As is |
| `data=` as `str` | None | UTF-8 |
| `data=` as an open file | As for its content: `bytes` or `str` | Its content: a binary file larger than 1 MiB is read in chunks while it is sent (see [Stream an upload](#stream-an-upload)); a smaller one, or one in a request with `retries=`, is read once before the request, so a retry sends it again; a file opened in text mode is decoded with its encoding and sent as UTF-8 |
| `data=` as an iterator of chunks | `application/octet-stream`, none in okhttp style | Its chunks as they come, `str` as UTF-8 (see [Stream an upload](#stream-an-upload)) |
| `files=` | `multipart/form-data` with the boundary | Multipart parts |

A `data` of another type raises `InvalidRequestError` before any network access, as does a `data` that is not a form in a request with `files`.

A `Content-Type` that you set always takes precedence over the default. `headers={"Content-Type": None}` removes the default for `bytes`. A form, JSON, and multipart always get their type, because without it the server cannot parse the body. The `requests` library behaves the same way.

## File specifications

`files` accepts the same file values as the `requests` library.

| Value | File name | Part `Content-Type` |
|---|---|---|
| `bytes`, `str`, a buffer such as `bytearray` or `memoryview`, or an open file | The base name of the open file's `name`, `str` or `bytes`, unless it starts with `<` or ends with `>`, as `<stdin>` does. Otherwise, the field name. | By extension (`mimetypes`) |
| `(name, content)` | `name` | By extension |
| `(name, content, type)` | `name` | `type` |
| `(name, content, type, headers)` | `name` | `type`, plus the extra part headers |

* `files` and `data` can be passed together. The `data` fields come first.
* Lists of pairs keep the order of parts and allow repeated names.
* `str` content is encoded as UTF-8, and an `int` is sent as its text, as in requests. Any buffer, such as `bytearray`, `memoryview`, or `array.array`, is sent as its bytes.
* Field names, file names, and the names of `data` fields can be `str`, `bytes` in UTF-8, as in requests, or numbers, which are sent as their text. Quotes, CR, and LF in names are escaped, as browsers do.
* A field or file that cannot be encoded raises `InvalidRequestError` that names it, such as `files=: the file 'f': ...` or `data= with files=: the field 'a': ...`.
* The boundary has the same form as Chrome's: `----WebKitFormBoundary` and 16 hex characters.

## Header rules

These rules apply to session headers and request headers.

### Case

`s.headers` and the result of `default_headers()` for any profile are `Headers` objects. `Headers` is a subclass of `dict` in which every operation (`[]`, `get`, `in`, `del`, `pop`, `setdefault`, `update`, `|`, and `|=`) ignores case.

A name keeps the spelling it was first added with. `h["user-agent"] = ...` replaces the value of `User-Agent` without changing its spelling or position.

Over HTTP/1.1, names go out spelled as they are in the dict. A browser profile writes `User-Agent`, but `sec-ch-ua`, and a Safari profile writes `Sec-Fetch-Dest`. HTTP/2 and HTTP/3 send the names in lower case, because the protocols require it.

### Header removal

`None` removes a header, including the headers that the transport adds:

* `Accept-Encoding` and `priority`, which the network layer adds
* The okhttp-style defaults `User-Agent: okhttp/4.12.0`, `Connection`, and `Accept-Encoding`

As in the `requests` library, some headers stay:

* `Content-Type` for a form, JSON, and multipart is still sent.
* `{"Cookie": None}` removes only your `Cookie` header. Cookies from the jar are still sent.
* `Host` and `Content-Length` are always sent.

### The Host header

A `Host` header that you set, in any spelling, replaces the one that tamamo adds, and over HTTP/2 and HTTP/3 it is the `:authority`. It wins over `host_override`. It changes only what the server sees: the connection, the TLS server name, the certificate check, the request to an HTTP proxy, and the cookies use the host of the URL. A redirect to the same host and port keeps the header, whether the `Location` is relative or absolute, and so does a later redirect back to them. A redirect to another host or port sends the name of that host. `host_override` follows the same rule. curl compares only the host name, so it keeps the header on a redirect to another port or from `http://` to `https://`, and okhttp keeps it on every redirect. tamamo sends the new host's name on such a redirect with every header style. A value that is not a host name or address with an optional port, such as `a b`, `a/b`, a name with `%`, `<`, or `>`, or a port of 0 or above 65535, raises `InvalidRequestError` before the request is sent.

### Header validation

A header name must be an RFC 9110 token, and a value must not contain control characters. Tab and non-ASCII characters are allowed. Otherwise, the request raises `InvalidRequestError` before it is sent.

Over HTTP/2 and HTTP/3, you cannot send `Connection` (except `keep-alive` and `close`, which the transport leaves out), `Upgrade`, or `Transfer-Encoding` (except `chunked`). These headers also raise `InvalidRequestError`, and the connection stays usable.

### Header order

* Without `header_order`, headers go out in dict order: session headers first, then new headers from the request. Firefox and Tor Browser profiles are an exception: `Content-Type`, `Content-Length`, `Origin`, `Alt-Used`, `Referer`, and `Cookie` go where Firefox sends them. So are Chromium profiles (Chrome, Edge, Brave, and Opera): `Content-Length`, `Cache-Control`, `Origin`, `Content-Type`, `Referer`, and `Cookie` go where Chromium of the profile's version sends them. For more information, see [Browser profiles](profiles.md#browser-profiles). Safari 16 and 17 on iOS, Safari 18 and later, Chrome on iOS, and URLSession profiles are the other exception: they put their headers in the order of their client, and other headers after them. For more information, see [Safari and app profiles](profiles.md#safari-and-app-profiles).
* `header_order=[...]` on the session or the request sets the order explicitly. Headers not in the list come after the listed ones, in alphabetical order. To control the full order, list every header.
* Over HTTP/1.1, `Host` goes first, as in all browsers, unless you put it elsewhere in `header_order`.
* The transport adds its own fields where the browser puts them: `Content-Length`, `Cookie`, `priority` for Chromium (last over HTTP/2 and HTTP/3), for URLSession on iOS 26 and 27, and for Safari 16 and 17 over HTTP/3 (where these clients put it, see [Safari and app profiles](profiles.md#safari-and-app-profiles)), and `te: trailers` for Firefox over HTTP/2. To leave out a `priority` that the transport adds, set `Priority` to `None`. The default headers of Safari 18 and later, Chrome on iOS, and newer Firefox and Tor Browser profiles carry `Priority` themselves. If you remove it from the session headers, or replace them with headers that lack it, no `Priority` is sent on any protocol.
* If `Accept-Encoding` is in neither the session nor the request, the transport adds `Accept-Encoding: gzip, deflate, br` (`gzip` in okhttp style). To leave it out, pass `{"Accept-Encoding": None}`. The response is decompressed automatically.
* The transport does not add `User-Agent` on its own, except in okhttp style. If you remove it from the session, it is not sent.

## URLs

A URL is read as browsers and okhttp read it:

* Tabs are removed, and so are spaces and control characters at the ends. A newline raises `InvalidRequestError`.
* In an `http://` or `https://` URL, a backslash before the query or fragment is a slash, so `http://example.com\a` is `http://example.com/a`. The proxy rules and the cookies see the URL in this form too.
* Dot segments are removed, escaped ones such as `%2e%2e` too, so `/a/../b/%2e%2E/c` is sent as `/c`. A URL without a path has the path `/`, so `http://example.com?a=1` is `http://example.com/?a=1` in `Response.url`, as in requests.
* A host name that is not ASCII is mapped and encoded by IDNA (UTS #46), as in requests, and its letters are lowercased. An IPv6 address is written in its short form, the port as a number, and the default port is left out, so `http://[0:0:0:0:0:0:0:1]:080/` is `http://[::1]/` in `Response.url`. An IPv4-mapped address, such as `[::ffff:127.0.0.1]`, is written in hexadecimal, `[::ffff:7f00:1]`, as browsers write it. In okhttp style, it is the IPv4 address, `127.0.0.1`, as okhttp's `HttpUrl` holds it (see [okhttp HTTP layer details](profiles.md#okhttp-http-layer-details)).

tamamo reads two forms differently from browsers:

* Two slashes come before the host name: `http:/example.com/` and `http:///example.com/` raise `InvalidRequestError`, as in requests. Browsers and okhttp read both as `http://example.com/`. A `Location` is read as browsers read it (see [Redirect behavior](#redirect-behavior)).
* A host in a short or hexadecimal IPv4 form, such as `127.1` or `0x7f.0.0.1`, is a host name, as in okhttp's `HttpUrl`. The `Host` header, the proxy rules, and the cookies use it in lower case. tamamo looks it up as a name, so the result depends on the system. On Windows, the lookup fails with `no such host`. Browsers read it as the address `127.0.0.1`.

The path and query are sent percent-escaped, as browsers send them: in the query, a space, `"`, `'`, `<`, `>`, and the bytes of a character that is not ASCII; in the path, these except `'`, and `\`, `^`, `` ` ``, `{`, `|`, and `}`. requests escapes the same characters, except `'` in the query, and it escapes `\`, `^`, `` ` ``, `{`, `|`, and `}` in the query too. A percent-escape is sent as it is, so `%2F` stays `%2F`. A `%` that does not start one is sent as it is in the query, and as `%25` in the path, as requests sends it; browsers and okhttp send it as it is in both. requests sends it as `%25` in the query too, and then escapes the other `%` of that path or query as well, so `%2F` becomes `%252F`.

## Redirect behavior

A request follows at most 20 redirects, like a browser that follows the Fetch standard. The 21st redirect raises `TooManyRedirects`.

Some rules below depend on the header style. With `header_style="okhttp"`, a request follows the okhttp rules. With `header_style="urlconnection"`, it follows the urlconnection rules. With `header_style="raw"`, the default of the other profiles, it follows the browser rules. The okhttp and urlconnection profiles use their own style by default.

Every header style follows 301, 302, 303, 307, and 308 with a `Location`, with these exceptions: the urlconnection rules follow 307 and 308 only after `GET` and `HEAD` and do not follow a redirect between `http://` and `https://`, and the okhttp and urlconnection rules return a redirect that okhttp cannot follow, such as one to `ftp://`, as the response. The okhttp and urlconnection rules also follow a 300 response with a `Location` as a 302, as okhttp and HttpURLConnection do. With the browser rules, a 300 is the response, as in browsers and requests. Other 3xx responses, such as 304, and a 3xx response without a `Location` are the response with every header style.

With the browser rules, the method of the next request is chosen as in browsers:

| Status code | Method and body of the next request |
|---|---|
| 301, 302 | `POST` becomes `GET` without a body. Other methods are kept with the body, except that `GET` and `HEAD` lose their body. |
| 303 | Every method except `GET` and `HEAD` becomes `GET` without a body. `GET` and `HEAD` lose their body. |
| 307, 308 | The method and body are kept. |

With the okhttp rules, 300, 301, 302, and 303 turn every method except `GET`, `HEAD`, and `PROPFIND` into `GET` without a body. `PROPFIND` keeps its method and body. 307 and 308 keep the method and body.

With the urlconnection rules, 300, 301, 302, and 303 turn the methods that can have a body in HttpURLConnection's okhttp 2.7.5 code into `GET` without a body: `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, `PROPPATCH`, `REPORT`, `MKCOL`, and `LOCK`. `PROPFIND` keeps its method and body, with the form `Content-Type` instead of yours. Other methods, such as `TRACE`, keep the method, the body, and the headers. 307 and 308 are followed only after `GET` and `HEAD` (see [Send requests like HttpURLConnection](profiles.md#send-requests-like-httpurlconnection)).

* When the method changes, `Content-Type`, `Content-Encoding`, `Content-Language`, `Content-Location`, `Content-Length`, and `Origin` are dropped together with the body, as in Chromium, and so is `Transfer-Encoding`. They stay dropped on the redirects after it, and a 307 or 308 after it sends no body. With the okhttp and urlconnection rules, only `Content-Type`, `Content-Length`, and `Transfer-Encoding` are dropped, as okhttp drops them. A 301, 302, or 303, and with the okhttp and urlconnection rules a 300, drops the body of a `GET` or `HEAD` request, which browsers and okhttp cannot send, and these headers with it. A redirect that keeps the method keeps your `Content-Type`, unless it drops a body. The urlconnection rules replace it with the form `Content-Type` on `PROPFIND`.
* `Referer` is not added on redirects, with any header style. A `Referer` that you set goes as is to every redirect, also to another host or from `https://` to `http://`, as in the `requests` library, okhttp, and HttpURLConnection. Browsers apply the referrer policy again on each redirect.
* On a move to another host, port, or scheme, `Authorization` and your `Cookie` header are dropped, so they do not go in clear text from `https://host:8443/` to `http://host:8443/`. A move from `http://host/` to `https://host/` drops them too, as in browsers; requests keeps `Authorization` there. A subdomain of the original host with the same scheme and port counts as the same host, and so does the same host and port written in another form, such as `[0:0:0:0:0:0:0:1]` for `[::1]`, the `xn--` form of a name, or `:080` for `:80`. Once dropped, they stay dropped for the rest of the redirects, even back on the original host, as in Go. With the okhttp and urlconnection rules, `Authorization` is dropped as okhttp drops it: on a move to another host, a subdomain too, or to another port or scheme, and is not sent again, even back on the original host. okhttp keeps your `Cookie` header on every host, but the okhttp rules drop it as the browser rules above do. The urlconnection rules, like HttpURLConnection, keep it on every host and return a redirect to another scheme as the response. Cookies from the jar are selected again for the new address.
* Every redirect uses the profile's TLS and HTTP/2 parameters, including moves between `http://` and `https://`.
* Each redirect takes the route of its own URL: `no_proxy`, `NO_PROXY`, and the `HTTP_PROXY` or `HTTPS_PROXY` of its scheme apply again, unless the request has its own `proxy=`. A redirect to a URL whose route cannot carry the request, such as an `https://` URL through an HTTP proxy with `http_version="3"`, raises `SessionConfigurationError`, as the same request to that URL does. For more information, see [Bypass the proxy for some hosts](proxies.md#bypass-the-proxy-for-some-hosts).
* Your `Proxy-Authorization` header is dropped on every redirect. A user name and password in the `Location` are not sent, as in browsers and okhttp. Those of the request URL go as `Authorization: Basic` to the URL and to a redirect to the same scheme, host, and port, as in requests. A redirect to another host, a subdomain too, or to another port or scheme drops them for the rest of the redirects; requests keeps them on a move from `http://host/` to `https://host/`. A user name without a password, as in `http://user@example.com/`, and an empty user name and password, as in `http://:@example.com/`, send no `Authorization`, as in requests. An `Authorization` header that you set, in any letter case, such as `authorization`, is sent instead of them; requests sends the `Basic` header instead of yours.
* The `Location` is read as a request URL is read (see [URLs](#urls)), and so are its path and query escaped. A redirect to a URL that browsers refuse raises `InvalidRequestError` and is not retried: a `Location` that cannot be parsed, such as `http://a%20b/`, a host name with `%`, `<`, or `>`, a port of 0 or above 65535, or an IPv6 address with a zone other than the address of the request. So does a redirect to a scheme other than `http` or `https`, such as `ftp://`, or to a URL without a host name, such as `http://:8080/`. A `Location` of that address, relative or absolute, with the zone of the request or without a zone, keeps the zone of the request URL. Servers write the address without the zone. Another zone of that address raises `InvalidRequestError` too. The `Host` header has no zone, as RFC 6874 requires. With the okhttp and urlconnection rules, a redirect that okhttp cannot follow, such as one with such a port, is the response. A `Location` without a path, such as `http://example.com?a=1`, has the path `/`, in `Response.url` and `r.history` too.
* A `Location` without a fragment gets the fragment of the URL that redirects to it, as RFC 9110 requires and as browsers and requests do. A redirect of `http://example.com/a#top` to `/b` ends at `http://example.com/b#top`. The URLs in `r.history` follow the same rule. A `Location` with an empty fragment, such as `/b#`, has no fragment, and neither do the redirects after it. Browsers and okhttp keep the empty fragment, and requests gives it the fragment of the URL that redirects to it. With the okhttp and urlconnection rules, the new URL has only the fragment of the `Location`, as with okhttp's `HttpUrl.resolve()`. A fragment is never sent.
* Cookies set on any redirect go into the jar.
* The redirects that were followed are in `r.history`.

## Further reading

* [Sessions](sessions.md)
