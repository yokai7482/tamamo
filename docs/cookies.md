# Cookies

Store, send, and inspect cookies, and move them between sessions, files, browsers, and other HTTP clients. Every session keeps its cookies in a `CookieJar` that follows browser rules.

## About the cookie jar

All session cookies are stored in `s.cookies`, a `CookieJar` object. It is the only cookie store: each request gets a snapshot of it. On every request, including each redirect, the native layer selects cookies according to RFC 6265 and returns only the changes. The changes are visible in `s.cookies` right away.

```python
from tamamo import Session

with Session() as s:
    # Set-Cookie on a redirect goes into the jar
    s.get("https://httpbin.org/cookies/set?session=abc")
    print(s.cookies["session"])
    # abc
    print(s.get("https://httpbin.org/cookies").json())
    # {'cookies': {'session': 'abc'}}
```

A `CookieJar` can be used from several threads and from several `AsyncSession` tasks at once. It supports `copy.deepcopy` and `pickle`.

## Which cookies tamamo sends

A cookie is sent to a URL only if it meets all of these conditions:

* Domain: A cookie without a `Domain` attribute (host-only) is sent only to the host that set it. A cookie with `Domain=example.com` is sent to `example.com` and all its subdomains. Domains are compared without case, in the form that the connection uses: a name that is not ASCII is encoded by IDNA, so a cookie for `bücher.example` is stored with the domain `xn--bcher-kva.example` and is sent to both spellings of the name. A `Domain` attribute that is not ASCII, such as `Domain=bücher.example`, is encoded in the same way, as Chrome and okhttp encode it. An IPv6 address matches in any of its forms: a cookie for `::1` is sent to `[0:0:0:0:0:0:0:1]`. The host is the one in the URL, even if the request sets a `Host` header; the `requests` library and curl use the `Host` header instead.
* Path: The request path starts with the cookie's `Path`, compared by segments. `/a` matches `/a/b`, but not `/ab`. A cookie whose path does not start with `/` is never sent.
* Secure: A cookie with `Secure` is sent only over `https://`. If it was set over `http://`, it is stored but not sent over `http://`.
* Expiry: The cookie has not expired. A cookie without `Expires` or `Max-Age` lives until the end of the session.

The order in the `Cookie` header is the same as in browsers: cookies with a longer path first, and for equal paths, older cookies first.

## Which cookies a server can set

tamamo applies browser rules to the cookies that a server sets:

* A cookie for another domain is dropped. For example, a response from `a.com` with `Domain=b.com` is dropped.
* A cookie for a public suffix, such as `Domain=com`, `co.uk`, or `github.io` in the Mozilla Public Suffix List, is dropped, as in browsers. For the suffix host itself, the cookie becomes host-only.
* A `Domain` that ends with a dot, such as `Domain=example.com.`, is ignored, as okhttp ignores it, and the cookie becomes host-only. Chrome drops such a cookie. A cookie whose `Domain` ends with a character that IDNA maps to a dot, such as `Domain=example.com。`, is dropped, as okhttp and Chrome drop it.
* A cookie with `Domain=` on an IP address becomes host-only. The address can be written in brackets, as in `Domain=[::1]`, and in any of its forms, as okhttp takes it; Chrome takes it only in the form of the URL, such as `[::1]`.
* A cookie with `Max-Age=0` or an `Expires` date in the past is removed from the jar.

## Set a cookie

To set a cookie for a domain, call `set()` with `domain`. To set a cookie for any host, assign it by name.

```python
from tamamo import Session

with Session() as s:
    # No domain: sent to any host
    s.cookies["token"] = "x"
    # example.com and its subdomains
    s.cookies.set("sid", "1", domain="example.com")
    # example.com only
    s.cookies.set("sid", "1", domain="example.com",
                  host_only=True)
    s.cookies.set("pref", "dark", domain="example.com",
                  path="/app", secure=True, http_only=True,
                  same_site="Lax",
                  expires=2051222400)   # Unix time in seconds
```

A cookie without a domain behaves as in the `requests` library: it is sent to any host. If a cookie with the same name and a matching domain exists for the host, that cookie is sent instead.

The `domain` of `set()` and of the other methods is compared in the same form: the case of a name or an address, a leading or trailing dot, a port, and the brackets of an IPv6 address do not matter, so `domain="Example.COM.:443"` is `example.com`. An IPv6 address is in its short form, with an IPv4-mapped address as `::ffff:1.2.3.4`. Its zone, an interface name, keeps its case: `fe80::1%Eth0` is not `fe80::1%eth0`. You can write the zone escaped in brackets, as in a URL, such as `[fe80::1%25Eth0]`, or as it is without them, such as `fe80::1%Eth0`, and the jar stores it as `fe80::1%Eth0`. A jar of requests or httpx, which is an `http.cookiejar` jar, lowercases the domains that it takes from responses, zones too, so its cookies of `[fe80::1%25Eth0]` are those of `fe80::1%eth0` in tamamo. A domain that names no host, such as `.`, `:443`, `a b`, `a/b`, `[::1]x`, `example.com:http`, a name that IDNA maps to one, such as `a／b.example`, or a name with an empty label or a label longer than 63 bytes, such as `a..example`, raises `ValueError` in `set()` and `update()`, whatever the cookies come from. A lookup by such a domain, or by one that is not a `str`, with `get()`, `get_cookie()`, `remove()`, `clear_domain()`, or `to_dict(domain=)`, finds nothing, as `RequestsCookieJar.get()` does.

`s.cookies[name] = value` changes the value of an existing cookie with this name and path `/`. If there are several, the one with the longest domain changes. If there is none, tamamo creates a cookie without a domain.

A cookie without a domain differs from a cookie that a server sets. A server can override it with its own cookie for the host, but cannot delete it with `Max-Age=0`, because deletion applies only to the cookies of its host. The `requests` library behaves the same way. To delete such a cookie, call `s.cookies.remove(name)`.

## Send cookies with one request

Pass `cookies` to send cookies with one request only. They are added to the cookies from the session jar and replace session cookies with the same name. They do not go into the jar unless the server sets them in the response.

```python
from tamamo import Session

with Session() as s:
    s.get("https://httpbin.org/cookies", cookies={"temp": "1"})
```

`cookies` accepts a `dict`, a cookie jar of tamamo, requests, httpx, or curl_cffi, or a list of cookies: dicts such as `{"name": ..., "value": ...}`, `http.cookiejar.Cookie` objects, or `JarCookie` objects. From a jar or a list, tamamo sends the cookies that a jar sends to the request URL, by domain, path, `Secure`, and expiry; a cookie without a domain goes to any host.

A `Cookie` header that you set yourself, such as `headers={"Cookie": "a=1"}`, is sent as is, and cookies from the jar are appended to the same header: `Cookie: a=1; sid=...`. On a redirect to another host, port, or scheme, tamamo removes your header for the rest of the redirects and selects cookies from the jar again for the new address. A subdomain of the original host, with the same scheme and port, counts as the same host. In urlconnection style, your header goes to every host, as in HttpURLConnection. For details, see [Redirect behavior](requests.md#redirect-behavior). In most cases, `cookies=` or `s.cookies.set(...)` is more convenient.

## Save cookies to a file

Call `save()` to write every cookie with all its attributes (domain, path, expiry, `Secure`, `HttpOnly`, `SameSite`, and host-only) to a file. `CookieJar.from_file()` reads the file into a new jar.

```python
from tamamo import CookieJar, Session

with Session() as s:
    s.get("https://httpbin.org/cookies/set?a=1")
    s.cookies.save("cookies.json")

jar = CookieJar.from_file("cookies.json")
with Session(cookies=jar) as s:
    print(s.get("https://httpbin.org/cookies").json())
    # {'cookies': {'a': '1'}}
```

A path that ends in `.txt` gets the Netscape `cookies.txt` format, and any other path gets JSON. To choose the format, pass `format="json"` or `format="netscape"`. For the differences, see [Cookie file formats](#cookie-file-formats), later in this article.

`save()` leaves out expired cookies and replaces the file atomically, so a crash never leaves half a file. `path` can also be an open text file.

## Load cookies from a file

To add the cookies of a file to an existing jar, call `load_file()`. `load_file()` recognizes the format by the content, so it reads the exports of other tools as well as files written by `save()`.

```python
from tamamo import Session

with Session() as s:
    s.cookies.load_file("cookies.txt")
```

`load_file()` and `CookieJar.from_file()` read these sources:

* Browser extensions: Cookie-Editor, EditThisCookie, and "Get cookies.txt"
* Playwright: `context.storage_state()` or `context.cookies()`, where `expires: -1` is a session cookie
* Puppeteer (`expires`) and Selenium (`expiry`)
* Netscape `cookies.txt` from curl (`-b` and `-c`), wget, yt-dlp, and the `http.cookiejar.MozillaCookieJar` class of the Python standard library
* JSON with keys in snake_case, such as `http_only`, `host_only`, and `same_site`

A JSON file can hold a list of cookies, an object with a `cookies` list, or an object that maps names to values. An expiry can be in seconds, in milliseconds, or an HTTP or ISO 8601 date. `0` or a negative value means a session cookie.

## Import cookies from a browser

Export the cookies with a browser extension such as Cookie-Editor, and pass the exported list to `CookieJar()`.

```python
import json
from tamamo import CookieJar, Session

with open("cookies.json", encoding="utf-8") as f:
    exported = json.load(f)

with Session(cookies=CookieJar(exported)) as s:
    s.get("https://httpbin.org/cookies")
```

`export()` returns the same format, so you can keep cookies in memory and move them to another session.

```python
from tamamo import CookieJar, Session

with Session() as s:
    s.get("https://httpbin.org/cookies/set?session=abc")
    saved = s.cookies.export()

with Session(cookies=CookieJar(saved)) as s:
    print(s.cookies.to_dict())
    # {'session': 'abc'}
```

## Copy cookies from another HTTP client

`update()` and the `CookieJar` constructor accept an `http.cookiejar.CookieJar`, which the `requests`, curl_cffi, and httpx libraries use. The cookies keep their domains and paths.

```python
import requests
from tamamo import Session

rs = requests.Session()
rs.get("https://httpbin.org/cookies/set?a=1")

with Session() as s:
    s.cookies.update(rs.cookies)
```

## Find cookies in a response

A response shows cookies in three places:

* `r.cookies`: A `dict` of cookies for the final URL after the exchange: the matching session and request cookies plus the cookies set by responses, minus deleted ones.
* `r.history[i].cookies`: Only the `Set-Cookie` cookies of that redirect.
* `r.headers["Set-Cookie"]`: The raw headers of the last response.

## CookieJar methods

`CookieJar(initial=None)` creates a jar. `initial` accepts anything that `update()` accepts.

| Method | Description |
|---|---|
| `CookieJar.from_file(path, *, format=None)` | Class method. A new jar with the cookies of a JSON or `cookies.txt` file. |
| `jar[name]` | The value. With several cookies of the same name, the one with the longest domain. Expiry is not checked, so you can read an expired cookie, although it is not sent. Raises `KeyError` if there is no such cookie. |
| `jar.get(name, default=None, domain=None, path=None)` | Same as `jar[name]`, but returns `default` if there is no such cookie. `domain` and `path` choose among cookies of the same name, as in `RequestsCookieJar.get()`. If several still match, the one with the longest domain is returned; requests raises `CookieConflictError` instead. |
| `name in jar` | Whether there is a cookie with this name. |
| `jar[name] = value` | See [Set a cookie](#set-a-cookie), earlier in this article. |
| `jar.set(name, value, *, domain="", path="/", expires=None, secure=False, http_only=False, same_site=None, host_only=False)` | With `domain`: Adds or replaces the cookie with the same `(name, domain, path)`. Without `domain`: Changes the value of an existing cookie with this name and path (the one with the longest domain), and of the other arguments only `expires` applies. If there is none, creates a cookie without a domain. `path=""` is `/`, as in `get()`, `get_cookie()`, and `remove()`. |
| `jar.update(values, *, domain="")` | Adds several cookies with all their attributes. `values` is a `dict` (each cookie set like `set(name, value, domain=domain)`), another `CookieJar`, an `http.cookiejar.CookieJar`, or a list of dicts in an export format, `JarCookie` objects, or `http.cookiejar.Cookie` objects. A dict without `domain` gets `domain`. A `str` raises `TypeError`. A domain that names no host raises `ValueError`, and then no cookie is added. A host-only cookie that `http.cookiejar` stores as `localhost.local` is taken as the cookie of `localhost`, and one stored as `[::1].local` as the cookie of `::1`. A cookie with `Domain=localhost.local` or `Domain=[::1].local`, which `http.cookiejar` sends to the host but not to its subdomains, is taken as a host-only cookie of the host too. Other names that end in `.local`, such as `printer.local`, stay as they are. |
| `jar.load(header, *, domain="")` | Parses a `Cookie` header value such as `"a=1; b=2"`. |
| `jar.remove(name, *, domain=None, path=None)` | Deletes cookies. Without `domain` and `path`, deletes all cookies with this name. |
| `jar.clear_domain(domain)` | Deletes the cookies with this domain. Subdomain cookies stay. |
| `jar.for_url(url)` | The `list[JarCookie]` that a request to `url` sends, in header order. The URL is read as a request reads it, so `http://a.example\@b.example/` is a URL of `a.example` (see [URLs](requests.md#urls)). An IPv4-mapped address is read as browsers read it. In okhttp style, a request sends the cookies of both `127.0.0.1` and `::ffff:127.0.0.1`, so call `for_url()` with each form. |
| `jar.to_dict(*, url=None, domain=None)` | Name to value. With `url`, by all the rules. With `domain`, by host only. Without arguments, all unexpired cookies. |
| `jar.get_cookie(name, *, domain=None, path=None)` | An `http.cookiejar.Cookie`, or `None`. `domain` and `path` work as in `get()`. |
| `jar.export(*, format="json", expired=True)` | A list of dicts for saving. With `format="netscape"`, the `cookies.txt` text. With `expired=False`, leaves out expired cookies. |
| `jar.save(path, *, format=None)` | Writes the cookies to a file or an open text file. |
| `jar.load_file(path, *, format=None)` | Adds the cookies of a file or an open text file. |
| `len(jar)` | The number of cookies. |
| `for c in jar` | Iterates over `JarCookie` objects. |

`format` accepts `"json"` or `"netscape"`. Any other value raises `ValueError`.

## JarCookie fields

`JarCookie` is a dataclass that describes one cookie in the jar.

| Field | Type | Default | Description |
|---|---|---|---|
| `name` | `str` | Required | Cookie name. |
| `value` | `str` | Required | Cookie value. |
| `domain` | `str` | `""` | Cookie domain, in lower case and, for a name that is not ASCII, in its IDNA form (`xn--...`). `""` means the cookie is sent to any host. |
| `path` | `str` | `"/"` | Cookie path. An empty path means `/`. Any other path without a leading `/` matches no request. |
| `expires` | `float` or `None` | `None` | Expiry as Unix time in seconds. `None` means a session cookie. |
| `secure` | `bool` | `False` | Send only over `https://`. |
| `http_only` | `bool` | `False` | The `HttpOnly` attribute. |
| `same_site` | `str` or `None` | `None` | `"Lax"`, `"Strict"`, `"None"`, or `None`. |
| `host_only` | `bool` | `False` | Send only to `domain`, not to its subdomains. |

## Cookie file formats

`save()`, `export()`, `load_file()`, and `CookieJar.from_file()` support two formats.

| Format | Selected by | Contents |
|---|---|---|
| JSON | Default for `save()` and `export()` | The list that `export()` returns, in the format of browser extensions such as Cookie-Editor and EditThisCookie: `name`, `value`, `domain`, `path`, `expirationDate`, `secure`, `httpOnly`, `sameSite`, and `hostOnly`. Keeps every attribute. |
| Netscape `cookies.txt` | A path that ends in `.txt`, or `format="netscape"` | The format of curl, wget, and yt-dlp. Has no `SameSite`. Cookies without a domain, and cookies with a tab or line break, are not written. |

## Further reading

* [Making requests](requests.md)
* [Sessions](sessions.md)
* [Working with responses](responses.md)
