# Browser and app profiles

A profile makes a session look like a specific browser or app on the wire. This page helps you choose a profile, set the platform, adjust the default headers, and look up every profile that tamamo ships.

## About profiles

You select a profile with the `client_identifier` parameter of `Session` or `AsyncSession`. The profile sets everything the server sees of the client before the first byte of the response:

* TLS ClientHello: cipher suites, extensions and their order, groups and key shares, Application-Layer Protocol Negotiation (ALPN), GREASE, and Encrypted Client Hello (ECH).
* HTTP/2: SETTINGS, WINDOW_UPDATE, priorities, and the pseudo-header order.
* HTTP/3 and QUIC, for 81 profiles: the ClientHello inside QUIC, transport parameters, the layout of Initial packets, SETTINGS, and QPACK.
* Default headers and the HTTP layer: browser style or okhttp style.

The default profile is `Profiles.LATEST_CHROME`, which is `"chrome_160"`. An unknown identifier raises `SessionConfigurationError` before any network access, and the message suggests similar names: `unknown client_identifier 'chrome_15'; did you mean: chrome_152, chrome_150, chrome_105`.

If no profile matches the client you need, you can describe the ClientHello yourself. For more information, see [Custom TLS fingerprints](custom-tls.md).

## Choose a profile

Pick the profile that matches the client your traffic should look like.

| You need | Profile |
| --- | --- |
| Desktop Chrome | `chrome_160` (default), `chrome_152`, or an older `chrome_*` |
| Edge, Brave, or Opera | `edge_159`, `brave_159`, `opera_142` |
| Firefox | `firefox_162`, `firefox_161`, or an older `firefox_*` |
| Safari on an iPhone | `safari_ios_27_2`, `safari_ios_26_7`, `safari_ios_16_7`, or an older `safari_ios_*` |
| Safari on a Mac | `safari_macos_27_2`, `safari_macos_26_6`, `safari_macos_26_6_on_15` (Safari 26 on macOS 15), `safari_macos_18_0`, or an older `safari_*` |
| Safari on an iPad | `safari_ipad_15_6` |
| Chrome on an iPhone | `chrome_ios_27_2`, `chrome_ios_26_7` |
| An iOS app that loads URLs with URLSession | `cfnetwork_ios_27_2`, `cfnetwork_ios_26_7`, `cfnetwork_ios_16_7` |
| An Android app on okhttp | `conscrypt_android_latest`, `okhttp4_conscrypt`, `okhttp4_android_13` |
| An Android app or SDK on `HttpURLConnection` | `urlconnection_android_16`, or the `urlconnection_android_*` of an older Android |
| Tor Browser | `tor_145` |

Pass the identifier as a string or as a `Profiles` constant. Every identifier has a constant with the same name in upper case.

```python
from tamamo import Profiles, Session

Session(client_identifier="firefox_148")
Session(client_identifier=Profiles.SAFARI_IOS_27_2)
Session(client_identifier="okhttp4_android_13")   # an Android app on okhttp
```

## Find a profile identifier

`ALL_IDENTIFIERS` holds every identifier. `find()` returns the identifiers that contain a string, ignoring case.

```python
from tamamo import ALL_IDENTIFIERS, find

print(len(ALL_IDENTIFIERS))   # 131
print(find("safari_ios"))
# ['safari_ios_15_5', 'safari_ios_15_6', ..., 'safari_ios_26_7', 'safari_ios_27_2']
```

## Select the platform

`client_os` sets the platform in the default headers. It is one of `"windows"`, `"macos"`, `"android"`, or `"ios"`. Chrome sends the same ClientHello on Windows and on Android, with one exception: Chrome 124 on Android has no post-quantum key share (see below). The `chrome_69_android` to `chrome_91_android` profiles were captured on Android only and take no other `client_os`.

```python
from tamamo import Session

Session(client_identifier="chrome_152", client_os="macos")
# Chrome on Android
Session(client_identifier="chrome_152", client_os="android")
# Chrome on iOS (CriOS)
Session(client_identifier="chrome_152", client_os="ios")
```

For Chromium profiles, the platform changes these headers:

* On `windows`, `macos`, and `android`: `User-Agent` and `sec-ch-ua-platform`.
* On `android`: also `sec-ch-ua-mobile: ?1`. The header names and their order are those of Windows: Chrome on Android sends `Upgrade-Insecure-Requests` and `Sec-Fetch-User` on navigation too. The User-Agent platform is `Linux; Android 10; K` from Chrome 110 on, the reduced User-Agent. Older versions send the device, a phone of their time: `chrome_101` to `chrome_104` `Linux; Android 12; Pixel 6`, `chrome_105` to `chrome_109` `Linux; Android 13; Pixel 7`, and Pixel 2 to 5 for `chrome_69_android` to `chrome_91_android`. Before Chrome 101, the User-Agent has the full version of the captured build, for example `Chrome/91.0.4472.114`.
* On `ios`: the whole set. Chrome on iOS runs on WebKit, so it sends the headers of Safari with a `CriOS` User-Agent and no client hints, in Safari's order. The TLS handshake and HTTP/2 stay those of desktop Chrome. For the full Chrome on iOS fingerprint, use a `chrome_ios_*` profile.

On `ios`, `client_os` changes only the headers. TLS, HTTP/2, and HTTP/3 stay those of desktop Chrome, which Chrome on iOS does not use. To look like Chrome on an iPhone on every layer, use `chrome_ios_27_2` or `chrome_ios_26_7`.

On `android`, TLS, HTTP/2, and HTTP/3 are those of desktop Chrome, which Chrome on Android shares: Chrome 109, 113, 120, 124, and 133 on Android emulators sent the ClientHello and HTTP/2 SETTINGS of the desktop build of the same version. The exception is `chrome_124`: Chrome 124 on Android offered no X25519Kyber768 key share, over TCP and QUIC, so with `client_os="android"` the profile leaves it out too. Its groups are then GREASE, X25519, P-256, and P-384, and a hello that comes out shorter than 512 bytes gets the padding extension, as in `chrome_120`.

The desktop variants (Windows) are checked against desktop browser captures, and the Android variants of Chrome 109 to 133 against captures on Android emulators.

For older Chrome on Android, use `chrome_69_android`, `chrome_74_android`, `chrome_83_android`, or `chrome_91_android`. They reproduce Chrome 69.0.3497.100 (Android 7 to 9), 74.0.3729.185 (Android 10), 83.0.4103.106 (Android 11), and 91.0.4472.114 (Android 12) on Android emulators: the ClientHello in a fixed extension order, the HTTP/2 SETTINGS, and the navigation headers of their time. Chrome 69 offered TLS 1.2 only, with Channel ID. Chrome 69 and 74 send no Fetch Metadata, Chrome 83 no client hints, and Chrome 91 `sec-ch-ua` without `sec-ch-ua-platform`. These versions predate HTTP/3 in Chrome: Chrome 69 to 83 spoke Google QUIC, and Chrome 91 Google QUIC and the draft HTTP/3 `h3-29`. tamamo implements neither, so `http_version="3"` raises `SessionConfigurationError`. These four profiles were captured on Android only, so a `client_os` other than `"android"` raises `SessionConfigurationError` too. `chrome_113` is Chrome 113, captured on Android 14: its ClientHello and HTTP/2 are those of `chrome_112`, and its HTTP/3 is the capture of Chrome 112.

If you do not pass `client_os`, the platform comes from the identifier:

* `*_ios*` and `safari_ipad_*`: `ios`.
* `*_android*`, `okhttp4_*`, and `conscrypt_*`: `android`.
* `safari_15_6_1`, `safari_16_0`, and `safari_macos_*`: `macos`.
* All other profiles: `windows`.

An unknown value raises `SessionConfigurationError` with the message `unknown client_os 'linux'; expected one of: windows, android, ios, macos`.

## View the default headers of a profile

A session does not start with empty headers. It starts with the headers the profile's browser sends when it opens a page, in the browser's order and spelling. To see them without creating a session, call `default_headers()`. It returns a `Headers` mapping.

```python
from tamamo import default_headers

print(default_headers("chrome_152"))
print(default_headers("firefox_148", "macos"))
print(default_headers("okhttp4_android_13", header_style="raw"))
```

For the rules each profile family follows, see [Default headers](#default-headers) on this page.

## Override User-Agent and client hints

You can change any default header for one request or for the whole session.

A header that you pass in `headers=` for one request replaces the profile's default in place: the header keeps its position and the profile's spelling of the name, and only the value changes. A header that the profile does not send goes after the profile's headers. `None` removes a header from the request.

To send a different `User-Agent` and a matching `sec-ch-ua` for one request:

1. Build the `sec-ch-ua` value with `tamamo.profiles.sec_ch_ua()`. Pass the Chromium major version and the brand.
1. Pass both headers in `headers=`.

```python
from tamamo import Session, profiles

edge_ua = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36 Edg/152.0.0.0"
)

with Session(client_identifier="chrome_152") as s:
    r = s.get(
        "https://httpbin.org/headers",
        headers={
            "sec-ch-ua": profiles.sec_ch_ua(152, brand="Microsoft Edge"),
            "user-agent": edge_ua,   # goes out as "User-Agent", in its slot
        },
    )
```

On the wire, `sec-ch-ua` and `User-Agent` stay where Chrome puts them. The other headers do not change.

To change a header for every request of the session, assign it in `s.headers`:

```python
from tamamo import Session

with Session(client_identifier="chrome_152") as s:
    s.headers["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64) ..."
    s.headers["sec-ch-ua-platform"] = '"Linux"'
```

`sec_ch_ua()` follows the Chromium algorithm. The GREASE brand, its version, and the order of the brands depend on the major version:

```python
from tamamo import profiles

profiles.sec_ch_ua(152)
# '"Chromium";v="152", "Not?A_Brand";v="24", "Google Chrome";v="152"'
profiles.sec_ch_ua(131, "Microsoft Edge")
# '"Microsoft Edge";v="131", "Chromium";v="131", "Not_A Brand";v="24"'
profiles.sec_ch_ua(152, None)   # plain Chromium, no brand
# '"Not?A_Brand";v="24", "Chromium";v="152"'
profiles.sec_ch_ua(152, brand_version="152.0.7000.12")
# '"Chromium";v="152", "Not?A_Brand";v="24", "Google Chrome";v="152.0.7000.12"'
```

For more information about session headers, `header_order`, and per-request headers, see [Making requests](requests.md).

## Emulate Safari and app headers exactly

`safari_ios_16_7`, `safari_ios_26_7`, `safari_ios_27_2`, `chrome_ios_*`, and `cfnetwork_ios_*` send the headers recorded from an iPhone, `safari_ios_18_5` the headers recorded from Safari 18.5 in the iOS Simulator, and `safari_macos_26_6` and `safari_macos_27_2` the headers recorded from Safari on a Mac. The other Safari and app profiles have no header captures: their default headers are a plausible set, not a copy of a device. To match a real device or app, set the headers yourself.

1. Capture the headers the device or app sends.
1. Assign them to `s.headers` in the captured order. The new mapping replaces the whole set.
1. Profiles without an order of their own send the headers in the order you assigned them. Safari 16 and 17 on iOS, Safari 18 and later, Chrome on iOS, `cfnetwork_ios_*`, and Firefox profiles put them in the order of their client instead. To send another order with these profiles, or for one request, pass `header_order=` to the session or to the request.

```python
from tamamo import Session

with Session(client_identifier="safari_ios_17_0") as s:
    s.headers = {
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        ),
        "Sec-Fetch-Site": "none",
        "Accept-Encoding": "gzip, deflate, br",
        "Sec-Fetch-Mode": "navigate",
        "User-Agent": (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) ..."
        ),
        "Accept-Language": "en-US,en;q=0.9",
        "Sec-Fetch-Dest": "document",
    }
```

Pass the User-Agent and the headers of a specific app yourself too. The `cfnetwork_ios_*` profiles send `App/1` as the name and version of the app in the User-Agent, for example `App/1 CFNetwork/3896.200.61 Darwin/27.2.0`. Replace it with the app's own name and build, and keep the `CFNetwork` and `Darwin` versions of the profile:

```python
from tamamo import Session

with Session(client_identifier="cfnetwork_ios_27_2") as s:
    s.headers["User-Agent"] = "MyApp/412 CFNetwork/3896.200.61 Darwin/27.2.0"
```

## Send requests like an okhttp app

The okhttp profiles build requests the way okhttp 4.x builds them (`BridgeInterceptor`). This behavior is `header_style="okhttp"`. It is the default for `okhttp4_*`, `okhttp4_conscrypt`, and `conscrypt_android_latest` (`tamamo.profiles.OKHTTP_IDENTIFIERS`). All other profiles use `"raw"`.

1. Create a session with an okhttp profile. The session starts with empty headers, because okhttp has no app-level headers.
1. Pass the app's own headers, such as its `User-Agent`, with each request or in `s.headers`.

```python
from tamamo import Session

with Session(client_identifier="okhttp4_android_13") as s:
    r = s.post(
        "https://httpbin.org/post",
        json={"user": "me"},
        headers={
            "X-App-Version": "5.2.0",
            "User-Agent": "MyApp/5.2.0 (Android 14; Pixel 8)",
        },
    )
```

Over HTTP/1.1, this request goes out like this:

```text
POST /post HTTP/1.1
X-App-Version: 5.2.0
User-Agent: MyApp/5.2.0 (Android 14; Pixel 8)
Content-Type: application/json
Content-Length: 13
Host: httpbin.org
Connection: Keep-Alive
Accept-Encoding: gzip
```

The app's headers go first, as passed and in order. okhttp adds its own headers after them, in this order:

1. `Content-Type` and `Content-Length`, on requests with a body.
1. `Host` and `Connection: Keep-Alive`.
1. `Accept-Encoding: gzip`, if you did not set `Accept-Encoding` or `Range`.
1. `Cookie`, if the cookie jar has cookies for the URL.
1. `User-Agent: okhttp/4.12.0`, if you did not set your own `User-Agent`.

To send headers exactly as passed on an okhttp profile, set `header_style="raw"`.

### okhttp HTTP layer details

The okhttp style follows these rules:

* `Host`, `Connection`, `Accept-Encoding`, and `User-Agent` that you set stay in your position and in your spelling. okhttp adds only the missing ones. `None` removes them as well.
* The host of the URL is as `HttpUrl` holds it. An IPv4-mapped address, such as `[::ffff:127.0.0.1]`, becomes `127.0.0.1`. This applies to the `Host` that okhttp adds, the proxy rules, the cookies, the redirects, and `Response.url`. A cookie in the jar for `::ffff:127.0.0.1` goes to `127.0.0.1`, because okhttp's `Cookie` stores the domain as `HttpUrl` does. If both forms have a cookie with the same name and path, the request sends the one that comes later in the jar. A cookie that the server sets or deletes replaces or deletes both. `CookieJar.for_url()` reads the address as browsers do, so call it with each form. Other styles, urlconnection too, write `[::ffff:7f00:1]`. The `Host` of an IPv6 address has no zone, as with every profile.
* `json=` sends `Content-Type: application/json`, and `data=dict` sends `application/x-www-form-urlencoded`. `data=bytes` has no implicit `Content-Type`, like a `RequestBody` without a `MediaType`. If the app sends `application/json; charset=utf-8`, pass it explicitly.
* Connections are reused as in the okhttp `ConnectionPool`: up to 5 idle connections for 5 minutes.
* A request of up to 8 KiB, headers and body together, goes out in one write, as one TLS record, like Conscrypt does.
* HTTP/2 uses the same header order, and `Host` becomes `:authority`. SETTINGS is `4:16777216`, WINDOW_UPDATE is `16711681`, the pseudo-header order is `m,p,a,s`, and the first stream id is 3. One difference from okhttp: the HTTP/2 encoder splits `cookie` into separate fields, while okhttp sends one.
* Redirects: a 300 response with a `Location` is followed as a 302, as in okhttp. 300, 301, 302, and 303 turn every method except `GET`, `HEAD`, and `PROPFIND` into `GET` without a body, and drop `Content-Type`, `Content-Length`, and `Transfer-Encoding` with it. Other headers, such as `Origin`, stay. A `GET` or `HEAD` body, which okhttp cannot send, is dropped on 300, 301, 302, and 303 with the same headers. `PROPFIND` keeps its method and body, and 307 and 308 keep the method and body of any method. No `Referer` is added, and a `Referer` that you set stays. A redirect that okhttp cannot follow, to a scheme other than `http` and `https`, to a URL without a host name, such as `http://:8080/`, or to a `Location` that cannot be parsed, is the response, with its body, as in okhttp. So is a redirect to a URL that okhttp's `HttpUrl` does not take: an IPv6 address with a zone, unless it is the address of the request, a host name with `%`, or a port above 65535. The urlconnection style does the same, and the browser rules raise `InvalidRequestError`. A `Location` such as `http:///example.com/` goes to `example.com`, as in okhttp and browsers. `Authorization` is removed, as okhttp removes it, once a redirect goes to another host, a subdomain too, or to another port or scheme, and is not sent again. Your `Cookie` header is dropped by the browser rule (see [Redirect behavior](requests.md#redirect-behavior)); okhttp keeps it on every host.
* The output is checked byte for byte against real okhttp 4.12.0 on the same local server.

## Send requests like HttpURLConnection

Android apps and SDKs that load URLs with `URL.openConnection()` use `HttpURLConnection`. On Android, it is a fork of okhttp 2.7.5 inside the platform, on top of Conscrypt. The `urlconnection_android_7` to `urlconnection_android_16` profiles reproduce it, one profile per Android release. Their default is `header_style="urlconnection"` (`tamamo.profiles.URLCONNECTION_IDENTIFIERS`), and a session starts with empty headers.

```python
from tamamo import Session

with Session(client_identifier="urlconnection_android_16") as s:
    r = s.post("https://httpbin.org/post", json={"user": "me"})
```

Over HTTP/1.1, this request goes out like this:

```text
POST /post HTTP/1.1
Content-Type: application/json
User-Agent: Dalvik/2.1.0 (Linux; U; Android 16; Pixel 9 Build/BP2A.250605.031.A2)
Host: httpbin.org
Connection: Keep-Alive
Accept-Encoding: gzip
Content-Length: 13
```

The app's headers go first, as passed and in order. HttpURLConnection adds its own headers after them, in this order:

1. `Content-Type: application/x-www-form-urlencoded`, if the method can have a body and you did not set `Content-Type`. These methods are `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, and the WebDAV methods `PROPFIND`, `PROPPATCH`, `REPORT`, `MKCOL`, and `LOCK`. A `GET` with a body gets no `Content-Type`.
1. `User-Agent`, if you did not set your own. It is the Dalvik User-Agent of a Pixel on the profile's Android release, `tamamo.profiles.dalvik_user_agent(identifier)`.
1. `Host` and `Connection: Keep-Alive`.
1. `Accept-Encoding: gzip`, if you did not set `Accept-Encoding`.
1. `Cookie`, if the cookie jar has cookies for the URL.
1. `Content-Length`, on methods that can have a body and on any request with a body. Without a body, it is `Content-Length: 0`.

HttpURLConnection differs from okhttp 4 in these ways:

* It speaks HTTP/1.1 only: the ClientHello offers only `http/1.1` in ALPN. `http_version="2"` and `http_version="3"` raise `SessionConfigurationError` (`tamamo.profiles.NO_HTTP2` and `NO_HTTP3`). With `header_style="urlconnection"` on another profile, the session also uses HTTP/1.1 only, offers only `http/1.1` in ALPN, and raises on `http_version="2"` and `"3"`.
* `Range` does not turn off `Accept-Encoding: gzip`.
* The User-Agent names the device. A real phone sends its own model and build, so to match a specific phone, pass its `User-Agent`.
* Redirects: a 300 with a `Location` is followed as a 302, as in HttpURLConnection. 307 and 308 are followed only after `GET` and `HEAD`. A redirect between `https://` and `http://` is not followed, and you get the redirect response with its body, as you do for a redirect that okhttp cannot follow, such as one to another scheme, to a URL without a host name, or with a `Location` that cannot be parsed. 300, 301, 302, and 303 turn a method that HttpURLConnection lets carry a body, such as `POST`, `PUT`, `DELETE`, or `OPTIONS`, into `GET` and drop the body with `Content-Type`, `Content-Length`, and `Transfer-Encoding`. Other headers, such as `Origin`, stay. `PROPFIND` keeps its method and sends the body again, with the form `Content-Type`. Other methods, such as `TRACE`, keep their method, body, and headers, on 303 too, where browsers turn them into `GET`. Follow-ups keep your `Cookie` header, on every host as HttpURLConnection does, and keep `Authorization` while every redirect stays on the same host, port, and scheme. No `Referer` is added, a `Referer` that you set stays, and at most 20 redirects are followed.
* An Android app sends cookies only if it installs a `CookieManager`. The session always uses its cookie jar.

The layer differs from HttpURLConnection in these cases:

* HttpURLConnection sends only the methods `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `OPTIONS`, `TRACE`, and `PATCH`, turns a `GET` with a body into `POST`, and refuses a body on `HEAD` and `TRACE`. The layer sends any method, with a body too. A `GET` or `HEAD` body goes without the form `Content-Type`, and a 300, 301, 302, or 303 drops the body with its headers. A body of another method that HttpURLConnection refuses gets the form `Content-Type` if you set none. The redirect rules for `PROPFIND`, a `TRACE` with a body, and methods of your own follow the HttpURLConnection code that an app cannot reach.
* A `Cookie` header you set is merged with the jar's cookies into one `Cookie` header, after `Accept-Encoding`. With a `CookieManager`, HttpURLConnection keeps your header in its place and adds the jar's cookies as a second `Cookie` header.
* `urlconnection_android_7` lists the DHE-RSA cipher suites of Android 7.0, but tamamo cannot negotiate them. A server that picks one fails the request with `TLSError` (`tls: server chose an unconfigured cipher suite`). Servers that accept ECDHE, which is nearly all of them, are not affected.

The output is checked against HttpURLConnection on the Android 7.0, 13, and 16 emulators, and the rest of the layer follows the okhttp 2.7.5 sources in Android. To use the HttpURLConnection layer with another profile, pass `header_style="urlconnection"`. The User-Agent then comes from the Android release in the identifier, for example Android 9 for `okhttp4_android_9`, and from Android 16 for other profiles.

## Profile list

tamamo ships 131 profiles. The table lists every identifier, what it impersonates, the platform it uses when you do not pass `client_os`, and where its HTTP/3 fingerprint comes from.

| Family | Identifiers | Default `client_os` | HTTP/3 |
| --- | --- | --- | --- |
| Chrome | `chrome_103`, `chrome_104`, `chrome_105`, `chrome_106`, `chrome_107`, `chrome_108`, `chrome_109`, `chrome_110`, `chrome_111`, `chrome_112`, `chrome_113`, `chrome_116_PSK`, `chrome_116_PSK_PQ`, `chrome_117`, `chrome_120`, `chrome_124`, `chrome_130_PSK`, `chrome_131`, `chrome_131_PSK`, `chrome_133`, `chrome_133_PSK`, `chrome_144`, `chrome_144_PSK`, `chrome_146`, `chrome_146_PSK`, `chrome_150`, `chrome_150_PSK`, `chrome_152`, `chrome_152_PSK`, `chrome_160`, `chrome_160_PSK` | `windows` | Captured from the browser |
| Edge | `edge_99`, `edge_101`, `edge_131`, `edge_159`, `edge_latest` (the same as `edge_131`) | `windows` | Chromium capture of the same major version; captured from the browser for Edge 159 and later |
| Brave | `brave_146`, `brave_146_PSK`, `brave_159`, `brave_159_PSK` | `windows` | Chromium 146 capture for `brave_146`; captured from the browser for Brave 159 and later |
| Opera | `opera_89`, `opera_90`, `opera_91`, `opera_142` | `windows` | Captured from the browser |
| Firefox | `firefox_102`, `firefox_104`, `firefox_105`, `firefox_106`, `firefox_108`, `firefox_110`, `firefox_117`, `firefox_120`, `firefox_123`, `firefox_132`, `firefox_133`, `firefox_135`, `firefox_146_PSK`, `firefox_147`, `firefox_147_PSK`, `firefox_148`, `firefox_159`, `firefox_161`, `firefox_162` | `windows` | Captured from the browser |
| Tor Browser | `tor_145` (Firefox ESR 128 TLS) | `windows` | Not supported: Tor Browser does not use HTTP/3 |
| Safari on macOS | `safari_15_6_1`, `safari_16_0`, `safari_macos_17_0`, `safari_macos_18_0`, `safari_macos_26_0`, `safari_macos_26_6`, `safari_macos_27_2`, `safari_macos_26_6_on_15` | `macos` | Captured from a Mac for `safari_macos_18_0` and `safari_macos_26_6_on_15` (on macOS 15), `safari_macos_26_0`, `safari_macos_26_6`, and `safari_macos_27_2` (on macOS 26); library defaults for the others |
| Safari on iOS and iPadOS | `safari_ios_15_5`, `safari_ios_15_6`, `safari_ios_16_0`, `safari_ios_16_7`, `safari_ios_17_0`, `safari_ios_18_0`, `safari_ios_18_5`, `safari_ios_26_0`, `safari_ios_26_7`, `safari_ios_27_2`, `safari_ipad_15_6` | `ios` | Captured from an iPhone for `safari_ios_16_0` and `safari_ios_16_7` (Safari 16.6), `safari_ios_26_0` (Safari 26.6), `safari_ios_26_7`, and `safari_ios_27_2`; from the iOS Simulator for `safari_ios_17_0` (Safari 17.0), `safari_ios_18_0` (Safari 18.0), and `safari_ios_18_5` (Safari 18.5 and 18.6); library defaults for the others |
| Chrome on iOS | `chrome_ios_26_7`, `chrome_ios_27_2` | `ios` | Captured from an iPhone |
| Chrome on Android, older versions | `chrome_69_android`, `chrome_74_android`, `chrome_83_android`, `chrome_91_android` | `android` | Not supported: Chrome 69 to 91 speak Google QUIC, Chrome 91 also the draft `h3-29` |
| iOS apps on URLSession (CFNetwork) | `cfnetwork_ios_16_7`, `cfnetwork_ios_26_7`, `cfnetwork_ios_27_2` | `ios` | Captured from an iPhone |
| Android apps on okhttp, older Android | `okhttp4_android_7`, `okhttp4_android_8`, `okhttp4_android_9` | `android` | Not supported: okhttp 4 has no HTTP/3 |
| Android apps on okhttp, current Android | `okhttp4_android_10`, `okhttp4_android_11`, `okhttp4_android_12`, `okhttp4_android_13`, `okhttp4_android_14`, `okhttp4_android_15`, `okhttp4_android_16`, `okhttp4_conscrypt`, `conscrypt_android_latest` | `android` | Not supported: okhttp 4 has no HTTP/3 |
| Android apps on HttpURLConnection | `urlconnection_android_7`, `urlconnection_android_8`, `urlconnection_android_9`, `urlconnection_android_10`, `urlconnection_android_11`, `urlconnection_android_12`, `urlconnection_android_13`, `urlconnection_android_14`, `urlconnection_android_15`, `urlconnection_android_16` | `android` | Not supported: HttpURLConnection speaks HTTP/1.1 only |
| Mobile apps | `zalando_android_mobile`, `zalando_ios_mobile`, `nike_android_mobile`, `nike_ios_mobile`, `mms_ios`, `mms_ios_1`, `mms_ios_2`, `mms_ios_3`, `mesh_ios`, `mesh_ios_1`, `mesh_ios_2`, `mesh_android`, `mesh_android_1`, `mesh_android_2`, `confirmed_ios`, `confirmed_android` | From the name: `ios` or `android` | Library defaults; not supported for `mesh_android_2`, which is HttpURLConnection |
| Python scripts | `cloudscraper` (TLS 1.2, CBC cipher suites only) | `windows` | Not supported: Python `requests` has no HTTP/3 |

"Library defaults" means that `http_version="3"` works but emits a `UserWarning`: the QUIC handshake and the HTTP/3 settings are the library's defaults, not the client's. "Not supported" means that `http_version="3"` raises `SessionConfigurationError`, because the real client never sends HTTP/3. These clients are listed in `tamamo.profiles.NO_HTTP3`, and the profiles with a captured HTTP/3 fingerprint are listed in `tamamo.profiles.HTTP3_FINGERPRINTS`. For more information, see [HTTP/1.1, HTTP/2, and HTTP/3](protocols.md).

Some identifiers are aliases with the same fingerprint: `mms_ios` and `mms_ios_1`, `mesh_ios` and `mesh_ios_1`, `mesh_android` and `mesh_android_1`, and `edge_latest` and `edge_131`.

### Identifier suffixes

Two suffixes mark variants of a browser version:

* `_PSK`: The ClientHello carries the `pre_shared_key` extension when the session has a ticket for the server. Every Chrome, Edge, Brave, Opera, and Firefox profile now resumes TLS sessions on its own, so a `_PSK` profile is the same as the profile without the suffix. The suffix is kept for compatibility. To turn resumption off, set `tls_resumption=False`. See [Resume TLS sessions](sessions.md#resume-tls-sessions).
* `_PQ`: The ClientHello uses post-quantum key exchange. `chrome_116_PSK_PQ` sends X25519Kyber768, like Chrome 116 with PostQuantumKyber turned on.

### Profile sources

The upstream tls-client library v1.16.0 provides 83 profiles. tamamo adds 48: `edge_99`, `edge_101`, `edge_131`, `edge_latest`, `chrome_113`, `chrome_69_android`, `chrome_74_android`, `chrome_83_android`, `chrome_91_android`, `chrome_160`, `chrome_160_PSK`, `firefox_159`, `firefox_161`, `firefox_162`, `edge_159`, `brave_159`, `brave_159_PSK`, `opera_142`, `tor_145`, `safari_macos_17_0`, `safari_macos_18_0`, `safari_macos_26_0`, `safari_macos_26_6`, `safari_macos_27_2`, `safari_macos_26_6_on_15`, `safari_ios_16_7`, `safari_ios_26_7`, `safari_ios_27_2`, `chrome_ios_26_7`, `chrome_ios_27_2`, `cfnetwork_ios_16_7`, `cfnetwork_ios_26_7`, `cfnetwork_ios_27_2`, `okhttp4_android_14`, `okhttp4_android_15`, `okhttp4_android_16`, `conscrypt_android_latest`, `okhttp4_conscrypt`, `urlconnection_android_7`, `urlconnection_android_8`, `urlconnection_android_9`, `urlconnection_android_10`, `urlconnection_android_11`, `urlconnection_android_12`, `urlconnection_android_13`, `urlconnection_android_14`, `urlconnection_android_15`, and `urlconnection_android_16`. tamamo also replaces the ClientHello of every upstream `firefox_*` profile with a capture of stock Firefox, see [Notes by family](#notes-by-family).

The reference ClientHello of each profile (JA3, JA4, ALPN, extension order, and the Akamai HTTP/2 fingerprint) is stored in `tests/fixtures/profiles.json`, and a test checks every build against it. For more information, see [Developing tamamo](development.md).

## Notes by family

Each family has details that affect what the server sees:

* Chromium (Chrome, Edge, Brave, and Opera): from version 110 on, Chromium shuffles the ClientHello extensions on every connection. `random_tls_extension_order=True`, the default, does the same. Chromium 109 and older (`chrome_69_android` to `chrome_91_android`, `chrome_103` to `chrome_109`, `opera_89` to `opera_91`, `edge_99`, and `edge_101`) and other clients send their own fixed order, and the parameter has no effect on them.
* Chrome 120 and the Android variant of Chrome 124: BoringSSL pads a ClientHello of 256 to 511 bytes to 512 bytes with the padding extension. Without a post-quantum key share, a Chrome hello lands in that range when the random GREASE ECH payload is one of the shortest, so some connections have 17 extensions instead of 16 (JA4 `t13d1517h2_8daaf6152771_b1ff8ab2d16f` next to `t13d1516h2_8daaf6152771_02713d6af862`), as with Chrome 120 on Android.
* Chrome 133: over TCP, the ALPN extension offers `h2` and `http/1.1`, and ALPS (codepoint 17613) `h2`. HTTP/3 is offered over QUIC only. Over QUIC, ALPS also uses codepoint 17613, as Chrome 133 with a field-trial configuration does; the very first launch of a fresh install still sends the old codepoint 17513.
* Chrome newer than 152: these profiles, `chrome_160` and later, come from captures of the Chrome for Testing build, stored in `native/chrome_hellos.json`: the ClientHello, the HTTP/2 preface, the default headers, and HTTP/3. The ClientHello matches the capture except for what Chrome changes on every connection: the extension order, the GREASE values, the key shares, and the GREASE ECH payload. The HTTP/2 layer is that of `chrome_152`, which the captures match. Chrome 155 and later send `image/jxl` in `Accept`. For how new releases are added, see [Add a new browser release](development.md#add-a-new-browser-release).
* Edge: Edge uses the Chromium TLS stack with Edge headers: `Edg/` in the User-Agent and the Edge brand in `sec-ch-ua`. `edge_99` sends the Chrome 100 ClientHello, `edge_101` the Chrome 110 ClientHello, and `edge_131` and `edge_latest` the Chrome 131 ClientHello. HTTP/2 SETTINGS, the `priority` header, and HTTP/3 are those of Chromium of the same version. Edge does not send `image/jxl` in `Accept`.
* Edge, Brave, and Opera newer than Chromium 152: these profiles, `edge_159`, `brave_159`, `opera_142`, and later, come from captures of the release builds, stored in `native/chrome_hellos.json` like the newer Chrome profiles: the ClientHello, the HTTP/2 preface, the default headers, and HTTP/3. Edge 159 and Brave 1.101 (Chromium 159) do not offer the TLS trust anchor IDs extension (codepoint 0xca34) of Chrome 160; Opera 142 does. `opera_142` sends the reduced User-Agent of its capture, `Chrome/159.0.0.0` and `OPR/142.0.0.0`; `opera_89` to `opera_91` send the User-Agent of their captures. Brave leaves signed exchanges out of `Accept` and sends `Sec-GPC: 1`, and so does `brave_146`. Brave varies the `q` of the second language in `Accept-Language` by site and session; the profiles send Chrome's `q=0.9`.
* Firefox: The ClientHello of every `firefox_*` profile is the first ClientHello that stock Firefox of that version sends from a fresh profile, stored in `native/firefox_hellos.json`. Cipher suites, extensions and their order, groups, key share groups, signature algorithms, padding, and the GREASE ECH extension match it byte for byte. Only the values that Firefox also changes on every connection differ: the random, the session ID, the key shares, the server name, and the GREASE ECH payload. As in Firefox, the GREASE ECH AEAD is AES-128-GCM or ChaCha20-Poly1305 at random. Firefox 104 and 105 send GREASE ECH on some first connections only, and their profiles leave it out. Profiles of Firefox 159 and later use the HTTP/2 layer of `firefox_148`, which their captures match, and an HTTP/3 layer captured from their own builds, without QUIC version 2. For more information, see [Firefox 159 and later do not offer QUIC version 2](limitations.md#firefox-159-and-later-do-not-offer-quic-version-2). To check a profile without a network, see [Read a fingerprint offline](diagnostics.md#read-a-fingerprint-offline).
* Safari on macOS: TLS, HTTP/2, and HTTP/3 come from the network stack of macOS, which is the network stack of iOS of the same generation. `safari_macos_18_0` has the TLS and HTTP/2 of `safari_ios_18_5`, with weight 256 in the HEADERS frame priority, and the HTTP/3 recorded from Safari on macOS 15.7.9. `safari_macos_26_6_on_15` is Safari 26.6 on macOS 15: the TLS, HTTP/2, and HTTP/3 of `safari_macos_18_0`, because they come from the system, and the headers recorded from Safari 26.6 on macOS 15.7.9 over HTTP/1.1, HTTP/2, and HTTP/3, with a Safari 26.6 User-Agent and no `zstd`. `safari_macos_26_0`, `safari_macos_26_6`, and `safari_macos_27_2` have the TLS and HTTP/2 of `safari_ios_26_0`, without a HEADERS frame priority, and the HTTP/3 recorded from Safari 26.6 on macOS 26.6.1 and Safari 27.2 on macOS 26.7.2. The headers of `safari_macos_26_6` and `safari_macos_27_2` are recorded from the same Macs, over HTTP/1.1, HTTP/2, and HTTP/3. `safari_macos_26_0` has a Safari 26.0 User-Agent and no `zstd`, and its headers are not recorded. Safari 27.2 on macOS 26 does not send the HTTP/3 `max_idle_timeout` of Safari on iOS 27. macOS 27 was not available for recording, so `safari_macos_27_2` is Safari 27.2 on macOS 26. The headers of the Safari 18 and later `safari_macos_*` profiles are those of Safari on an iPhone, except for the order of a `fetch()` with a body and of a reload, see [Safari and app profiles](#safari-and-app-profiles). `safari_macos_17_0` was not recorded: it sends the ClientHello of `safari_16_0` and the short header set of the older Safari profiles.
* Safari on iOS 26.7 and 27.2: `safari_ios_26_7` and `safari_ios_27_2` are recorded from an iPhone on iOS 26.6.1, 26.7.3, and 27.2.1, over HTTP/2 and HTTP/3. TLS and HTTP/2 come from the system network stack: they are the same in all three versions and the same as in `safari_ios_26_0`. HTTP/2 HEADERS frames carry no priority, because Safari announces `SETTINGS_NO_RFC7540_PRIORITIES`. Over HTTP/3, Safari of iOS 27 adds the `max_idle_timeout` transport parameter, 300 seconds, which Safari of iOS 26 does not send. Safari sends the transport parameters in a new order on every connection, puts PADDING after the CRYPTO frames in Initial packets, and uses 1-byte packet numbers in them. The profiles do the same.
* Safari on iOS 16: `safari_ios_16_7` is recorded from an iPhone 8 on iOS 16.7.8 (Safari 16.6) and 16.7.16 (Safari 16.6.2), over HTTP/2 and HTTP/3. The two updates changed only the User-Agent; the profile sends the newer one. `safari_ios_16_0` sends the same TLS ClientHello and HTTP/2 SETTINGS as the tls-client profile it comes from, so it now uses this recording for the HTTP/2 HEADERS priority, the header order, and HTTP/3 too; its User-Agent stays `iPhone OS 16_0` and `Version/16.0`. Safari 16 differs from Safari 26 in four ways. HTTP/2 HEADERS frames carry a priority, weight 255 on stream 0, not exclusive, and there is no `priority` header over HTTP/2. Over HTTP/3, the HTTP/3 control stream sends `MAX_PUSH_ID` 99 after SETTINGS; the profiles refuse server push streams. The User-Agent has the real iOS version, `iPhone OS 16_7_16`, and `Version/16.6.2`. The header order depends on the set of headers, see [Safari and app profiles](#safari-and-app-profiles). `safari_ios_15_5` and `safari_ios_15_6` have the same TLS ClientHello and HTTP/2 SETTINGS, so they get the same HEADERS frame priority; Safari 15 itself was not recorded.
* Safari on iOS 17: `safari_ios_17_0` is recorded from Safari 17.0 in the iOS 17.0 Simulator, over HTTP/1.1, HTTP/2, and HTTP/3. Its TLS ClientHello and HTTP/2 SETTINGS are those of the tls-client profile. Everything else is as in Safari 16: `Sec-Fetch-*` headers, a HEADERS frame priority of weight 255 on stream 0, not exclusive, no `priority` header over HTTP/2, and a header order that depends on the set of headers, the same orders as Safari 16.6 over HTTP/2. Over HTTP/3, the orders are those recorded from Safari 17.0, with `Cookie` before `Sec-Fetch-Dest` and a reload in its own order. The QUIC ClientHello is Safari 16.6's; the transport parameters announce `initial_max_data` 16777216 instead of 33554432, and the control stream sends no `MAX_PUSH_ID`.
* Safari on iOS 18: `safari_ios_18_5` is recorded from Safari 18.5 and 18.6 in the iOS Simulator, over HTTP/1.1, HTTP/2, and HTTP/3. `safari_ios_18_0` is recorded from Safari 18.0 in the iOS 18.0 Simulator, over HTTP/1.1 and HTTP/2. Safari 18.0 still offers the `ecdsa_sha1` signature algorithm, which Safari 18.5 dropped, so its TLS ClientHello is that of the tls-client profile, and so are its HTTP/2 SETTINGS, with `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`8:1`), which Safari 18.5 and 18.6 do not send. The HEADERS frame priority is that of Safari 18: weight 256 on stream 0, not exclusive. The headers and their order are those of `safari_ios_18_5`, except a reload, which puts `sec-fetch-site` before `accept` as Safari on a Mac does, and the User-Agent is Safari 18.0's. Safari 18.0 stayed on TCP in the recording, so its QUIC layer comes from URLSession in the same Simulator, which uses the same system QUIC stack: the ClientHello and transport parameters of Safari 17.0. The HTTP/3 layer comes from Safari 18.6; Safari 17.0 and 18.6 send the same HTTP/3 SETTINGS.
* Safari versions: Safari on iOS is updated with iOS, but its version is not the version of iOS. iOS 26.7 ships Safari 26.6.3, because Apple released no Safari 26.7, and iOS 27.2.1 ships Safari 27.2. The User-Agent of Safari 26 and later also freezes the OS version: `18_6` on iOS 26.0, and `18_7` from iOS 26.0.1. `safari_ios_26_7` sends `Version/26.6.3`, and `safari_ios_27_2` sends `Version/27.2`.
* Chrome on iOS: Chrome on iOS loads pages with WebKit through the system network stack, so `chrome_ios_*` profiles have the TLS, HTTP/2, and HTTP/3 of Safari of the same iOS version. The User-Agent is `CriOS` with the real iOS version, and the headers are Safari's. Chrome on iOS also loads some resources, such as the favicon, through its own Chromium network stack, with a Chrome ClientHello and Chrome HTTP/2 settings. The profiles reproduce page loads only.
* iOS apps on URLSession: `cfnetwork_ios_*` profiles reproduce an app that loads URLs with URLSession, recorded from Shortcuts on an iPhone. TLS and QUIC are Safari's, without the iOS 27 `max_idle_timeout`. HTTP/2 has its own preface: the Akamai fingerprint `2:0;4:524288;3:100;9:1|10485760|0|m,s,p,a`, without a priority in HEADERS frames. Requests carry `priority: u=3` over HTTP/2 and HTTP/3. `cfnetwork_ios_16_7` is URLSession of iOS 16.7.8 (CFNetwork 1410.1): the TLS of Safari 16, the Akamai fingerprint `4:524288;3:100|10485760|0|m,s,p,a`, and no `priority` header over HTTP/2. Its headers are `user-agent`, `accept`, `accept-language`, `accept-encoding` over HTTP/2, and `accept`, `priority`, `user-agent`, `accept-language`, `accept-encoding` over HTTP/3.
* Android apps on okhttp: `okhttp4_android_7` to `okhttp4_android_9` send the TLS 1.2 ClientHello of old Android. `okhttp4_android_7` offers only the P-256 group, as okhttp does on Android 7.0. Like Android, these three send an empty session ID unless they resume with a session ticket, and `okhttp4_android_8` never resumes, as Android 8.0 does not. `okhttp4_android_10` to `okhttp4_android_16`, `conscrypt_android_latest`, and `okhttp4_conscrypt` send one and the same ClientHello of modern Android: okhttp on top of the system Conscrypt, TLS 1.3, 15 cipher suites without GREASE, 13 extensions with padding to 512 bytes, and X25519 as the only key share. A repeat connection with a session ticket sends a resumption ClientHello with `pre_shared_key`. To turn this off, set `tls_resumption=False`. HTTP/2 is like okhttp, with the Akamai fingerprint `4:16777216|16711681|0|m,p,a,s`, and every `okhttp4_*` profile sends its first request on stream 3, as okhttp does. These profiles were checked against okhttp 4.12.0 on the Android 7.0 to 16 emulators. For an app on current Android, use `conscrypt_android_latest` or `okhttp4_conscrypt`.
* Android apps on HttpURLConnection: `urlconnection_android_*` profiles are recorded from HttpURLConnection on the Android 7.0 to 16 emulators. The extensions, groups, and signature algorithms are those of okhttp on the same Android release, with the platform's cipher suites and only `http/1.1` in ALPN. Android 7.0 offers 18 cipher suites, including DHE-RSA, and Android 8.0 and 9 offer 14; all three send TLS 1.2 hellos with an empty session ID, like `okhttp4_android_7` to `okhttp4_android_9`. Android 10 to 16 send TLS 1.3 hellos with 17 cipher suites. Up to Android 14, `supported_versions` also lists TLS 1.1 and 1.0, and Android 15 and 16 list only TLS 1.3 and 1.2: JA3 and JA4 do not show this, but the hello is 4 bytes shorter. `urlconnection_android_8` never resumes TLS sessions, as Android 8.0 does not.
* `mesh_android_2`: its ClientHello is the one of HttpURLConnection on Android 9, with the same JA3 and JA4, so its default is `header_style="urlconnection"` with the User-Agent of Android 9. Unlike Android, it sends a 32-byte session ID on every connection and no padding when it resumes. `urlconnection_android_9` matches Android 9 exactly.
* cloudscraper: The `cloudscraper` profile sends TLS 1.2 with CBC cipher suites only and `encrypt_then_mac` (RFC 7366). `encrypt_then_mac` is fully implemented and works with OpenSSL servers. The default headers are those of `chrome_131`.

## Default headers

The default headers depend on the profile family. `default_headers(identifier)` returns them, and a new session starts with them.

| Family | Default header set | Checked against browser captures |
| --- | --- | --- |
| Chrome, Edge, Brave, Opera | The browser's navigation headers, including `sec-ch-ua*` and `Sec-Fetch-*` | Yes, over HTTP/1.1 and HTTP/2 |
| Firefox, Tor Browser | The browser's navigation headers, including `Sec-Fetch-*` | Yes, over HTTP/1.1 and HTTP/2 |
| Safari on iOS 16.7, 26.7, and 27.2, Chrome on iOS | Safari's navigation headers, including `Sec-Fetch-*`, in Safari's order | Yes, over HTTP/2 and HTTP/3, on an iPhone |
| `safari_macos_26_6`, `safari_macos_27_2` | The set and order of Safari on iOS 26.7, except for the order of a `fetch()` with a body | Yes, over HTTP/1.1, HTTP/2, and HTTP/3, on a Mac |
| `safari_macos_26_6_on_15` | As `safari_macos_26_6`, without `zstd` | Yes, over HTTP/1.1, HTTP/2, and HTTP/3, on a Mac with macOS 15 |
| `safari_ios_17_0` | Safari 17's navigation headers, including `Sec-Fetch-*`, in an order that depends on the set of headers | Yes, over HTTP/1.1, HTTP/2, and HTTP/3, in the iOS Simulator |
| Other Safari 18 and later | The set and order of Safari on iOS 26.7, with `zstd` in `Accept-Encoding` from iOS and macOS 26.4 | `safari_ios_18_5`: yes, over HTTP/1.1, HTTP/2, and HTTP/3, in the iOS Simulator. `safari_ios_18_0`: yes, over HTTP/1.1 and HTTP/2, in the iOS Simulator. The others: against recordings of other versions, see [Where the Apple profiles come from](provenance.md) |
| `cfnetwork_ios_*` | `Accept: */*`, `User-Agent`, `Accept-Language`, `Accept-Encoding` | Yes, over HTTP/2 and HTTP/3, on an iPhone |
| Other Safari 17 and earlier, `mms_*` | `User-Agent`, `Accept`, `Accept-Language`, `Accept-Encoding`, `Connection`. `safari_ios_16_0` sends them in the orders recorded from Safari 16.6 and 17.0 | No |
| Other mobile apps on iOS | A WebView User-Agent, `accept: */*`, `accept-encoding`, `accept-language` | No |
| Other mobile apps on Android | `user-agent: okhttp/4.12.0`, `accept: */*`, `accept-encoding: gzip` | No |
| okhttp profiles | None with `header_style="okhttp"`; with `"raw"`, the same set as other Android apps | No |
| `urlconnection_android_*`, `mesh_android_2` | None with `header_style="urlconnection"`; with `"raw"`, `User-Agent` (Dalvik), `Connection: Keep-Alive`, `Accept-Encoding: gzip` | Yes, over HTTP/1.1, on the Android emulators |
| `cloudscraper` | The headers of `chrome_131` | Yes, as Chrome 131 |

The browser captures are stored in `tests/fixtures/browser_headers.json`.

### Browser profiles

The headers of Chrome, Edge, Brave, Opera, Firefox, and Tor Browser follow these rules:

* The set, the order, and the values depend on the version. `sec-ch-ua` follows the Chromium algorithm, so the GREASE brand, its version, and the brand order change from version to version. `Accept` has `signed-exchange;v=b3;q=0.9` up to Chrome 109 and `q=0.7` from Chrome 110. `zstd` is in `Accept-Encoding` from Chrome 123 and Firefox 128.
* Over HTTP/1.1, `Host` comes first, `Connection: keep-alive` is sent, and names are spelled as the browser spells them: `User-Agent`, but `sec-ch-ua` in Chromium.
* Over HTTP/2 and HTTP/3, names are lower case and `Connection` is not sent.
* Chromium from version 124 adds `priority: u=0, i` last over HTTP/2 and HTTP/3.
* Firefox from version 128 sends `Priority: u=0, i` over all protocols.
* Every `firefox_*` profile adds `te: trailers` last over HTTP/2. Tor Browser does not.
* Chromium profiles (Chrome, Edge, Brave, and Opera) put the headers that a request adds where Chromium puts them, and keep the default headers in their order. `Content-Length` and `Cache-Control` follow `Host` and `Connection`, `Referer` goes before `Accept-Encoding`, and `Cookie` goes last, before the HTTP/2 `priority`. `Origin` and `Content-Type` moved between versions: before Chromium 83, `Origin` goes before `Upgrade-Insecure-Requests` and `Content-Type` before `User-Agent`. Chromium 83 to 128 put both before `User-Agent`, 129 to 147 before `Upgrade-Insecure-Requests`, and 148 and later put `Content-Type` before `User-Agent` and `Origin` after it. Other headers follow the defaults in the order you set them. The order was recorded from form POSTs and navigations with `Referer` and cookies: Chrome 69 to 113 on Android, Chrome for Testing 120 to 152, and Chrome 158. The profiles send navigation headers, so a POST goes out like a form submission, not like a `fetch()`. A `header_order` on the session or the request replaces this order.
* Firefox and Tor Browser profiles put the headers that a request adds where Firefox puts them: `Content-Type`, `Content-Length`, `Origin`, and `Alt-Used` after `Accept-Encoding`, then `Connection`, then `Referer` and `Cookie` before `Upgrade-Insecure-Requests`. Over HTTP/2, the order is the same without `Host` and `Connection`. Other headers follow in the order you set them. This order was recorded from stock Firefox 102 to 161. A `header_order` on the session or the request replaces it.

### Safari and app profiles

Safari 18 and later, Chrome on iOS, `cfnetwork_ios_26_7`, and `cfnetwork_ios_27_2` follow the headers recorded from an iPhone over HTTP/2 and HTTP/3, and from Safari in the iOS Simulator and on a Mac over HTTP/1.1, HTTP/2, and HTTP/3. Safari 16 and 17 are different, see the end of this section. For `cfnetwork_ios_16_7`, see [Notes by family](#notes-by-family).

* Safari sends `Sec-Fetch-Dest` first, `Sec-Fetch-Site` and `Sec-Fetch-Mode` after `Accept`, and `zstd` in `Accept-Encoding` from iOS and macOS 26.4. `zstd` depends on the system, not on Safari: Safari 26.6 on macOS 15 does not send it, and neither does `safari_macos_26_6_on_15`. URLSession of iOS 26 and 27 sends `Accept: */*` first and no `Sec-Fetch-*` headers.
* Safari 18 and later send `Priority` before `Accept-Encoding` over all protocols. Its value follows `Sec-Fetch-Dest`, as in Safari: `u=0, i` for a page (`document`), `u=1, i` for `style` and `script`, `u=3, i` for a `fetch()` (`empty`), and `u=5, i` for `image`. Other destinations were not recorded and keep `u=0, i`. Safari asks for a favicon at `u=3, i` although its `Sec-Fetch-Dest` is `image`, so pass `Priority` yourself for one. A `Priority` that the request or the session sets wins, even `u=0, i`. To send no `Priority` on any protocol, set it to `None`. With the profiles whose default headers have one, Safari 18 and later and Chrome on iOS, removing it from `session.headers` does the same. Safari 16 and 17 send this priority only over HTTP/3, in the place of their recorded order, and the profiles do the same. URLSession of iOS 26 and 27 sends `priority: u=3` after `user-agent` over HTTP/2, and right after `accept` over HTTP/3.
* `Referer` goes after `Accept`, and `Cookie` after `Accept-Encoding`, as in Safari.
* Over HTTP/1.1, `Host` comes first, names are capitalized, as in `Sec-Fetch-Dest`, and `Connection: keep-alive` goes last. Over HTTP/2 and HTTP/3, names are lower case and `Connection` is not sent.
* A request with a method other than GET and HEAD follows the order of a Safari `fetch()` with a body: `accept`, `content-type`, `sec-fetch-site`, `origin`, `sec-fetch-mode`, `user-agent`, `referer`, `sec-fetch-dest`, `content-length`, `accept-language`, `priority`, `accept-encoding`, `cookie`. Safari on a Mac puts `origin` before `sec-fetch-site`, and Safari profiles do the same when their platform is `macos`: `safari_macos_*` by default, or a Safari 18 and later profile with `client_os="macos"`. When a 301, 302, or 303 redirect turns such a request into a GET, the GET goes in the page load order.
* A page reload, a GET with `Cache-Control` and `Sec-Fetch-Dest: document`, follows the order Safari sends when you reload a page: `accept`, `sec-fetch-site`, `sec-fetch-mode`, `user-agent`, `referer`, `sec-fetch-dest`, `cache-control`, `accept-language`, `priority`, `accept-encoding`, `cookie`. Safari on a Mac and Safari 18.0 put `sec-fetch-site` before `accept`, and so do `safari_macos_*` and `safari_ios_18_0`.
* Other headers go after these, in the order you set them.

Safari 16 and 17 (`safari_ios_16_7`, `safari_ios_17_0`, and `safari_ios_16_0`) take the header order from a hash table in the network stack, so the order depends on which headers the request has: adding `Referer` moves the others. The profiles store the orders recorded from Safari 16.6, which Safari 17.0 sends too over HTTP/2, and those recorded from Safari 17.0 with cookies and over HTTP/1.1 and HTTP/3. A `Cookie` counts as one of the request's headers, whether it comes from the session's cookie jar, from `cookies=`, or from a `Set-Cookie` of a redirect, and each hop of a redirect takes the order of its own headers. The profiles pick the order with exactly the headers of the request, else the shortest that has them all:

* A page load typed into the address bar, the default headers of `safari_ios_16_7` and `safari_ios_17_0`: `accept`, `sec-fetch-site`, `accept-encoding`, `sec-fetch-mode`, `user-agent`, `accept-language`, `sec-fetch-dest`. `safari_ios_16_0` keeps its four default headers, without `Sec-Fetch-*`, and sends them in the order of this recording: `accept`, `accept-encoding`, `user-agent`, `accept-language`.
* With `Referer`, over HTTP/2: `accept`, `sec-fetch-site`, `sec-fetch-dest`, `accept-language`, `sec-fetch-mode`, `user-agent`, `referer`, `accept-encoding`. Over HTTP/3, with `priority`, the order is another one, also recorded.
* A `fetch()` with a body: `content-type`, `accept`, `sec-fetch-site`, `accept-language`, `accept-encoding`, `sec-fetch-mode`, `origin`, `user-agent`, `referer`, `content-length`, `sec-fetch-dest`.
* With cookies, a request with `Referer` puts `cookie` third, after `sec-fetch-site`, and a `fetch()` with a body puts it last. A reload with `Cache-Control` has an order of its own.
* Over HTTP/3, `safari_ios_17_0` sends the orders recorded from Safari 17.0 over HTTP/3, with `cookie` before `sec-fetch-dest` and a reload in its own order. Safari 16.6 was recorded over HTTP/3 without cookies and reloads, so `safari_ios_16_7` and `safari_ios_16_0` put `cookie` and `cache-control` after the recorded headers there.
* Headers that none of the recorded orders has go after these, in the order you set them. A set of headers that Safari was not recorded with gets the order of a larger recorded set without the missing headers. A hash table does not have to keep that order, so it can differ from what Safari sends.
* Over HTTP/1.1, `Host` and `Connection` are part of the hash, and the order changes. With cookies and `Referer`, Safari 17.0 sends `Host`, `Sec-Fetch-Site`, `Accept-Encoding`, `Cookie`, `Connection`, `Sec-Fetch-Mode`, `Accept`, `User-Agent`, `Referer`, `Sec-Fetch-Dest`, `Accept-Language`. The profiles send the orders recorded from Safari 17.0 over HTTP/1.1. Safari 16 was not recorded over HTTP/1.1, so `safari_ios_16_7` and `safari_ios_16_0` use the Safari 17.0 orders, because over HTTP/2 the two versions send the same orders. Requests without a `Cookie` or without a `Referer` were not recorded over HTTP/1.1, so their order is the recorded one without those headers, which Safari does not have to send. When a redirect turns a POST into a GET, the GET goes in the HTTP/1.1 order of its own headers.

A `header_order` on the session or the request replaces the order of all these profiles. Over HTTP/3, the Safari, Chrome on iOS, and `cfnetwork_ios_*` profiles keep a `priority` that it names in its place. If it does not name `priority`, the profile puts it right after the header that the client puts it after: `accept-language` for Safari 18 and later and Chrome on iOS, `accept` for URLSession.

Safari 18 and later profiles without a capture send the same set in the same order. The other Safari 17 and earlier profiles and the other app profiles are not checked against devices: they lack the `Sec-Fetch-*` and `Priority` headers. Safari, `cfnetwork_*`, and `mms_*` profiles capitalize names over HTTP/1.1. The other mobile app profiles use lower case. URLSession and Safari 16 and earlier were not recorded over HTTP/1.1. Which part of each Safari and URLSession profile was recorded, and from which device, is listed in [Where the Apple profiles come from](provenance.md). For exact emulation, see [Emulate Safari and app headers exactly](#emulate-safari-and-app-headers-exactly).

## Session parameters for profiles

These `Session` and `AsyncSession` parameters select and shape the profile.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `client_identifier` | `str` | `"chrome_160"` | The profile to impersonate. Cannot be combined with `ja3_string`. |
| `client_os` | `str` | `None` (derived from the profile) | The platform in the default headers: `"windows"`, `"macos"`, `"android"`, or `"ios"`. |
| `header_style` | `str` | `None` (`"okhttp"` for okhttp profiles, `"urlconnection"` for `urlconnection_android_*`, `"raw"` otherwise) | `"okhttp"` builds requests like okhttp 4.x, and `"urlconnection"` like Android's `HttpURLConnection`. `"raw"` sends headers exactly as passed. |
| `random_tls_extension_order` | `bool` | `True` | Shuffle the ClientHello extensions on every connection. Applies only to Chromium 110 and later profiles. |
| `tls_resumption` | `bool` or `None` | `None` (the profile's default) | Resume TLS sessions on repeat connections. On by default for Chrome, Edge, Brave, Opera, Firefox, and Android profiles. See [Resume TLS sessions](sessions.md#resume-tls-sessions). |
| `disable_session_tickets` | `bool` | `False` | Same as `tls_resumption=False`. |

## `tamamo.profiles` reference

The `tamamo.profiles` module holds the profile data and helpers. `Profiles`, `ALL_IDENTIFIERS`, `ALL_CLIENT_OS`, `ALL_HEADER_STYLES`, `find`, and `default_headers` are also available from `tamamo` directly.

| Name | Type | Description |
| --- | --- | --- |
| `Profiles` | Class | One constant per identifier, named in upper case, for example `Profiles.FIREFOX_148`. `Profiles.LATEST_CHROME` is `"chrome_160"`, `Profiles.LATEST_FIREFOX` is `"firefox_162"`, `Profiles.LATEST_SAFARI_IOS` is `"safari_ios_27_2"`, `Profiles.LATEST_SAFARI_MACOS` is `"safari_macos_27_2"`, `Profiles.LATEST_CHROME_IOS` is `"chrome_ios_27_2"`, and `Profiles.LATEST_CFNETWORK_IOS` is `"cfnetwork_ios_27_2"`. |
| `ALL_IDENTIFIERS` | `tuple[str, ...]` | All 131 identifiers. |
| `ALL_CLIENT_OS` | `tuple[str, ...]` | `("windows", "android", "ios", "macos")`. |
| `ALL_HEADER_STYLES` | `tuple[str, ...]` | `("okhttp", "urlconnection", "raw")`. |
| `HTTP3_FINGERPRINTS` | `frozenset[str]` | The 81 identifiers with a captured HTTP/3 fingerprint. `edge_99`, `edge_101`, `edge_131`, `edge_latest`, and `brave_146` use the capture of Chromium of the same major version, and Chrome on iOS shares the capture of Safari of the same iOS version: the iPhone sent the same QUIC and HTTP/3 from both. `safari_ios_16_0`, `safari_ios_18_5`, and `safari_ios_26_0` use the captures of Safari 16.6, 18.6, and 26.6, whose TLS matches theirs, `safari_ios_18_0` the QUIC of iOS 18.0 (URLSession in the iOS 18.0 Simulator, where Safari 18.0 stayed on TCP) with the HTTP/3 layer of Safari 18.6, `safari_macos_18_0` the capture of Safari 26.6 on macOS 15, `safari_macos_26_0` the capture of Safari on macOS 26, and `chrome_113` the capture of Chrome 112, whose TLS and HTTP/2 match it. The others use a capture of their own client. |
| `NO_HTTP3` | `dict[str, str]` | Identifiers whose client never sends HTTP/3, with the reason. |
| `NO_HTTP2` | `dict[str, str]` | Identifiers whose client never sends HTTP/2, with the reason. |
| `OKHTTP_IDENTIFIERS` | `frozenset[str]` | Identifiers whose default `header_style` is `"okhttp"`. |
| `URLCONNECTION_IDENTIFIERS` | `frozenset[str]` | Identifiers whose default `header_style` is `"urlconnection"`. |
| `FIREFOX_H2_EXTRA` | `tuple[tuple[str, str], ...]` | Headers Firefox adds over HTTP/2: `(("te", "trailers"),)`. |
| `ClientIdentifier`, `ClientOs`, `HeaderStyle` | Type aliases | `Literal` types for type checkers. |
| `find(value)` | Function | The identifiers that contain `value`, ignoring case, as a `list[str]`. |
| `default_headers(identifier, os_name=None, header_style=None)` | Function | The default headers of a profile, as `Headers`. |
| `sec_ch_ua(major, brand="Google Chrome", brand_version=None)` | Function | The `sec-ch-ua` value that Chromium `major` sends, as `str`. |
| `resumes_by_default(identifier)` | Function | `True` if the profile resumes TLS sessions when `tls_resumption` is not set. |
| `dalvik_user_agent(identifier)` | Function | The User-Agent that `HttpURLConnection` sends on the Android release of `identifier`, as `str`. |

### `default_headers()` parameters

`default_headers()` returns a `Headers` mapping: lookups ignore case and keep the spelling of the names. Browser, Safari, `cfnetwork_*`, and `mms_*` profiles spell names as the client does over HTTP/1.1, and so do `urlconnection_android_*` profiles with `header_style="raw"`. The other mobile app profiles use lower case.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `identifier` | `str` | Required | The profile identifier. |
| `os_name` | `str` | `None` (derived from the profile) | The platform: `"windows"`, `"macos"`, `"android"`, or `"ios"`. |
| `header_style` | `str` | `None` (the profile's default style) | With `"okhttp"` or `"urlconnection"`, the result is empty. |

### `sec_ch_ua()` parameters

`sec_ch_ua()` returns the value of the `sec-ch-ua` header that a Chromium browser of the given major version sends.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `major` | `int` | Required | The Chromium major version. It sets the GREASE brand and the brand order. |
| `brand` | `str` or `None` | `"Google Chrome"` | The browser brand, for example `"Microsoft Edge"` or `"Brave"`. `None` gives plain Chromium without a brand. |
| `brand_version` | `str` or `None` | `None` (the major version) | The version of the brand entry, for example a full version string. |

## Further reading

* [Sessions](sessions.md)
* [Diagnostics and fingerprint checks](diagnostics.md)
* [Known limitations](limitations.md)
* [Examples](../examples/README.md)
