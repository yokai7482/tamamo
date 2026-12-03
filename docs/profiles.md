# Browser and app profiles

A profile makes a session look like a specific browser or app on the wire. This page helps you choose a profile, set the platform, adjust the default headers, and look up every profile that tamamo ships.

## About profiles

You select a profile with the `client_identifier` parameter of `Session` or `AsyncSession`. The profile sets everything the server sees of the client before the first byte of the response:

* TLS ClientHello: cipher suites, extensions and their order, groups and key shares, Application-Layer Protocol Negotiation (ALPN), GREASE, and Encrypted Client Hello (ECH).
* HTTP/2: SETTINGS, WINDOW_UPDATE, priorities, and the pseudo-header order.
* HTTP/3 and QUIC, for 55 profiles: the ClientHello inside QUIC, transport parameters, the layout of Initial packets, SETTINGS, and QPACK.
* Default headers and the HTTP layer: browser style or okhttp style.

The default profile is `Profiles.LATEST_CHROME`, which is `"chrome_152"`. An unknown identifier raises `SessionConfigurationError` before any network access, and the message suggests similar names: `unknown client_identifier 'chrome_15'; did you mean: chrome_152, chrome_150, chrome_105`.

If no profile matches the client you need, you can describe the ClientHello yourself. For more information, see [Custom TLS fingerprints](custom-tls.md).

## Choose a profile

Pick the profile that matches the client your traffic should look like.

| You need | Profile |
| --- | --- |
| Desktop Chrome | `chrome_152` (default), `chrome_146`, or an older `chrome_*` |
| Edge, Brave, or Opera | `edge_131`, `brave_146`, `opera_91` |
| Firefox | `firefox_161`, `firefox_159`, or an older `firefox_*` |
| Safari on a Mac, iPhone, or iPad | `safari_macos_26_0`, `safari_ios_18_5`, `safari_ipad_15_6` |
| An Android app on okhttp | `conscrypt_android_latest`, `okhttp4_conscrypt`, `okhttp4_android_13` |
| Tor Browser | `tor_145` |

Pass the identifier as a string or as a `Profiles` constant. Every identifier has a constant with the same name in upper case.

```python
from tamamo import Profiles, Session

Session(client_identifier="firefox_148")
Session(client_identifier=Profiles.SAFARI_IOS_18_5)
Session(client_identifier="okhttp4_android_13")   # an Android app on okhttp
```

## Find a profile identifier

`ALL_IDENTIFIERS` holds every identifier. `find()` returns the identifiers that contain a string, ignoring case.

```python
from tamamo import ALL_IDENTIFIERS, find

print(len(ALL_IDENTIFIERS))   # 95
print(find("safari_ios"))
# ['safari_ios_15_5', 'safari_ios_15_6', ..., 'safari_ios_26_0']
```

## Select the platform

`client_os` sets the platform in the default headers. It is one of `"windows"`, `"macos"`, `"android"`, or `"ios"`. It does not change TLS: Chrome sends the same ClientHello on Windows and on Android.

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
* On `android`: also `sec-ch-ua-mobile: ?1`, and the request has no `Upgrade-Insecure-Requests` or `Sec-Fetch-User`.
* On `ios`: the whole set. Chrome on iOS runs on WebKit, so it sends a `CriOS` User-Agent, no client hints, and no `Sec-Fetch-*` headers.

Only the desktop variants (Windows) are checked against browser captures.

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

Safari and the app profiles have no header captures. Their default headers are a plausible set, not a copy of a device. To match a real device or app, set the headers yourself.

1. Capture the headers the device or app sends.
1. Assign them to `s.headers` in the captured order. The new mapping replaces the whole set.
1. If a request must use a different order, pass `header_order=` to that request.

```python
from tamamo import Session

with Session(client_identifier="safari_ios_18_5") as s:
    s.headers = {
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        ),
        "Sec-Fetch-Site": "none",
        "Accept-Encoding": "gzip, deflate, br",
        "Sec-Fetch-Mode": "navigate",
        "User-Agent": (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) ..."
        ),
        "Accept-Language": "en-US,en;q=0.9",
        "Sec-Fetch-Dest": "document",
    }
```

Pass the User-Agent and the headers of a specific app yourself too.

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
* `json=` sends `Content-Type: application/json`, and `data=dict` sends `application/x-www-form-urlencoded`. `data=bytes` has no implicit `Content-Type`, like a `RequestBody` without a `MediaType`. If the app sends `application/json; charset=utf-8`, pass it explicitly.
* Connections are reused as in the okhttp `ConnectionPool`: up to 5 idle connections for 5 minutes.
* A request of up to 8 KiB, headers and body together, goes out in one write, as one TLS record, like Conscrypt does.
* HTTP/2 uses the same header order, and `Host` becomes `:authority`. SETTINGS is `4:16777216`, WINDOW_UPDATE is `16711681`, the pseudo-header order is `m,p,a,s`, and the first stream id is 3. One difference from okhttp: the HTTP/2 encoder splits `cookie` into separate fields, while okhttp sends one.
* Redirects: a 302 after `POST` becomes a `GET` without a body and without `Referer`. A 307 keeps the body.
* The output is checked byte for byte against real okhttp 4.12.0 on the same local server.

## Profile list

tamamo ships 95 profiles. The table lists every identifier, what it impersonates, the platform it uses when you do not pass `client_os`, and where its HTTP/3 fingerprint comes from.

| Family | Identifiers | Default `client_os` | HTTP/3 |
| --- | --- | --- | --- |
| Chrome | `chrome_103`, `chrome_104`, `chrome_105`, `chrome_106`, `chrome_107`, `chrome_108`, `chrome_109`, `chrome_110`, `chrome_111`, `chrome_112`, `chrome_116_PSK`, `chrome_116_PSK_PQ`, `chrome_117`, `chrome_120`, `chrome_124`, `chrome_130_PSK`, `chrome_131`, `chrome_131_PSK`, `chrome_133`, `chrome_133_PSK`, `chrome_144`, `chrome_144_PSK`, `chrome_146`, `chrome_146_PSK`, `chrome_150`, `chrome_150_PSK`, `chrome_152`, `chrome_152_PSK` | `windows` | Captured from the browser |
| Edge | `edge_99`, `edge_101`, `edge_131`, `edge_latest` (the same as `edge_131`) | `windows` | Chromium capture of the same major version |
| Brave | `brave_146`, `brave_146_PSK` | `windows` | Chromium 146 capture |
| Opera | `opera_89`, `opera_90`, `opera_91` | `windows` | Captured from the browser |
| Firefox | `firefox_102`, `firefox_104`, `firefox_105`, `firefox_106`, `firefox_108`, `firefox_110`, `firefox_117`, `firefox_120`, `firefox_123`, `firefox_132`, `firefox_133`, `firefox_135`, `firefox_146_PSK`, `firefox_147`, `firefox_147_PSK`, `firefox_148`, `firefox_159`, `firefox_161` | `windows` | Captured from the browser |
| Tor Browser | `tor_145` (Firefox ESR 128 TLS) | `windows` | Not supported: Tor Browser does not use HTTP/3 |
| Safari on macOS | `safari_15_6_1`, `safari_16_0`, `safari_macos_17_0`, `safari_macos_18_0`, `safari_macos_26_0` | `macos` | Library defaults |
| Safari on iOS and iPadOS | `safari_ios_15_5`, `safari_ios_15_6`, `safari_ios_16_0`, `safari_ios_17_0`, `safari_ios_18_0`, `safari_ios_18_5`, `safari_ios_26_0`, `safari_ipad_15_6` | `ios` | Library defaults |
| Android apps on okhttp, older Android | `okhttp4_android_7`, `okhttp4_android_8`, `okhttp4_android_9` | `android` | Not supported: okhttp 4 has no HTTP/3 |
| Android apps on okhttp, current Android | `okhttp4_android_10`, `okhttp4_android_11`, `okhttp4_android_12`, `okhttp4_android_13`, `okhttp4_conscrypt`, `conscrypt_android_latest` | `android` | Not supported: okhttp 4 has no HTTP/3 |
| Mobile apps | `zalando_android_mobile`, `zalando_ios_mobile`, `nike_android_mobile`, `nike_ios_mobile`, `mms_ios`, `mms_ios_1`, `mms_ios_2`, `mms_ios_3`, `mesh_ios`, `mesh_ios_1`, `mesh_ios_2`, `mesh_android`, `mesh_android_1`, `mesh_android_2`, `confirmed_ios`, `confirmed_android` | From the name: `ios` or `android` | Library defaults |
| Python scripts | `cloudscraper` (TLS 1.2, CBC cipher suites only) | `windows` | Not supported: Python `requests` has no HTTP/3 |

"Library defaults" means that `http_version="3"` works but emits a `UserWarning`: the QUIC handshake and the HTTP/3 settings are the library's defaults, not the client's. "Not supported" means that `http_version="3"` raises `SessionConfigurationError`, because the real client never sends HTTP/3. These clients are listed in `tamamo.profiles.NO_HTTP3`, and the profiles with a captured HTTP/3 fingerprint are listed in `tamamo.profiles.HTTP3_FINGERPRINTS`. For more information, see [HTTP/1.1, HTTP/2, and HTTP/3](protocols.md).

Some identifiers are aliases with the same fingerprint: `mms_ios` and `mms_ios_1`, `mesh_ios` and `mesh_ios_1`, `mesh_android` and `mesh_android_1`, and `edge_latest` and `edge_131`.

### Identifier suffixes

Two suffixes mark variants of a browser version:

* `_PSK`: The ClientHello carries the `pre_shared_key` extension. Repeat connections to a server that issued a session ticket resume the TLS 1.3 session, like a browser on a repeat visit. Without `_PSK`, every connection is a full handshake.
* `_PQ`: The ClientHello uses post-quantum key exchange. `chrome_116_PSK_PQ` sends X25519Kyber768, like Chrome 116 with PostQuantumKyber turned on.

### Profile sources

The upstream tls-client library v1.16.0 provides 83 profiles. tamamo adds 12: `edge_99`, `edge_101`, `edge_131`, `edge_latest`, `firefox_159`, `firefox_161`, `tor_145`, `safari_macos_17_0`, `safari_macos_18_0`, `safari_macos_26_0`, `conscrypt_android_latest`, and `okhttp4_conscrypt`. tamamo also replaces the ClientHello of every upstream `firefox_*` profile with a capture of stock Firefox, see [Notes by family](#notes-by-family).

The reference ClientHello of each profile (JA3, JA4, ALPN, extension order, and the Akamai HTTP/2 fingerprint) is stored in `tests/fixtures/profiles.json`, and a test checks every build against it. For more information, see [Developing tamamo](development.md).

## Notes by family

Each family has details that affect what the server sees:

* Chromium (Chrome, Edge, Brave, and Opera): Chromium shuffles the ClientHello extensions on every connection. `random_tls_extension_order=True`, the default, does the same. Other clients send their own fixed order, and the parameter has no effect on them.
* Edge: Edge uses the Chromium TLS stack with Edge headers: `Edg/` in the User-Agent and the Edge brand in `sec-ch-ua`. `edge_99` sends the Chrome 100 ClientHello, `edge_101` the Chrome 110 ClientHello, and `edge_131` and `edge_latest` the Chrome 131 ClientHello. HTTP/2 SETTINGS, the `priority` header, and HTTP/3 are those of Chromium of the same version.
* Firefox: The ClientHello of every `firefox_*` profile is the first ClientHello that stock Firefox of that version sends from a fresh profile, stored in `native/firefox_hellos.json`. Cipher suites, extensions and their order, groups, key share groups, signature algorithms, padding, and the GREASE ECH extension match it byte for byte. Only the values that Firefox also changes on every connection differ: the random, the session ID, the key shares, the server name, and the GREASE ECH payload. As in Firefox, the GREASE ECH AEAD is AES-128-GCM or ChaCha20-Poly1305 at random. Firefox 104 and 105 send GREASE ECH on some first connections only, and their profiles leave it out. `firefox_159` and `firefox_161` use the HTTP/2 layer of `firefox_148`, which their captures match, and an HTTP/3 layer captured from their own builds, without QUIC version 2. For more information, see [Firefox 159 and later do not offer QUIC version 2](limitations.md#firefox-159-and-later-do-not-offer-quic-version-2). To check a profile without a network, see [Read a fingerprint offline](diagnostics.md#read-a-fingerprint-offline).
* Safari on macOS 17 and later: Safari sends the same ClientHello as Safari 16, so `safari_macos_*` has the same JA4 as `safari_16_0`. The headers differ.
* Android apps on okhttp: `okhttp4_android_7` to `okhttp4_android_9` send the TLS 1.2 ClientHello of old Android. `okhttp4_android_10` to `okhttp4_android_13`, `conscrypt_android_latest`, and `okhttp4_conscrypt` send one and the same ClientHello of modern Android: okhttp on top of the system Conscrypt, TLS 1.3, 15 cipher suites without GREASE, 13 extensions with padding to 512 bytes, and X25519 as the only key share. A repeat connection with a session ticket sends a resumption ClientHello with `pre_shared_key`. To turn this off, set `disable_session_tickets=True`. HTTP/2 is like okhttp, with the Akamai fingerprint `4:16777216|16711681|0|m,p,a,s`. For an app on current Android, use `conscrypt_android_latest` or `okhttp4_conscrypt`.
* cloudscraper: The `cloudscraper` profile sends TLS 1.2 with CBC cipher suites only and `encrypt_then_mac` (RFC 7366). `encrypt_then_mac` is fully implemented and works with OpenSSL servers. The default headers are those of `chrome_131`.

## Default headers

The default headers depend on the profile family. `default_headers(identifier)` returns them, and a new session starts with them.

| Family | Default header set | Checked against browser captures |
| --- | --- | --- |
| Chrome, Edge, Brave, Opera | The browser's navigation headers, including `sec-ch-ua*` and `Sec-Fetch-*` | Yes, over HTTP/1.1 and HTTP/2 |
| Firefox, Tor Browser | The browser's navigation headers, including `Sec-Fetch-*` | Yes, over HTTP/1.1 and HTTP/2 |
| Safari, `mms_*` | `user-agent`, `accept`, `accept-language`, `accept-encoding` | No |
| Other mobile apps on iOS | A WebView User-Agent, `accept: */*`, `accept-encoding`, `accept-language` | No |
| Other mobile apps on Android | `user-agent: okhttp/4.12.0`, `accept: */*`, `accept-encoding: gzip` | No |
| okhttp profiles | None with `header_style="okhttp"`; with `"raw"`, the same set as other Android apps | No |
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
* Firefox and Tor Browser profiles put the headers that a request adds where Firefox puts them: `Content-Type`, `Content-Length`, `Origin`, and `Alt-Used` after `Accept-Encoding`, then `Connection`, then `Referer` and `Cookie` before `Upgrade-Insecure-Requests`. Over HTTP/2, the order is the same without `Host` and `Connection`. Other headers follow in the order you set them. This order was recorded from stock Firefox 102 to 161. A `header_order` on the session or the request replaces it.

### Safari and app profiles

The Safari and app headers are not checked against devices. They lack the `Sec-Fetch-*` and `Priority` headers that modern Safari sends, and the names are lower case even over HTTP/1.1, while Safari capitalizes them. Over HTTP/2 and HTTP/3, case does not matter. For exact emulation, see [Emulate Safari and app headers exactly](#emulate-safari-and-app-headers-exactly).

## Session parameters for profiles

These `Session` and `AsyncSession` parameters select and shape the profile.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `client_identifier` | `str` | `"chrome_152"` | The profile to impersonate. Cannot be combined with `ja3_string`. |
| `client_os` | `str` | `None` (derived from the profile) | The platform in the default headers: `"windows"`, `"macos"`, `"android"`, or `"ios"`. |
| `header_style` | `str` | `None` (`"okhttp"` for okhttp profiles, `"raw"` otherwise) | `"okhttp"` builds requests like okhttp 4.x. `"raw"` sends headers exactly as passed. |
| `random_tls_extension_order` | `bool` | `True` | Shuffle the ClientHello extensions on every connection. Applies only to Chromium profiles. |
| `disable_session_tickets` | `bool` | `False` | Do not resume TLS sessions. |

## `tamamo.profiles` reference

The `tamamo.profiles` module holds the profile data and helpers. `Profiles`, `ALL_IDENTIFIERS`, `ALL_CLIENT_OS`, `ALL_HEADER_STYLES`, `find`, and `default_headers` are also available from `tamamo` directly.

| Name | Type | Description |
| --- | --- | --- |
| `Profiles` | Class | One constant per identifier, named in upper case, for example `Profiles.FIREFOX_148`. `Profiles.LATEST_CHROME` is `"chrome_152"`, and `Profiles.LATEST_FIREFOX` is `"firefox_161"`. |
| `ALL_IDENTIFIERS` | `tuple[str, ...]` | All 95 identifiers. |
| `ALL_CLIENT_OS` | `tuple[str, ...]` | `("windows", "android", "ios", "macos")`. |
| `ALL_HEADER_STYLES` | `tuple[str, ...]` | `("okhttp", "raw")`. |
| `HTTP3_FINGERPRINTS` | `frozenset[str]` | The 55 identifiers with a captured HTTP/3 fingerprint. Edge and Brave profiles use the capture of Chromium of the same major version; the others use a capture of their own browser. |
| `NO_HTTP3` | `dict[str, str]` | Identifiers whose client never sends HTTP/3, with the reason. |
| `OKHTTP_IDENTIFIERS` | `frozenset[str]` | Identifiers whose default `header_style` is `"okhttp"`. |
| `FIREFOX_H2_EXTRA` | `tuple[tuple[str, str], ...]` | Headers Firefox adds over HTTP/2: `(("te", "trailers"),)`. |
| `ClientIdentifier`, `ClientOs`, `HeaderStyle` | Type aliases | `Literal` types for type checkers. |
| `find(value)` | Function | The identifiers that contain `value`, ignoring case, as a `list[str]`. |
| `default_headers(identifier, os_name=None, header_style=None)` | Function | The default headers of a profile, as `Headers`. |
| `sec_ch_ua(major, brand="Google Chrome", brand_version=None)` | Function | The `sec-ch-ua` value that Chromium `major` sends, as `str`. |

### `default_headers()` parameters

`default_headers()` returns a `Headers` mapping: lookups ignore case and keep the spelling of the names. Browser profiles spell names as the browser does over HTTP/1.1. Safari and app profiles use lower case.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `identifier` | `str` | Required | The profile identifier. |
| `os_name` | `str` | `None` (derived from the profile) | The platform: `"windows"`, `"macos"`, `"android"`, or `"ios"`. |
| `header_style` | `str` | `None` (the profile's default style) | With `"okhttp"`, the result is empty. |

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
