# Diagnostics and fingerprint checks

tamamo can show the fingerprint a request actually sent, read the fingerprint of a profile without a network, save a session's configuration, compare fingerprints, check the TCP/IP fingerprint against the profile's OS, and describe a request for a bug report. This page shows how to use these tools and lists their options.

## About the diagnostic tools

Every response carries the fingerprint of what went out on the wire. Four more tools build on it:

* `describe()`: Read the fingerprint of a profile or a session offline, from a request to a local server.
* `export_profile()` and `from_profile()`: Save a session's configuration to JSON and restore it on another machine.
* `fingerprint_diff()`: Check that a request went out with the expected fingerprint.
* `tcp_fingerprint()` and `parse_syn()`: Compare the TCP SYN that the target sees with the OS that the profile claims.
* `Response.trace()`: Describe a request and its response without secrets, to attach to a bug report.

For the fields of `r.fingerprint` and the connection details in `r.connection_info`, see [Working with responses](responses.md).

## Check the fingerprint of a response

Read `r.fingerprint` after a request. The fingerprint is computed from the bytes that went out to the network, so any server works.

```python
from tamamo import Session

with Session(client_identifier="chrome_152") as s:
    r = s.get("https://example.com/")
    print(r.fingerprint["ja4"])                  # t13d1517h2_8daaf6152771_...
    print(r.fingerprint["ja3"])
    print(r.fingerprint["akamai_fingerprint"])   # HTTP/2
```

## Read a fingerprint offline

Call `tamamo.describe()` with a profile name to get its JA3, JA4, Akamai fingerprint, User-Agent, and request headers. tamamo starts a TLS server on 127.0.0.1 for the call and reads the fingerprint from the bytes that the session sends to it, so no outside service is needed.

```python
import tamamo

d = tamamo.describe("firefox_159")
print(d["ja4"])                  # t13d1517h2_8daaf6152771_3cbfd9057e0d
print(d["akamai_fingerprint"])   # 1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s
print(d["user_agent"])
print(d["header_order"])
```

Keyword arguments are session options, so you can check how an option changes the fingerprint. For example, `http_version="1.1"` offers only `http/1.1` in ALPN, and the JA4 changes to `t13d1517h1_...`:

```python
d = tamamo.describe("firefox_159", http_version="1.1")
print(d["ja4"], d["http_version"])   # t13d1517h1_8daaf6152771_3cbfd9057e0d 1.1
```

To check a session you already configured, pass the session itself. The session sends nothing: `describe()` uses a new session with the same configuration.

```python
from tamamo import Session, describe, fingerprint_diff

with Session(client_identifier="firefox_159", client_os="macos") as s:
    print(describe(s)["user_agent"])

print(fingerprint_diff(describe("firefox_148"), describe("firefox_159")))
```

The server name and the `Host` header are `localhost`, which matters for JA4: its fourth character is `d` for a domain name. For the other fields, see [`describe()` reference](#describe-reference).

## Save and restore a session configuration

To reproduce a session on another machine:

1. Send at least one request, so that the export includes the fingerprint.
1. Call `s.export_profile()` and save the result as JSON.
1. On the other machine, load the JSON and pass it to `Session.from_profile()`. Pass the proxy, timeouts, and other environment settings as keyword arguments.
1. Set again any credential headers that the export left out. Their names are in `omitted_headers`.

```python
import json

from tamamo import Session

with Session(client_identifier="chrome_152", http_version="2") as s:
    s.get("https://example.com/")
    profile = s.export_profile()

with open("profile.json", "w") as f:
    json.dump(profile, f, indent=1)

# Later, on another machine
with open("profile.json") as f:
    profile = json.load(f)

with Session.from_profile(profile, proxy="socks5://127.0.0.1:1080") as s:
    r = s.get("https://example.com/")
```

`AsyncSession.from_profile()` works the same way. For more information, see [`export_profile()` reference](#export_profile-reference).

## Compare fingerprints

Pass the expected and the actual fingerprint to `fingerprint_diff()`. Each argument can be a `Response`, an `export_profile()` document, or a fingerprint dictionary such as `r.fingerprint`. An empty list means the fingerprints match.

Chrome shuffles the ClientHello extensions on every connection, and the Chromium 110 and later profiles do the same (`random_tls_extension_order=True`). So two requests with the same Chromium profile give `kind="order"` differences in `ja3.extensions` and `tls_extensions`. These differences are expected, and JA4 does not depend on the order. To see only the real differences, filter them out:

```python
from tamamo import Session, fingerprint_diff

with Session(client_identifier="chrome_152") as s:
    s.get("https://example.com/")
    profile = s.export_profile()

with Session.from_profile(profile) as s:
    r = s.get("https://example.com/")
    problems = [d for d in fingerprint_diff(profile, r) if d["kind"] != "order"]
    print(problems or "same fingerprint")
```

Two different profiles differ in many fields. For example, `chrome_152` and `firefox_147` over HTTP/2 give these differences as `(field, kind)` pairs:

```python
[("ja4", "value"), ("ja4_r", "value"), ("ja3.ciphers", "set"),
 ("ja3.extensions", "set"), ("ja3.groups", "set"),
 ("akamai_fingerprint", "value"), ("tls_extensions", "set"),
 ("header_order", "set")]
```

## Check the TCP/IP fingerprint

A server can read the operating system from the first packet of a connection, the TCP SYN: its TTL, its window, and the TCP options and their order. FoxIO JA4T, p0f, and Zardaxt classify clients this way. The SYN comes from the operating system that opens the connection, which is your host, your proxy, or your VPN exit. By default, tamamo does not change it, so a profile that claims Windows can arrive in a Linux SYN. For why, see [The TCP/IP fingerprint comes from your OS](limitations.md#the-tcpip-fingerprint-comes-from-your-os). On Windows, the `tcp_syn` option sends the SYN of another OS. See [Send the TCP SYN of another OS](tcp-syn.md).

`tamamo.tcp_fingerprint()` compares the SYN with the OS that the profile claims. Without `echo_url`, it sends nothing. It reads the TCP settings of this host and reports the SYN that the host is expected to send:

```python
import tamamo

report = tamamo.tcp_fingerprint("chrome_160")
print(report["claimed_os"])                  # windows
print(report["host"]["expected"]["ja4t"])    # 64240_2-1-3-1-1-4_1460_8 on stock Windows
print(report["basis"], report["verdict"])    # expected, not observed  match
```

An expected SYN is not an observed one. A VPN, a system-wide proxy, or a NAT that rewrites packets changes what the target sees, and the report cannot detect them. With a proxy in the session options or in the environment, the target sees the proxy's SYN, and the verdict is `unknown`.

To see the SYN that arrives, run the echo server `scripts/syn_echo.py` on a Linux server and pass its URL. tamamo sends one `GET` request to it with the session options you give, through the same proxy as your other requests, and compares the SYN that the server saved:

```shell
# On the Linux server
python3 syn_echo.py --port 8080
```

```python
report = tamamo.tcp_fingerprint("chrome_160", echo_url="http://203.0.113.5:8080/", proxy="socks5://127.0.0.1:1080")
print(report["observed"]["ja4t"])            # 64240_2-4-8-1-3_1460_7 from a Linux proxy
print(report["verdict"])                     # differs
print(report["explanation"])
for item in report["advice"]:
    print("-", item)
```

The echo server uses only the Python standard library. Copy `scripts/syn_echo.py` and `tamamo/_tcpfp.py` to the same directory on the server, or install tamamo there. It works only on Linux, which can save the SYN of a connection for the program that accepts it (`TCP_SAVE_SYN`), and it needs no root. The script's docstring describes its options, including HTTPS. `echo_url` also accepts the JSON of the Zardaxt classifier (`/classify?detail=1`).

On the command line, the same report is `--tcp-fingerprint`, and `--tcp-fingerprint-json` prints it as JSON. A URL names the echo server:

```shell
tamamo --tcp-fingerprint -p safari_ios_27_2
tamamo --tcp-fingerprint -p chrome_160 -x socks5://127.0.0.1:1080 http://203.0.113.5:8080/
```

To parse a SYN that you captured yourself, call `tamamo.parse_syn()` with the bytes of the IP and TCP headers:

```python
syn = tamamo.parse_syn(packet)
print(syn["ja4t"], syn["layout"], syn["initial_ttl"])   # 64240_2-1-3-1-1-4_1460_8 mss,nop,ws,nop,nop,sok 128
```

If the verdict is `differs`, use one of these fixes:

* On Windows, pass `tcp_syn="profile"` to send the SYN of the OS that the profile claims. It needs the WinDivert driver and administrator rights. See [Send the TCP SYN of another OS](tcp-syn.md). With the option, the report shows the SYN that it sends.
* Run tamamo on a host with the OS that the profile claims, or pick a profile for the OS you have.
* Send the requests through a proxy or a VPN whose exit runs the OS that the profile claims.
* On Windows with TCP timestamps turned on, turn them off as administrator: `netsh int tcp set global timestamps=disabled`. Stock Windows sends no timestamps.

## Share a request trace in a bug report

Call `r.trace()` to get a JSON-compatible description of the request and the response, with credentials redacted.

```python
import json

from tamamo import Session

with Session() as s:
    r = s.get("https://example.com/x?token=SECRET", headers={"X-Trace": "t1"})
    print(json.dumps(r.trace(redact=("X-Trace",)), indent=1))
```

> [!WARNING]
> The SHA-256 of a short body with a secret, such as a password in a form, can be brute-forced. Check the body digests before you publish a trace.

For what the trace hides, see [`Response.trace()` reference](#responsetrace-reference).

## Check profiles against reference fingerprints

`tests/fixtures/profiles.json` stores a reference for each profile: JA3, JA4, JA4_r, ALPN, extension order, the Akamai fingerprint, and the header order. `tests/test_profile_fixtures.py` compares the current build with it. To compare by hand or to update the reference, run `scripts/profile_fixtures.py`:

```shell
python scripts/profile_fixtures.py            # show the differences
python scripts/profile_fixtures.py --update   # overwrite the reference
```

The script builds the fingerprints offline, with a local TLS server and a sniffing relay, and exits with status 1 when they differ from the reference.

Headers captured from browsers are stored in `tests/fixtures/browser_headers.json`, and `tests/test_browser_headers.py` compares the default headers of the profiles with them.

HTTP/3 fingerprints are stored separately, in `native/h3profiles.json`, and `tests/test_h3_fingerprints.py` checks them. For how to capture new recordings, see [Developing tamamo](development.md).

## `export_profile()` reference

`export_profile()` returns a dictionary that can be serialized to JSON.

```python
profile = session.export_profile(
    include_fingerprint=True, include_secrets=False)
```

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `include_fingerprint` | `bool` | `True` | Add the `fingerprint` block with the session's last fingerprint. |
| `include_secrets` | `bool` | `False` | Export credential headers with their values instead of listing their names in `omitted_headers`. |

The document has this structure:

```python
{
    "format": "tamamo.profile",
    "version": 1,
    "tamamo": "0.6.1",
    "transport": {                  # the parameters that define the fingerprint
        "client_identifier": "chrome_152",
        "client_os": "windows",
        "header_style": "raw",
        "http_version": "auto",
        # + every explicitly set ClientHello, HTTP/2, and HTTP/3 parameter
    },
    "headers": [["Connection", "keep-alive"], ["sec-ch-ua", "..."], ...],
    "omitted_headers": ["Authorization", "X-Api-Key"],
    "fingerprint": {                # last fingerprint, if a request was made
        "ja3": "...", "ja3_hash_md5": "...", "ja4": "...", "ja4_r": "...",
        "akamai_fingerprint": "...", "alpn_offered": [...],
        "tls_extensions": [...], "header_order": [...], "source": "wire",
    },
}
```

`headers` lists the session headers in the order they are sent. `omitted_headers` appears only when the export left out a header, and `fingerprint` appears only after a request.

### What the export contains

`transport` holds the profile, the platform, the header style, `http_version`, and the explicitly set fingerprint parameters: `ja3_string`, the ClientHello lists, `h2_settings`, `pseudo_header_order`, `random_tls_extension_order`, `force_http1`, `disable_http3`, `keep_alpn`, `trust_anchors_payload`, and others. Values equal to the defaults are not written. Byte fields are encoded as text: `ech_config_list` and `key_share_data` in base64, `trust_anchors_payload` in hex.

The export leaves out the proxy settings (`proxy`, `udp_proxy`, `proxy_auth`, `proxy_verify`, `trust_env`, and `no_proxy`), timeouts, `retries`, cookies, `verify`, `local_address`, `resolve`, `dns`, and `max_content_size`. These settings describe the environment, secrets, or limits, not the fingerprint. Pass them as keyword arguments to `from_profile()`.

Headers with credentials are not exported: `Authorization`, `Cookie`, and headers whose name contains `token`, `secret`, `session`, `auth`, `key`, `cookie`, `passw`, `signature`, or `credential`. Their names are listed in `omitted_headers`.

`fingerprint.header_order` leaves out headers that depend on the particular request: `Cookie`, `Content-Length`, `Content-Type`, `Transfer-Encoding`, `Authorization`, `Proxy-Authorization`, `Referer`, `Origin`, `Range`, and the conditional `If-*` headers.

## `from_profile()` reference

`from_profile()` creates a session from an `export_profile()` document.

```python
session = Session.from_profile(profile, **overrides)
session = AsyncSession.from_profile(profile, **overrides)
```

The transport parameters and the headers are restored exactly: the order, the spelling of the names, and the removed headers. `overrides` are any constructor parameters, such as `proxy=`, `timeout=`, `verify=`, or `cookies=`, and they take precedence over the values from the profile. If `overrides` contains `headers=`, it replaces the exported headers.

An invalid document raises `SessionConfigurationError` with one of these messages.

| Document | Message |
| --- | --- |
| A different `format` | `not a tamamo.profile document` |
| `version` newer than supported | `profile version 2 is newer than this tamamo supports (1); upgrade tamamo` |
| `version` is not a positive integer | `invalid profile version: '1'` |
| `transport` is not an object | `profile 'transport' must be an object` |
| An unknown parameter in `transport`, for example `proxy` | `unknown profile option(s): proxy` |
| `headers` is not a list of pairs | `profile 'headers' must be a list of [name, value] pairs` |
| Conflicting parameters | The same message as from the constructor |

## `fingerprint_diff()` reference

`fingerprint_diff()` returns a list of differences between two fingerprints.

```python
differences = fingerprint_diff(expected, actual)
```

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `expected` | `Response`, `dict` | Required | The reference: a `Response`, an `export_profile()` document, or a fingerprint dictionary. Only the fields present here are checked. |
| `actual` | `Response`, `dict` | Required | The fingerprint to check, in any of the same forms. |

Any other argument type raises `TypeError`. Each difference is a dictionary with the keys `field`, `kind`, `expected`, and `actual`. A `set` difference also has `missing` and `unexpected`.

| `kind` | Meaning |
| --- | --- |
| `value` | The values differ. |
| `missing` | The field is in `expected` but not in `actual`. |
| `order` | The same elements in a different order. |
| `set` | A different set of elements. `missing` is what `actual` lacks, and `unexpected` is what it has in excess. |

These fields are compared, in this order:

* `ja4` and `ja4_r`.
* `ja3`, by component: `ja3.version`, `ja3.ciphers`, `ja3.extensions`, `ja3.groups`, and `ja3.point_formats`.
* `ja3_hash_md5`, only if `ja3` is not available on both sides.
* `akamai_fingerprint`.
* `alpn_offered`, `alpn_negotiated`, `tls_version`, `tls_cipher`, and `http_protocol`.
* `tls_extensions` and `header_order`.

GREASE values are ignored.

## `describe()` reference

`describe()` returns the fingerprint of a profile, read from a request to a local server.

```python
fingerprint = describe(profile=None, **options)
```

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `profile` | `str`, `Session`, `AsyncSession`, `dict`, or `None` | `None` | A profile name, a session whose configuration to use, or an `export_profile()` document. `None` uses the default profile. |
| `options` | Keyword arguments | None | Session options, such as `http_version=`, `client_os=`, `headers=`, or `ja3_string=`. They take precedence over the configuration from `profile`. |

One `GET` request goes to a TLS server that tamamo starts on 127.0.0.1 for the call and stops after it. Certificate verification is off for this request, and a proxy from a session or from the environment is ignored.

These options raise `SessionConfigurationError`, because they would send the request elsewhere or over UDP:

* `proxy=`, `udp_proxy=`, `local_address=`, `resolve=`, and `dns=`.
* `http_version="3"`. For the HTTP/3 fingerprints of the profiles that have them, see `profiles.HTTP3_FINGERPRINTS`.

The result is a dictionary with these keys.

| Key | Description |
| --- | --- |
| `client_identifier` | The profile name. |
| `user_agent` | The `User-Agent` header that was sent, or `None`. |
| `http_version` | The negotiated version: `"2"` or `"1.1"`. |
| `ja3`, `ja3_hash_md5`, `ja4`, `ja4_r` | The TLS fingerprints, as in `r.fingerprint`. |
| `akamai_fingerprint`, `akamai_hash_sha256_96` | The HTTP/2 fingerprint. `None` over HTTP/1.1. |
| `alpn_offered`, `tls_extensions`, `tls_version` | The ALPN protocols and extension types of the ClientHello, and the negotiated TLS version. |
| `request_headers` | The request headers as `[name, value]` pairs, in the order they were sent. Over HTTP/2, the pseudo-headers come first. |
| `header_order` | The header names in the order they were sent, without pseudo-headers. |
| `tls_resumption` | Whether the session resumes TLS sessions on repeat connections: the profile's default or the `tls_resumption` option. `None` for a `ja3_string` session without the option. The described request itself is a first connection, so `tls_extensions` never includes `pre_shared_key`. |

You can pass the result to `fingerprint_diff()` as either argument.

## `tcp_fingerprint()` reference

`tcp_fingerprint()` compares the TCP SYN that the target sees, or that this host is expected to send, with the OS that a profile claims.

```text
report = tcp_fingerprint(profile=None, /, *, echo_url=None, **options)
```

`profile` is positional only, and `echo_url` is keyword only: write `tcp_fingerprint("safari_ios_27_2")`, not `tcp_fingerprint(profile="safari_ios_27_2")`.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `profile` | `str`, `Session`, `AsyncSession`, or `None` | `None` | A profile name, or a session whose configuration to use. `None` uses the default profile. Positional only. |
| `echo_url` | `str` or `None` | `None` | The URL of a SYN echo server. With `None`, nothing is sent. |
| `options` | Keyword arguments | None | Session options, such as `client_os=`, `proxy=`, `udp_proxy=`, or `trust_env=`. They decide the OS that the profile claims and the route of the request. |

An unknown profile or an invalid proxy URL (in the options or in a proxy environment variable) raises `SessionConfigurationError`, and an unknown option raises `TypeError`. A reply from `echo_url` that is not `200 OK`, not JSON, in no known format, or with a field of the wrong type or range raises `ValueError`. Network errors raise the same exceptions as a request.

The OS that a profile claims comes from `client_os` or from the profile. Android browser and app profiles, such as `okhttp4_android_13`, claim Android. iOS profiles, such as `safari_ios_27_2` and `cfnetwork_ios_27_2`, claim iOS. A Tor profile sends Tor Browser's fingerprint with a Windows User-Agent. Through a Tor client (a `socks5h://` proxy), the target sees the SYN of the Tor exit relay; without one, it sees the SYN of this host. A session with a custom User-Agent or a `ja3_string` still claims the OS of its profile, which is Windows for the default profile. To name the OS that such a client claims, pass `client_os=`, for example `tcp_fingerprint(client_os="linux", ja3_string=...)`.

The result is a dictionary with these keys.

| Key | Description |
| --- | --- |
| `profile` | The profile name. |
| `claimed_os`, `claimed_os_note` | The OS family that the profile claims: `windows`, `macos`, `ios`, `linux`, or `android`. The note explains a special case, such as Tor, or is `None`. |
| `tcp_syn` | The OS whose SYN the `tcp_syn` option sends, or `None`. With it and without `echo_url`, `checks` compare that SYN instead of the SYN of this host. |
| `expected` | What that OS sends: `os`, `initial_ttl`, `df`, `ip_id`, `timestamps`, `sack_permitted`, `ecn_setup`, `layouts`, `wscale`, `window`, `p0f_layout`, `notes`, and `ja4t`, a list of the typical JA4T values with their source. |
| `host` | This host: `os`, `platform`, `settings` (the TCP settings that tamamo could read without administrator rights), `expected` (the SYN that the host is expected to send, with its `ja4t`), and `note`. On Windows, the settings are TCP timestamps, ECN, and the receive window auto-tuning level, read from `netsh` when its labels are in English, from the registry, or from `Get-NetTCPSetting`. A setting that cannot be read stays `None`, and the parts of the expected SYN that depend on it are `None` too, never the stock values: the timestamps decide the option layout and the JA4T, and an auto-tuning level other than `normal` leaves the window scale unknown. `note` says why. On Linux, the expected window comes from the default of `net.ipv4.tcp_rmem`. |
| `route` | `proxy` (without credentials), `source` (where the proxy setting comes from), `udp_proxy`, and `notes`. |
| `observed` | The SYN that the echo server saw, as from `parse_syn()`, with `source`, `client`, and `user_agent`. `None` without `echo_url`. Zardaxt reports a SYN that it saw from the client's IP address, which can be another connection behind the same address. |
| `basis` | `"observed"` with `echo_url`. `"expected, not observed"` for this host's expected SYN on a direct route. `"unknown"` with a proxy and no `echo_url`, or if the SYN of this host cannot be predicted. |
| `checks` | One entry per field: `field`, `kind`, `expected`, `actual`, and `verdict` (`match`, `differs`, or `unknown`). The fields are `initial_ttl`, `options`, `wscale`, `timestamps`, `sack_permitted`, `ecn_setup`, `ip_id`, `df` (IPv4 only), `window`, and `mss`. The `mss` check has the `kind` `path`, because the MSS depends on the network, not on the OS, so it does not change the verdict. For Windows, Linux, and Android, which round the window down to a multiple of the MSS, any such multiple matches the `window` check, which then has `or` set to `"a multiple of the MSS"`. |
| `verdict` | `"differs"` if any field of the `os` kind differs. `"unknown"` if all of them are unknown, or if the TCP options or the timestamps are unknown, for example because this host's TCP settings could not be read. Else `"match"`. A `match` with the basis `expected, not observed` was not seen on the network. |
| `explanation`, `advice` | The verdict in plain English, and a list of steps that can fix a difference. |

## `parse_syn()` reference

`parse_syn()` parses a TCP SYN or SYN-ACK.

```python
syn = parse_syn(data)
```

`data` is a `bytes`-like object with an IPv4 or IPv6 header and a TCP header, as Linux returns it for `TCP_SAVED_SYN` or as a capture tool shows it without the link layer. Data that is not a SYN raises `SynParseError`, a subclass of `ValueError`. A non-bytes argument raises `TypeError`.

| Key | Description |
| --- | --- |
| `ip_version`, `src`, `dst`, `src_port`, `dst_port` | The addresses and ports. |
| `ttl`, `initial_ttl`, `hops` | The TTL or hop limit as received, the likely initial value (32, 64, 128, or 255), and the difference. |
| `df`, `ip_id`, `flow_label` | The Don't Fragment flag and the identification of IPv4, and the flow label of IPv6. The fields of the other version are `None`. |
| `ip_ecn`, `dscp`, `ip_options_length` | The ECN field and the DSCP of the IP header, and the length of IPv4 options or IPv6 extension headers. |
| `tcp_flags`, `tcp_flags_value`, `ecn_setup`, `syn_ack` | The TCP flags, with `AE`, `CWR`, and `ECE`. `ecn_setup` is `none`, `classic` (ECE and CWR), `accecn` (AE, CWR, and ECE), or `other`. |
| `seq`, `ack`, `window` | The sequence and acknowledgment numbers and the window. |
| `options`, `layout` | The option kinds in wire order, and the same in p0f notation, such as `mss,nop,ws,nop,nop,sok`. |
| `mss`, `wscale`, `sack_permitted`, `timestamps`, `tsval`, `tsecr` | The values of the options, or `None` without the option. |
| `quirks`, `p0f` | The p0f quirks, such as `df` and `id+`, in p0f's order and each once, and the p0f v3 raw signature. Options that are malformed, such as an MSS option with a wrong length byte, a truncated option, or more than 24 options, add the quirk `bad`, as in p0f, and the SYN is still parsed. |
| `ja4t` | The FoxIO JA4T: the window, the option kinds joined with `-`, the MSS, and the window scale, joined with `_`. As in FoxIO's Zeek script, a missing MSS or option list is `00`, a window scale of 0 or none is `00`, and the MSS has at least two digits. The zero bytes after an End-of-Option-List count as kind `0` up to the first nonzero byte, as in FoxIO's published macOS value `65535_2-1-3-1-1-8-4-0-0_1460_6`; the Zeek script stops at the End-of-Option-List itself. A SYN-ACK has `ja4ts` instead. |

## `Response.trace()` reference

`Response.trace()` returns a JSON-compatible description of the request and the response.

```python
trace = response.trace(redact=(), values=True, redact_query=True)
```

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `redact` | Iterable of `str` | `()` | More header names whose values become `"[redacted]"`, for example `("X-Trace",)`. |
| `values` | `bool` | `True` | `False` removes the values of all headers. The names and the order remain. |
| `redact_query` | `bool` | `True` | `False` keeps the URL query as it is. |

The trace has this structure:

```python
{
    "format": "tamamo.trace", "version": 1, "tamamo": "0.6.1",
    "request_id": "16a39d51...", "elapsed": 0.058,
    "request": {
        "method": "GET",
        "url": "https://example.com/x?token=[redacted]&q=[redacted]",
        "header_order": [...], "header_source": "wire",
        "headers": [["Host", "example.com"], ["Connection", "keep-alive"], ...],
        "body": None,               # length and SHA-256 if there is a body
    },
    "response": {"status": 200, "url": "...", "http_protocol": "HTTP/2.0",
                 "headers": [...], "body": {"length": 1256, "sha256": "..."}},
    "redirects": [{"status": 302, "url": "..."}],   # status and URL of each hop
    "connection": {"alpn_negotiated": "h2", "tls_version": "1.3",
                   "tls_cipher": "...", "tls_resumed": False,
                   "connection_reused": False, "remote_address": "...",
                   "timings": {...}},
    "tls": {"ja3": "...", "ja4": "...", "ja4_r": "...",
            "akamai_fingerprint": "..."},
}
```

The request headers are in the order they were sent (`header_source: "wire"`), including the headers the transport adds, such as `Host`, `Accept-Encoding`, and `Content-Length`. The response headers are sorted by name. The `tls` block holds a subset of the fields of `r.fingerprint`: `ja3`, `ja3_hash_md5`, `ja4`, `ja4_r`, `akamai_fingerprint`, `alpn_offered`, `tls_extensions`, `client_hello_len`, and `source`.

### What the trace hides

The trace hides credentials in URLs, headers, and bodies:

* URLs: The username, the password, and the fragment are removed. Query parameter values are replaced with `[redacted]`, and a query part without `=` is hidden entirely. The path does not change. The same applies to the URL headers `Location`, `Content-Location`, `Referer`, `Origin`, `Link`, and `Refresh`.
* Headers: The values of `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, and headers whose name contains `token`, `secret`, `session`, `auth`, `key`, `cookie`, `passw`, `signature`, or `credential` are replaced with `"[redacted]"`.
* Bodies: Only the length and the SHA-256 appear, and a request without a body has `"body": None`. For a request body larger than 8 MiB, only the length appears. A streamed response body appears as `{"streamed": True, "consumed": ...}`.

## Further reading

* [Browser and app profiles](profiles.md)
* [Custom TLS fingerprints](custom-tls.md)
* [Sessions](sessions.md)
* [Known limitations](limitations.md#the-tcpip-fingerprint-comes-from-your-os)
