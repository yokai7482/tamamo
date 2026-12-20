# Custom TLS fingerprints

You can describe the TLS ClientHello yourself with a JA3 string when no profile matches the client you need. This page shows how to build a custom fingerprint, fill in the parts that JA3 does not cover, and set the HTTP/2 parameters to match.

## About custom fingerprints

The ready-made profiles cover most needs: each has a ClientHello, HTTP/2, HTTP/3, and headers captured from a real client. For more information, see [Browser and app profiles](profiles.md).

A custom fingerprint is for a client that is not in the profile list, for example an app you captured traffic from or a client whose JA3 you found in server logs. You set it with the `ja3_string` parameter and the low-level parameters on this page.

A session has either a profile or a custom fingerprint: `ja3_string` cannot be combined with `client_identifier`. A session with a custom fingerprint has `client_identifier == ""` and `header_style == "raw"`. Its default headers are those of `chrome_160` on Windows unless you set `header_style`.

### What JA3 describes

A JA3 string has five comma-separated fields: `version,ciphers,extensions,groups,point formats`. Each field is a list of decimal numbers separated by `-`. JA3 sets these parts of the ClientHello:

* The version from `ClientHello.legacy_version`. `771` is TLS 1.2, as in all modern clients.
* The cipher suites and their order.
* Which extensions are present, and their order.
* The groups (`supported_groups`) and the EC point formats.

JA3 does not set the contents of most extensions (signatures, versions, key shares, ALPN, ALPS, certificate compression, and ECH), GREASE, or the HTTP/2 and HTTP/3 parameters. These parts come from the parameters on this page. Whatever you do not set is filled in from Chrome or from generic values, depending on `fill_custom_with_chrome_defaults`. For the exact values, see [Defaults for unset parameters](#defaults-for-unset-parameters).

A JA3 measured from a real client has no GREASE values, because the JA3 definition drops them.

## Create a session from a JA3 string

Pass the JA3 string as `ja3_string`. `r.fingerprint` is computed from the bytes that went out to the network, so you can check the result on any server.

```python
from tamamo import Session

JA3 = (
    "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-"
    "156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17613-65037,"
    "4588-29-23-24,0"
)

with Session(ja3_string=JA3, random_tls_extension_order=False) as s:
    r = s.get("https://example.com/")
    print(r.fingerprint["ja3"] == JA3)   # True: the JA3 order is kept
    print(r.fingerprint["ja4"])
```

`random_tls_extension_order=False` keeps the extension order of the JA3. With the default `True`, the extensions are shuffled on every connection. For more information, see [Control extension order and GREASE](#control-extension-order-and-grease).

## Reproduce a captured client

To make tamamo send the same ClientHello and HTTP/2 settings as a client you captured:

1. Get the client's JA3, JA4, and Akamai HTTP/2 fingerprint. Sources include server logs, a fingerprint echo service such as `tls.peet.ws`, and your own capture: Wireshark 4.2 and later shows JA3 and JA4 for a ClientHello.
1. Create a session with `ja3_string`. Set `fill_custom_with_chrome_defaults=True` for a Chromium-based client and `False` for any other client.
1. Set the extension contents: signatures, versions, key shares, ALPN, and ALPS. For more information, see [Set the extension contents](#set-the-extension-contents).
1. For a client that is not based on Chromium, set `random_tls_extension_order=False`.
1. Set the HTTP/2 parameters. For more information, see [Set HTTP/2 parameters](#set-http2-parameters).
1. Send a request and compare `r.fingerprint` with the target using `tamamo.fingerprint_diff(target, r)`. For more information, see [Diagnostics and fingerprint checks](diagnostics.md).
1. Save the setup with `s.export_profile()`, and create later sessions with `Session.from_profile(...)`.

## Set the extension contents

The ClientHello parameters set the data inside the extensions that the JA3 lists. List values accept names or numeric ids. For the accepted names, see [List values](#list-values).

```python
from tamamo import Session

JA3 = (
    "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-"
    "156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17613-65037,"
    "4588-29-23-24,0"
)

with Session(
    ja3_string=JA3,
    supported_signature_algorithms=[
        "ECDSAWithP256AndSHA256", "PSSWithSHA256", "PKCS1WithSHA256",
    ],
    supported_versions=["GREASE", "1.3", "1.2"],
    key_share_curves=["GREASE", "X25519MLKEM768", "X25519"],
    alpn_protocols=["h2", "http/1.1"],
    alps_protocols=["h2"],
    cert_compression_algos=["brotli"],
) as s:
    print(s.get("https://example.com/").fingerprint["ja4"])
```

An explicitly set parameter always wins over the filled-in values. Two more rules apply whether or not you fill from Chrome:

* Extension 27 (`compress_certificate`) without `cert_compression_algos` gets brotli, and extension 28 (`record_size_limit`) gets the value 16385.
* If `key_share_curves` is not set and Chrome's key shares do not fit the JA3, the first two groups from the JA3 get a key share. If X25519 is listed further on, it gets a key share too. The hybrid `X25519MLKEM768` gets a key share only together with X25519, as in Chrome.

To reproduce a capture byte for byte, pass the captured key share bytes in `key_share_data`. The keys are numeric group ids, and the bytes replace the generated key share of that group.

## Control extension order and GREASE

These parameters control the order of the extensions and the GREASE values:

* `random_tls_extension_order=True`, the default, shuffles the extensions on every connection, the way Chrome does. This also applies to a custom JA3, so `r.fingerprint["ja3"]` changes from connection to connection, while JA4 does not, because JA4 sorts the extensions. For the fingerprint of a client that is not based on Chromium, set `False`.
* `tls_extension_order=[...]` puts the extensions in exactly this order and turns off shuffling. Extensions missing from the list go after the listed ones, in JA3 order.
* `grease=True` adds GREASE the way Apple CFNetwork does: a cipher suite at the start, an empty extension first and an extension with a `0x00` byte last, and a value at the start of the groups, the key shares, and the versions.
* `grease=False` removes all GREASE.

Without `grease`, GREASE is present where it is given explicitly in the JA3 or in the lists, and in whatever is taken from Chrome. With `fill_custom_with_chrome_defaults=True`, the `supported_versions` list is copied from Chrome together with its GREASE value.

This example reproduces an Apple client: a fixed extension order, CFNetwork-style GREASE, and generic values instead of Chrome's.

```python
from tamamo import Session

APPLE_JA3 = (
    "771,4866-4867-4865-49196-49195-52393-49200-49199-52392-49162-49161-"
    "49172-49171-157-156-53-47-49160-49170-10,"
    "0-23-65281-10-11-16-5-13-18-51-45-43-27,4588-29-23-24-25,0"
)

with Session(
    ja3_string=APPLE_JA3,
    grease=True,
    random_tls_extension_order=False,
    fill_custom_with_chrome_defaults=False,
) as s:
    r = s.get("https://example.com/")
```

## Use Encrypted Client Hello (ECH)

Without `ech_config_list`, extension 65037 from the JA3 is GREASE ECH, like Chrome without an ECH configuration: the outer hello carries the real Server Name Indication (SNI). With `ech_config_list`, the hello is really encrypted (draft-ietf-tls-esni). The outer SNI is the `public_name` from the configuration, and the real host goes inside the encrypted part.

To send a real Encrypted Client Hello (ECH):

1. Take the `ech=` value from the server's HTTPS DNS record. It is a base64-encoded `ECHConfigList`.
1. Decode it and pass the bytes as `ech_config_list`, together with a JA3 that contains extension 65037.

```python
import base64

from tamamo import Session

JA3 = (
    "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-"
    "156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17613-65037,"
    "4588-29-23-24,0"
)
ech = base64.b64decode("ECH-CONFIG-LIST-BASE64")

with Session(ja3_string=JA3, ech_config_list=ech) as s:
    s.get("https://crypto.cloudflare.com/cdn-cgi/trace")
```

Replace `ECH-CONFIG-LIST-BASE64` with the `ech=` value from the DNS record.

`ech_config_list` has these requirements, and a violation raises `SessionConfigurationError`:

* The value is a serialized `ECHConfigList` with a 2-byte length prefix, exactly as in DNS.
* The JA3 has extension 65037.
* `http_version` is not `"3"`, because ECH works only over TCP.

If the server does not accept the configuration, for example because the key changed, the handshake fails with `TLSError`. In that case the certificate is verified for `public_name`, even with `verify=False`. tamamo does not repeat the handshake with the `retry_configs` that the server sends: take a fresh configuration from DNS and create a new session.

## Set HTTP/2 parameters

The HTTP/2 parameters set the SETTINGS frame, the connection window, the pseudo-header order, and the priorities. This example gives a custom fingerprint the HTTP/2 layer of Firefox.

```python
from tamamo import Session

JA3 = (
    "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-"
    "156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17613-65037,"
    "4588-29-23-24,0"
)
FIREFOX_LIKE = dict(
    h2_settings={
        "HEADER_TABLE_SIZE": 65536,
        "INITIAL_WINDOW_SIZE": 131072,
        "MAX_FRAME_SIZE": 16384,
        "NO_RFC7540_PRIORITIES": 1,
    },
    h2_settings_order=[
        "HEADER_TABLE_SIZE", "INITIAL_WINDOW_SIZE", "MAX_FRAME_SIZE",
        "NO_RFC7540_PRIORITIES",
    ],
    connection_flow=12517377,
    pseudo_header_order=[":method", ":path", ":authority", ":scheme"],
)

with Session(ja3_string=JA3, http_version="2", **FIREFOX_LIKE) as s:
    r = s.get("https://example.com/")
    print(r.fingerprint["akamai_fingerprint"])
    # 1:65536;4:131072;5:16384;9:1|12517377|0|m,p,a,s
```

The HTTP/2 parameters follow these rules:

* `h2_settings` keys and `h2_settings_order` items accept the RFC 9113 names (`HEADER_TABLE_SIZE`, `ENABLE_PUSH`, `MAX_CONCURRENT_STREAMS`, `INITIAL_WINDOW_SIZE`, `MAX_FRAME_SIZE`, and `MAX_HEADER_LIST_SIZE`), `ENABLE_CONNECT_PROTOCOL` (8), `NO_RFC7540_PRIORITIES` (9), the upstream form `UNKNOWN_SETTING_<id>`, or the id itself, such as `9` or `"0x4a4a"`. Ids are 1 to 65535, and values are integers from 0 to 2³²−1.
* If `h2_settings_order` is not set, the entries go in the key order of the `h2_settings` dictionary.
* `pseudo_header_order` must list all four pseudo-headers, each once. The forms `":method"`, `"method"`, and `"m"` are equivalent.
* `weight` in `header_priority` and `priority_frames` is the value on the wire, from 0 to 255. In the Akamai fingerprint it is one higher.

## Use HTTP/3 with a custom fingerprint

A custom JA3 describes the TCP ClientHello. The QUIC handshake of browsers is different: it uses TLS 1.3 only, adds transport parameters, and lacks some of the TCP extensions. So the JA3 does not define it.

* With `fill_custom_with_chrome_defaults=True`, `http_version="3"` uses the whole HTTP/3 fingerprint of `chrome_160`: its QUIC ClientHello, transport parameters, SETTINGS, and priorities.
* With `False`, HTTP/3 uses quic-go defaults, which do not look like any browser. Each request emits a `UserWarning` about it.

A JA3 with `X25519MLKEM768` (4588), as in modern Chrome, works with HTTP/3, because the QUIC ClientHello is not taken from the JA3.

If you need the HTTP/3 of a specific browser, use its profile. `tamamo.profiles.HTTP3_FINGERPRINTS` lists the profiles with a captured HTTP/3 fingerprint. For more information, see [HTTP/1.1, HTTP/2, and HTTP/3](protocols.md).

## Defaults for unset parameters

`fill_custom_with_chrome_defaults` decides what fills the parts that you do not set.

| `fill_custom_with_chrome_defaults` | What fills the unset parts |
| --- | --- |
| `True` (default) | The values of `Profiles.LATEST_CHROME` (`chrome_160`): signature algorithms, versions, key shares (only for groups from the JA3), ALPN and ALPS, certificate compression, ECH GREASE, `trust_anchors`, HTTP/2 SETTINGS, WINDOW_UPDATE, HEADERS priority, pseudo-header order, Chrome's HTTP/2 PINGs and DATA frames, the HTTP/3 fingerprint, and the `priority` header. |
| `False` | Generic values: versions TLS 1.3 and 1.2, signatures `0403,0804,0805,0806,0401,0501,0601`, ALPN `h2,http/1.1`, HTTP/2 `1:65536;2:0;3:1000;4:6291456;6:262144\|15663105\|0\|m,a,s,p`, and quic-go values for HTTP/3. No HTTP/2 PINGs are sent. |

## ClientHello parameters

All parameters in this table except `server_name_overwrite`, `tls_resumption`, `disable_session_tickets`, and `random_tls_extension_order` work only with `ja3_string`. Without it, `fill_custom_with_chrome_defaults` is ignored, and the other parameters raise `SessionConfigurationError` with a message such as `psk_mode requires ja3_string`.

`ja3_string` itself is checked when you create the session. A malformed string raises `SessionConfigurationError` with a message such as `ja3_string field 2 (Ciphers): 'abc' is not a decimal number`.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `ja3_string` | `str` | `None` | The JA3 string of the ClientHello. Cannot be combined with `client_identifier`. |
| `fill_custom_with_chrome_defaults` | `bool` | `True` | Fill unset parts from `chrome_160` (`True`) or with generic values (`False`). |
| `supported_signature_algorithms` | `list` | `None` | Extension 13 (`signature_algorithms`). Extension 34 (`delegated_credentials`) always lists `0403,0804,0805,0806,0401,0501,0601`. |
| `supported_versions` | `list` | `None` | Extension 43 (`supported_versions`). |
| `key_share_curves` | `list` | `None` | The groups that get a key share in extension 51 (`key_share`). |
| `key_share_data` | `dict[int, bytes]` | `None` | Captured key share bytes per numeric group id, to reproduce a capture byte for byte. |
| `alpn_protocols` | `list[str]` | `None` | Extension 16 (ALPN), for example `["h2", "http/1.1"]`. |
| `alps_protocols` | `list[str]` | `None` | The ALPS extension the JA3 lists (17513 or 17613), for example `["h2"]`. |
| `cert_compression_algos` | `list` | `None` | Extension 27 (`compress_certificate`). |
| `trust_anchors_payload` | `bytes` or `str` (hex) | `None` | Data of extension 51764 (`trust_anchors`, Chrome 146 and later) with a 2-byte length prefix. The JA3 must list 51764. |
| `ech_config_list` | `bytes` | `None` | A real ECH configuration. See [Use Encrypted Client Hello (ECH)](#use-encrypted-client-hello-ech). |
| `tls_extension_order` | `list[int]` | `None` | The exact extension order on the wire. Turns off shuffling. |
| `random_tls_extension_order` | `bool` | `True` | Shuffle the extensions on every connection, like Chrome. For profiles, applies only to Chromium 110 and later. |
| `grease` | `bool` | `None` | `True` adds GREASE the way CFNetwork does. `False` removes all GREASE. |
| `psk_mode` | `str` | `None` | `"psk"` keeps extension 45 (`psk_key_exchange_modes`) and adds it if the JA3 lacks it. `"no_psk"` removes it and `pre_shared_key`. |
| `server_name_overwrite` | `str` | `None` | SNI to send instead of the host from the URL. Works with profiles too. |
| `tls_resumption` | `bool` or `None` | `None` | `True` adds `pre_shared_key` as the last extension and resumes TLS sessions, `False` removes it. `None` keeps the JA3 as it is: the session resumes when the JA3 lists extension 41. Works with profiles too, see [Resume TLS sessions](sessions.md#resume-tls-sessions). |
| `disable_session_tickets` | `bool` | `False` | Same as `tls_resumption=False`. Works with profiles too. |

### List values

List parameters accept names or numeric ids: an `int`, a decimal string, or a string with `0x`. An unknown value raises `SessionConfigurationError` before any network access, with a message such as `key_share_curves: unsupported value 'X448'; use one of ... or its numeric id`.

| Parameter | Names | Example |
| --- | --- | --- |
| `key_share_curves` | `X25519` (29), `X25519MLKEM768` (4588), `P256` (23), `P384` (24), `P521` (25), `X25519Kyber768` (0x6399), `X25519Kyber512D` (0xFE30), `X25519Kyber768Old` (0xFE31), `P256Kyber768` (0xFE32), `GREASE` | `["GREASE", "X25519MLKEM768", "X25519"]` |
| `supported_versions` | `"1.3"` (772), `"1.2"` (771), `"1.1"` (770), `"1.0"` (769), `GREASE` | `["GREASE", "1.3", "1.2"]` |
| `cert_compression_algos` | `zlib` (1), `brotli` (2), `zstd` (3) | `["brotli"]` |
| `supported_signature_algorithms` | `ECDSAWithP256AndSHA256`, `PSSWithSHA256`, `PKCS1WithSHA256`, `ECDSAWithP384AndSHA384`, `PSSWithSHA384`, `PKCS1WithSHA384`, `PSSWithSHA512`, `PKCS1WithSHA512`, `ECDSAWithP521AndSHA512`, `PKCS1WithSHA1`, `ECDSAWithSHA1`, `Ed25519`, `SHA224_RSA`, `SHA224_ECDSA` | `["ECDSAWithP256AndSHA256", 0x0804, "0401"]` |

For signature algorithms, a string of digits without a leading zero is read as a decimal number, so `"1027"` is 0x0403. A string with a leading zero or with letters is read as hex, for example `"0403"` or `"0x0804"`.

## HTTP/2 parameters

All parameters in this table require `ja3_string`. Unset values come from `chrome_160` with `fill_custom_with_chrome_defaults=True`, or are generic with `False`.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `h2_settings` | `dict` | `None` | The SETTINGS frame, for example `{"HEADER_TABLE_SIZE": 65536, "INITIAL_WINDOW_SIZE": 6291456}`. |
| `h2_settings_order` | `list` | `None` | The order of the entries in SETTINGS, for example `["HEADER_TABLE_SIZE", "ENABLE_PUSH", "INITIAL_WINDOW_SIZE"]`. |
| `connection_flow` | `int` | `0` (unset) | The connection WINDOW_UPDATE increment sent after SETTINGS, for example `15663105`. |
| `pseudo_header_order` | `list[str]` | `None` | The pseudo-header order, for example `[":method", ":authority", ":scheme", ":path"]`. |
| `header_priority` | `dict` | `None` | The priority in the HEADERS frame, for example `{"streamDep": 0, "exclusive": True, "weight": 255}`. |
| `priority_frames` | `list[dict]` | `None` | PRIORITY frames sent after SETTINGS, as in the `firefox_102` to `firefox_123` profiles, for example `[{"streamID": 3, "priorityParam": {"streamDep": 0, "exclusive": False, "weight": 200}}]`. |

## Supported JA3 extensions

A JA3 can use extensions with these ids: `0 5 10 11 13 16 18 21 22 23 27 28 34 35 41 42 43 44 45 51 13172 17513 17613 51764 65037 65281`, and the GREASE placeholder `2570`. Other GREASE values, such as `6682` or `64250`, are not accepted: write each GREASE extension as `2570`.

A JA3 with any other id cannot be built. The first request raises `InvalidRequestError` with kind `configuration` and the message `client creation failed: ja3_string: unknown extension with id N provided`.

## Configuration errors

Most configuration mistakes fail before any network access.

| Situation | Exception |
| --- | --- |
| `ja3_string` together with `client_identifier` | `SessionConfigurationError` before any network access |
| A parameter from this page without `ja3_string` | `SessionConfigurationError` before any network access |
| An unknown group, version, signature, compression algorithm, or HTTP/2 setting name | `SessionConfigurationError` before any network access |
| An invalid `pseudo_header_order`, `ech_config_list`, or `trust_anchors_payload` | `SessionConfigurationError` before any network access |
| A malformed `ja3_string`: the wrong number of fields, an empty required field, or a value that is not a decimal number or is out of range | `SessionConfigurationError` before any network access |
| A JA3 with an unsupported extension | `InvalidRequestError` (kind `configuration`) on the first request |
| The server rejects the hello, for example a key share for a group that the TLS library does not support | `TLSError` |

### Key share for X25519MLKEM768

If `X25519MLKEM768` (4588) is in the groups but has no key share, a server with ML-KEM answers with a HelloRetryRequest. The TLS library fails on such a reply with the error `tls: CurvePreferences includes unsupported curve`. Send a key share for 4588 together with X25519, as Chrome does. The default filling does this too.

## Further reading

* [Making requests](requests.md)
* [Known limitations](limitations.md)
* [Examples](../examples/README.md)
