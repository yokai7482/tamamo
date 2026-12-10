"""Chromium hellos and Chrome on Android, against the Android emulator captures of Chrome
109 to 133 (tamamo-notes/android-captures-analysis.md, section 3), fully offline."""
from __future__ import annotations

import pytest

import tamamo
from tamamo import Session
from tamamo.profiles import default_headers

from test_custom_ja3 import _alps
from test_wire import Sniffer, parse_hello

PADDING, ECH, ALPS_NEW, KYBER = 21, 0xFE0D, 17613, 0x6399


def _grease(v: int) -> bool:
    return v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF


@pytest.fixture(scope="module")
def sniffer():
    try:
        Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")
    s = Sniffer()
    yield s
    s.close()


def _hellos(sniffer, identifier: str, n: int, **kw) -> list[dict]:
    start = len(sniffer.hellos)
    for i in range(n):  # a session per hello: a fresh handshake each time
        with Session(client_identifier=identifier, verify=False, timeout=10, **kw) as s:
            s.get(f"https://localhost:{sniffer.port}/close{i}")
    return [parse_hello(h) for h in sniffer.hellos[start:start + n]]


def _check_boring_padding(hellos: list[dict]) -> None:
    """BoringSSL pads a hello of 256 to 511 bytes to 512: the padding extension then comes
    after the last GREASE extension; a hello of 512 bytes and more has none."""
    padded = [h for h in hellos if PADDING in h["order"]]
    for h in hellos:
        if PADDING in h["order"]:
            assert h["hs_len"] == 508 and _grease(h["order"][h["order"].index(PADDING) - 1])
        else:
            assert h["hs_len"] >= 508
    assert padded and len(padded) < len(hellos), "both variants"


def test_chrome_133_offers_no_h3_over_tcp(sniffer):
    for identifier in ("chrome_133", "chrome_133_PSK"):
        (h,) = _hellos(sniffer, identifier, 1)
        # the TCP hello of Chrome 133 with a field-trial seed (Android 16 emulator)
        assert h["ja4"] == "t13d1516h2_8daaf6152771_d8a2da3f94cd", identifier
        assert h["alpn_list"] == ["h2", "http/1.1"] and _alps(h["exts"][ALPS_NEW]) == ["h2"]


def test_chrome_120_pads_small_hellos(sniffer):
    # 2 of 8 hellos of Chrome 120 on the Android 12L emulator: t13d1517h2_..._b1ff8ab2d16f
    hellos = []
    while len(hellos) < 40 and not any(PADDING in h["order"] for h in hellos):
        hellos += _hellos(sniffer, "chrome_120", 8)
    hellos += _hellos(sniffer, "chrome_120", 1)
    hellos.sort(key=lambda h: PADDING in h["order"])
    _check_boring_padding(hellos)
    ja4 = {h["ja4"] for h in hellos}
    assert ja4 == {"t13d1516h2_8daaf6152771_02713d6af862", "t13d1517h2_8daaf6152771_b1ff8ab2d16f"}


def test_chrome_124_on_android_has_no_kyber_share(sniffer):
    (desktop,) = _hellos(sniffer, "chrome_124", 1)
    assert KYBER in desktop["groups"] and PADDING not in desktop["order"]
    hellos = []
    while len(hellos) < 40 and not any(PADDING in h["order"] for h in hellos):
        hellos += _hellos(sniffer, "chrome_124", 8, client_os="android")
    hellos += _hellos(sniffer, "chrome_124", 1, client_os="android")
    for h in hellos:
        # Android 15 emulator: groups GREASE, X25519, P-256, P-384, shares GREASE and X25519
        assert [g for g in h["groups"] if not _grease(g)] == [29, 23, 24]
        assert [g for g, _ in h["key_share"] if not _grease(g)] == [29]
    _check_boring_padding(hellos)
    # client_os on other profiles changes headers only
    (h,) = _hellos(sniffer, "chrome_133", 1, client_os="android")
    assert h["ja4"] == "t13d1516h2_8daaf6152771_d8a2da3f94cd" and 4588 in h["groups"]


@pytest.mark.parametrize("identifier,permuted", [
    ("chrome_103", False), ("chrome_109", False), ("opera_91", False), ("edge_99", False), ("edge_101", False),
    ("chrome_110", True), ("chrome_120", True), ("edge_latest", True),
    ("chrome_91_android", False), ("chrome_113", True),
])
def test_permutation_starts_with_chromium_110(sniffer, identifier, permuted):
    # the emulator captures: Chrome 91 and 109 send a fixed order, 113 and later a permuted one
    orders = {tuple(t for t in h["order"] if not _grease(t) and t != PADDING) for h in _hellos(sniffer, identifier, 6)}
    assert (len(orders) > 1) is permuted


def test_android_headers():
    # UA reduction froze "Android 10; K" from Chrome 110 on; before, the device's own
    assert "(Linux; Android 10; K)" in default_headers("chrome_120", "android")["user-agent"]
    assert "(Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36" \
        in default_headers("chrome_109", "android")["user-agent"]
    assert "(Linux; Android 12; Pixel 6)" in default_headers("chrome_103", "android")["user-agent"]
    # Chrome on Android navigates like desktop: upgrade-insecure-requests after the client hints
    for identifier in ("chrome_109", "chrome_124", "chrome_133"):
        h = default_headers(identifier, "android")
        names = [k.lower() for k in h]
        assert h["sec-ch-ua-mobile"] == "?1" and h["sec-ch-ua-platform"] == '"Android"'
        assert names.index("upgrade-insecure-requests") == names.index("sec-ch-ua-platform") + 1
        assert names.index("user-agent") == names.index("upgrade-insecure-requests") + 1
        assert h["sec-fetch-user"] == "?1"
        assert names == [k.lower() for k in default_headers(identifier, "windows")]


# the first navigation of each capture over HTTP/2 (an intent: sec-fetch-site "none",
# "cross-site" on Chrome 113, and no sec-fetch-user), without the pseudo-headers; the
# User-Agent names the emulator
CAPTURED_NAVIGATION = {
    "chrome_69_android": [
        ("upgrade-insecure-requests", "1"),
        ("user-agent", "Mozilla/5.0 (Linux; Android 7.0; Android SDK built for x86_64 Build/NYC) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/69.0.3497.100 Mobile Safari/537.36"),
        ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8"),
        ("accept-encoding", "gzip, deflate, br"), ("accept-language", "en-US,en;q=0.9")],
    "chrome_74_android": [
        ("upgrade-insecure-requests", "1"),
        ("user-agent", "Mozilla/5.0 (Linux; Android 10; Android SDK built for x86_64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/74.0.3729.185 Mobile Safari/537.36"),
        ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,"
                   "application/signed-exchange;v=b3"),
        ("accept-encoding", "gzip, deflate, br"), ("accept-language", "en-US,en;q=0.9")],
    "chrome_83_android": [
        ("upgrade-insecure-requests", "1"),
        ("user-agent", "Mozilla/5.0 (Linux; Android 11; sdk_gphone_x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/83.0.4103.106 Mobile Safari/537.36"),
        ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,"
                   "application/signed-exchange;v=b3;q=0.9"),
        ("sec-fetch-site", "none"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document"),
        ("accept-encoding", "gzip, deflate, br"), ("accept-language", "en-US,en;q=0.9")],
    "chrome_91_android": [
        ("sec-ch-ua", '" Not;A Brand";v="99", "Google Chrome";v="91", "Chromium";v="91"'), ("sec-ch-ua-mobile", "?1"),
        ("upgrade-insecure-requests", "1"),
        ("user-agent", "Mozilla/5.0 (Linux; Android 12; sdk_gphone64_x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/91.0.4472.114 Mobile Safari/537.36"),
        ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,"
                   "application/signed-exchange;v=b3;q=0.9"),
        ("sec-fetch-site", "none"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document"),
        ("accept-encoding", "gzip, deflate, br"), ("accept-language", "en-US,en;q=0.9")],
    "chrome_113": [
        ("sec-ch-ua", '"Google Chrome";v="113", "Chromium";v="113", "Not-A.Brand";v="24"'), ("sec-ch-ua-mobile", "?1"),
        ("sec-ch-ua-platform", '"Android"'), ("upgrade-insecure-requests", "1"),
        ("user-agent", "Mozilla/5.0 (Linux; Android 14; sdk_gphone64_x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/113.0.0.0 Mobile Safari/537.36"),
        ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,"
                   "application/signed-exchange;v=b3;q=0.7"),
        ("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document"),
        ("accept-encoding", "gzip, deflate, br"), ("accept-language", "en-US,en;q=0.9")],
}
CAPTURED_AKAMAI = {
    "chrome_69_android": "1:65536;3:1000;4:6291456|15663105|0|m,a,s,p",
    "chrome_74_android": "1:65536;3:1000;4:6291456|15663105|0|m,a,s,p",
    "chrome_83_android": "1:65536;3:1000;4:6291456;6:262144|15663105|0|m,a,s,p",
    "chrome_91_android": "1:65536;3:1000;4:6291456;6:262144|15663105|0|m,a,s,p",
    "chrome_113": "1:65536;2:0;3:1000;4:6291456;6:262144|15663105|0|m,a,s,p",
}


def _device(ua: str) -> str:
    return ua.split("(", 1)[1].split(")", 1)[0]


@pytest.mark.parametrize("name", sorted(CAPTURED_NAVIGATION))
def test_old_chrome_on_android_navigation(native_h2, name):
    want = CAPTURED_NAVIGATION[name]
    with Session(client_identifier=name, client_os="android", verify=False, timeout=10) as s:
        r = s.get(f"https://localhost:{native_h2.port}/")
    assert r.fingerprint["akamai_fingerprint"] == CAPTURED_AKAMAI[name]
    got = [(k.lower(), v) for k, v in r.fingerprint["request_headers"] if not k.startswith(":")]
    # a typed navigation (the profile's) against an intent (the capture's)
    got = [(k, "cross-site" if k == "sec-fetch-site" and name == "chrome_113" else v) for k, v in got
           if k != "sec-fetch-user"]
    assert [k for k, _ in got] == [k for k, _ in want]
    for (k, v), (_, w) in zip(got, want):
        if k == "user-agent":  # a phone of the time, not the emulator
            assert v.replace(_device(v), "") == w.replace(_device(w), "")
            assert _device(v).startswith("Linux; Android ") and "sdk" not in v and "SDK" not in v
        else:
            assert v == w, k


@pytest.fixture(scope="module")
def native_h2(sniffer):
    from test_protocol import H2Server
    srv = H2Server()
    yield srv
    srv.close()


def test_old_chrome_resumes_like_android(sniffer):
    # Chrome 69 (TLS 1.2): an empty session ID on a fresh hello, a ticket with a 32-byte
    # session ID and BoringSSL's padding to 512 bytes on a resumed one (Android 7 to 9)
    first, resumed = _hellos_one_session(sniffer, "chrome_69_android", 2)
    assert (first["sid_len"], PADDING in first["order"]) == (0, False)
    assert first["ja4"] == "t12d1312h2_8b80da21ef18_b00751acaffa"
    assert (resumed["sid_len"], resumed["hs_len"]) == (32, 508) and resumed["order"][-1] == PADDING
    assert resumed["ja4"] == "t12d1313h2_8b80da21ef18_e48c60694ef0" and len(resumed["exts"][35]) > 0
    # Chrome 74 to 113: TLS 1.3 with pre_shared_key, without padding (past 512 bytes)
    for name, ja4 in (("chrome_74_android", "t13d1615h2_46e7e9700bed_13c35ee53a8e"),
                      ("chrome_83_android", "t13d1515h2_8daaf6152771_0ece2fe8a3fb"),
                      ("chrome_91_android", "t13d1516h2_8daaf6152771_9b887d9acb53"),
                      ("chrome_113", "t13d1516h2_8daaf6152771_9b887d9acb53")):
        _, resumed = _hellos_one_session(sniffer, name, 2)
        assert resumed["ja4"] == ja4 and resumed["order"][-1] == 0x29, name


def _hellos_one_session(sniffer, identifier: str, n: int) -> list[dict]:
    start = len(sniffer.hellos)
    with Session(client_identifier=identifier, verify=False, timeout=10) as s:
        for i in range(n):
            s.get(f"https://localhost:{sniffer.port}/close{i}")
    return [parse_hello(h) for h in sniffer.hellos[start:start + n]]


def test_old_chrome_has_no_http3():
    # Chrome 69 to 83: Google QUIC; Chrome 91: draft HTTP/3 (h3-29) too, not RFC 9114
    for name in ("chrome_69_android", "chrome_74_android", "chrome_83_android", "chrome_91_android"):
        with pytest.raises(tamamo.SessionConfigurationError, match="Google QUIC"):
            Session(client_identifier=name, http_version="3")
    assert tamamo.profiles.validate_os(None, "chrome_91_android") == "android"
    assert "chrome_113" in tamamo.HTTP3_FINGERPRINTS


@pytest.mark.parametrize("name", ["chrome_69_android", "chrome_91_android"])
@pytest.mark.parametrize("client_os", ["windows", "macos", "ios"])
def test_old_chrome_is_android_only(name, client_os):
    # the ClientHello of Chrome on Android: no desktop or iPhone headers on top of it
    with pytest.raises(tamamo.SessionConfigurationError, match="captured on Android only"):
        Session(client_identifier=name, client_os=client_os)
    with Session(client_identifier=name, client_os="android") as s:
        assert s.client_os == "android"


# the HTTP/1.1 navigations of the captures (a link: Referer and Cookie, no Sec-Fetch-User)
CAPTURED_HTTP1 = {
    "chrome_69_android": ["Host", "Connection", "Upgrade-Insecure-Requests", "User-Agent", "Accept", "Referer",
                          "Accept-Encoding", "Accept-Language", "Cookie"],
    "chrome_74_android": ["Host", "Connection", "Upgrade-Insecure-Requests", "User-Agent", "Accept", "Referer",
                          "Accept-Encoding", "Accept-Language", "Cookie"],
    "chrome_83_android": ["Host", "Connection", "Upgrade-Insecure-Requests", "User-Agent", "Accept", "Sec-Fetch-Site",
                          "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Referer", "Accept-Encoding", "Accept-Language", "Cookie"],
    "chrome_91_android": ["Host", "Connection", "sec-ch-ua", "sec-ch-ua-mobile", "Upgrade-Insecure-Requests", "User-Agent",
                          "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Referer", "Accept-Encoding",
                          "Accept-Language", "Cookie"],
    "chrome_113": ["Host", "Connection", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
                   "Upgrade-Insecure-Requests", "User-Agent", "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode",
                   "Sec-Fetch-Dest", "Referer", "Accept-Encoding", "Accept-Language", "Cookie"],
}


@pytest.mark.parametrize("name", sorted(CAPTURED_HTTP1))
def test_old_chrome_on_android_http1(name):
    from test_okhttp import H1Server
    srv = H1Server()
    try:
        with Session(client_identifier=name, client_os="android", verify=False, timeout=10) as s:
            s.cookies.set("a", "1", domain="127.0.0.1")
            s.get(f"https://127.0.0.1:{srv.port}/", headers={"Referer": "https://127.0.0.1/"})
    finally:
        srv.close()
    lines = srv.requests[0].split(b"\r\n\r\n")[0].decode().split("\r\n")[1:]
    names = [line.split(": ", 1)[0] for line in lines if not line.startswith("Sec-Fetch-User")]
    assert names == CAPTURED_HTTP1[name]


# form POSTs with a Referer and a cookie (captures: Chrome 69-113 on Android emulators,
# Chrome for Testing 120-152 and Chrome 158 on Windows), without the default headers
# that do not move
CAPTURED_POST = {
    "chrome_69_android": ["content-length", "cache-control", "origin", "upgrade-insecure-requests", "content-type",
                          "user-agent", "accept", "referer", "accept-encoding", "accept-language", "cookie"],
    "chrome_113": ["content-length", "cache-control", "upgrade-insecure-requests", "origin", "content-type", "user-agent",
                   "accept", "referer", "accept-encoding", "accept-language", "cookie"],
    "chrome_133": ["content-length", "cache-control", "origin", "content-type", "upgrade-insecure-requests", "user-agent",
                   "accept", "referer", "accept-encoding", "accept-language", "cookie", "priority"],
    "chrome_160": ["content-length", "cache-control", "upgrade-insecure-requests", "content-type", "user-agent", "origin",
                   "accept", "referer", "accept-encoding", "accept-language", "cookie", "priority"],
}


@pytest.mark.parametrize("name", sorted(CAPTURED_POST))
def test_chromium_form_post_order(name):
    from test_protocol import H2Server
    srv = H2Server()
    try:
        with Session(client_identifier=name, client_os="android" if name.endswith("_android") else None,
                     verify=False, timeout=10) as s:
            s.cookies.set("a", "1", domain="127.0.0.1")
            r = s.post(f"https://127.0.0.1:{srv.port}/", data={"a": "1"},
                       headers={"Referer": "https://127.0.0.1/", "Origin": "https://127.0.0.1", "Cache-Control": "max-age=0"})
    finally:
        srv.close()
    names = [k for k, _ in r.fingerprint["request_headers"] if not k.startswith((":", "sec-"))]
    assert names == CAPTURED_POST[name]


def test_chromium_custom_header_order_is_kept():
    from tamamo.profiles import chromium_header_order
    order = chromium_header_order(160, ["sec-ch-ua", "user-agent", "accept", "accept-encoding", "x-b", "Referer", "x-a"])
    assert order == ["host", "connection", "content-length", "cache-control", "sec-ch-ua", "content-type", "user-agent",
                     "origin", "accept", "referer", "accept-encoding", "x-b", "x-a", "cookie"]
