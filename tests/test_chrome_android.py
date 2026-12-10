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
