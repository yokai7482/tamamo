"""Every firefox_* profile against the stock Firefox ClientHello it is built from.

native/firefox_hellos.json holds the first ClientHello of a fresh profile of each
Firefox release build (scripts/browser_hellos.py). tamamo's hello must match it
field by field; only what Firefox itself changes per connection may differ: the
random, the session ID, the key share values, the SNI, and the GREASE ECH payload.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tamamo import Session
from tamamo.profiles import ALL_IDENTIFIERS

from test_wire import Sniffer, parse_hello

HELLOS = json.loads((Path(__file__).resolve().parents[1] / "native" / "firefox_hellos.json").read_text("utf-8"))
PROFILES = sorted(HELLOS["profiles"])
# server_name, key_share, pre_shared_key, padding (its length follows the SNI) and
# GREASE ECH change per connection; the test checks them separately
PER_CONNECTION = {0x0000, 0x0033, 0x0029, 0x0015, 0xFE0D}


@pytest.fixture(scope="module")
def sniffer():
    s = Sniffer()
    yield s
    s.close()


def _capture(name: str) -> dict:
    return HELLOS["captures"][HELLOS["profiles"][name]["capture"]]


def _hellos(sniffer: Sniffer, name: str, paths: list[str], **kw: object) -> list[dict]:
    start = len(sniffer.hellos)
    with Session(client_identifier=name, verify=False, timeout=10, **kw) as s:
        for path in paths:
            assert s.get(f"https://localhost:{sniffer.port}/{path}").status_code == 200
    return [parse_hello(h) for h in sniffer.hellos[start:]]


def test_every_firefox_profile_has_a_capture():
    assert {p for p in ALL_IDENTIFIERS if p.startswith("firefox_")} == set(PROFILES)


@pytest.mark.parametrize("name", PROFILES)
def test_hello_matches_stock_firefox(sniffer, name):
    want = parse_hello(bytes.fromhex(_capture(name)["client_hello"]))
    got = _hellos(sniffer, name, [""])[0]
    for key in ("ja3", "ja4", "ja4_r", "ciphers", "order", "groups", "sig", "alpn_list", "versions"):
        assert got[key] == want[key], key
    for ext, data in want["exts"].items():
        if ext not in PER_CONNECTION:
            assert got["exts"][ext] == data, f"extension {ext:#06x}"
    assert got["key_share"] == want["key_share"]  # groups and key lengths
    assert (0x0015 in got["exts"]) == (0x0015 in want["exts"])
    if 0xFE0D in want["exts"]:
        mine, theirs = got["exts"][0xFE0D], want["exts"][0xFE0D]
        assert len(mine) == len(theirs)
        assert mine[:3] == theirs[:3]  # outer ECH, HKDF-SHA256
        assert int.from_bytes(mine[3:5], "big") in _capture(name)["ech_aeads"]


def test_ech_aead_varies_like_nss(sniffer):
    seen = {int.from_bytes(h["exts"][0xFE0D][3:5], "big")
            for h in _hellos(sniffer, "firefox_159", [f"close{i}" for i in range(12)])}
    assert seen == {0x0001, 0x0003}


@pytest.mark.parametrize("name", ["firefox_146_PSK", "firefox_147_PSK", "firefox_147", "firefox_159"])
def test_profile_resumes_with_pre_shared_key_last(sniffer, name):
    # every firefox_* profile resumes, as Firefox does (tls_resumption=False turns it
    # off); the resumed hello drops session_ticket (Firefox 162 captures) and padding
    first, resumed = _hellos(sniffer, name, ["close0", "close1"])
    assert 0x0029 not in first["exts"]
    assert resumed["order"] == [e for e in first["order"] if e not in (0x0015, 0x0023)] + [0x0029]


def test_tls_resumption_off_does_not_offer_pre_shared_key(sniffer):
    hellos = _hellos(sniffer, "firefox_147_PSK", ["close0", "close1"], tls_resumption=False)
    assert all(0x0029 not in h["exts"] for h in hellos)
