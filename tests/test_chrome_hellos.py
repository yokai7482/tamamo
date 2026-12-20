"""chrome_* profiles built from captures (native/chrome_hellos.json): the ClientHello
against the first ClientHello of the Chrome for Testing build it was captured from
(scripts/browser_hellos.py --browser chrome), or of Chrome on an Android emulator
(chrome_113 and chrome_*_android). Chrome draws the extension order (from Chromium 110
on), GREASE values, key shares and the GREASE ECH payload per connection; everything
else must be Chrome's.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from tamamo import Session
from tamamo.profiles import ALL_IDENTIFIERS

from test_wire import Sniffer, parse_hello

HELLOS = json.loads((Path(__file__).resolve().parents[1] / "native" / "chrome_hellos.json").read_text("utf-8"))
PROFILES = sorted(HELLOS["profiles"])
# captured on Android emulators (GitHub Actions, 2026-12-10)
ANDROID = {p for p in PROFILES
           if HELLOS["captures"][HELLOS["profiles"][p]["capture"]]["build"]["source"] == "android-emulator"}
# server_name, key_share, pre_shared_key, padding (its length follows the SNI), GREASE ECH;
# supported_groups, signature_algorithms and supported_versions carry a GREASE value
PER_CONNECTION = {0x0000, 0x0033, 0x0029, 0x0015, 0xFE0D, 0x000A, 0x000D, 0x002B}
# BoringSSL's GREASE ECH: 42 bytes of header, a payload of 128, 160, 192 or 224 bytes + 16
ECH_LENGTHS = {42 + n + 16 for n in (128, 160, 192, 224)}


def _grease(v: int) -> bool:
    return v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF


def _plain(values: list) -> list:
    """The list with every GREASE value as 0x0a0a (its position stays)."""
    return [0x0A0A if _grease(v if isinstance(v, int) else v[0]) else v for v in values]


@pytest.fixture(scope="module")
def sniffer():
    s = Sniffer()
    yield s
    s.close()


def _hellos(sniffer: Sniffer, name: str, paths: list[str]) -> list[dict]:
    start = len(sniffer.hellos)
    with Session(client_identifier=name, verify=False, timeout=10) as s:
        for path in paths:
            assert s.get(f"https://localhost:{sniffer.port}/{path}").status_code == 200
    return [parse_hello(h) for h in sniffer.hellos[start:]]


def test_android_capture_paths_are_relative():
    # the capture runs are named relative to the capture directory
    for key, cap in HELLOS["captures"].items():
        if "capture" in cap["build"]:
            path = Path(cap["build"]["capture"])
            assert not path.is_absolute() and "captures" not in path.parts and ".." not in path.parts, key


def test_every_new_chrome_profile_has_a_capture():
    # upstream's profiles end at chrome_152; later milestones come from captures
    later = {p for p in ALL_IDENTIFIERS if re.fullmatch(r"chrome_(\d+)(_PSK)?", p) and int(p.split("_")[1]) > 152}
    assert later == {p for p in PROFILES if p.startswith("chrome_")} - ANDROID
    assert ANDROID == {"chrome_113", "chrome_69_android", "chrome_74_android", "chrome_83_android", "chrome_91_android"}


@pytest.mark.parametrize("name", PROFILES)
def test_hello_matches_chrome(sniffer, name):
    capture = HELLOS["captures"][HELLOS["profiles"][name]["capture"]]
    want = parse_hello(bytes.fromhex(capture["client_hello"]))
    got = _hellos(sniffer, name, [""])[0]
    for key in ("ja4", "ja4_r", "alpn_list"):  # not JA3: the extension order is shuffled
        assert got[key] == want[key], key
    for key in ("ciphers", "groups", "sig", "versions"):
        assert _plain(got[key]) == _plain(want[key]), key
    assert _plain([g for g, _ in got["key_share"]]) == _plain([g for g, _ in want["key_share"]])
    assert [n for _, n in got["key_share"]] == [n for _, n in want["key_share"]]
    assert {e for e in got["exts"] if not _grease(e)} == {e for e in want["exts"] if not _grease(e)}
    assert sum(map(_grease, got["order"])) == sum(map(_grease, want["order"]))
    if int(re.search(r"\d+", name).group()) < 110:  # Chromium permutes from 110 on
        assert _plain(got["order"]) == _plain(want["order"])
    for ext, data in want["exts"].items():
        if ext not in PER_CONNECTION and not _grease(ext):
            assert got["exts"][ext] == data, f"extension {ext:#06x}"
    if 0xFE0D not in want["exts"]:  # GREASE ECH from Chrome 117 on
        return
    mine = got["exts"][0xFE0D]
    assert mine[:3] == want["exts"][0xFE0D][:3]  # outer ECH, HKDF-SHA256
    assert int.from_bytes(mine[3:5], "big") in capture["ech_aeads"]
    assert len(mine) in ECH_LENGTHS


def test_extension_order_is_shuffled(sniffer):
    orders = {tuple(h["order"]) for h in _hellos(sniffer, "chrome_160", [f"close{i}" for i in range(4)])}
    assert len(orders) > 1


@pytest.mark.parametrize("name", [p for p in PROFILES if HELLOS["profiles"][p].get("psk")])
def test_psk_profile_resumes(sniffer, name):
    first, resumed = _hellos(sniffer, name, ["close0", "close1"])
    assert 0x0029 not in first["exts"]
    assert resumed["order"][-1] == 0x0029
