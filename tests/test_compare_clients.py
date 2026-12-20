"""Unit tests of scripts/compare_clients.py: the field comparison, the normalization of
GREASE, extension order, HeadlessChrome and the port, and the docs renderer on a small
fixture. No network and no third-party HTTP clients."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import compare_clients as cc  # noqa: E402
from test_docs import Page  # noqa: E402

pytest.importorskip("test_wire")  # parse_hello


# ---------------------------------------------------------------------------
# a ClientHello builder
# ---------------------------------------------------------------------------

def _u16(v: int) -> bytes:
    return v.to_bytes(2, "big")


def _vec16(b: bytes) -> bytes:
    return _u16(len(b)) + b


def _ext(t: int, data: bytes) -> bytes:
    return _u16(t) + _vec16(data)


CIPHERS = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014,
           0x009C, 0x009D, 0x002F, 0x0035]
GROUPS = [4588, 29, 23, 24]
SIGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]


def extensions(groups=GROUPS, alps=17613, grease=0x0A0A, ech=True, compress=(2,), key_share=(4588, 29),
               alpn=("h2", "http/1.1")) -> dict[int, bytes]:
    alpn_data = b"".join(bytes([len(p)]) + p.encode() for p in alpn)
    ks = b"".join(_u16(g) + _vec16(b"\x00" * 32) for g in (grease, *key_share))
    exts = {
        0: _vec16(b"\x00" + _vec16(b"localhost")),
        23: b"",
        65281: b"\x00",
        10: _vec16(b"".join(_u16(g) for g in (grease, *groups))),
        11: b"\x01\x00",
        35: b"",
        16: _vec16(alpn_data),
        5: b"\x01\x00\x00\x00\x00",
        13: _vec16(b"".join(_u16(s) for s in SIGS)),
        18: b"",
        51: _vec16(ks),
        45: b"\x01\x01",
        43: bytes([6]) + _u16(grease) + _u16(0x0304) + _u16(0x0303),
        27: bytes([2 * len(compress)]) + b"".join(_u16(c) for c in compress),
        alps: _vec16(b"\x02h2"),
    }
    if ech:
        exts[65037] = b"\x00\x00\x01\x00\x01\x20" + _vec16(b"\x00" * 32) + _vec16(b"\x00" * 144)
    return exts


def hello(order: list[int] | None = None, grease: int = 0x0A0A, ciphers=CIPHERS, **kw) -> bytes:
    exts = extensions(grease=grease, **kw)
    order = order if order is not None else list(exts)
    body = b"".join(_ext(t, exts[t]) for t in order)
    body = _ext(grease, b"") + body + _ext(grease ^ 0x1010, b"\x00")
    suites = b"".join(_u16(c) for c in (grease, *ciphers))
    hs = (_u16(0x0303) + b"\x11" * 32 + b"\x20" + b"\x22" * 32 + _vec16(suites) + b"\x01\x00" + _vec16(body))
    hs = b"\x01" + len(hs).to_bytes(3, "big") + hs
    return b"\x16\x03\x01" + _vec16(hs)


def shuffled(seed: int, **kw) -> bytes:
    import random
    order = list(extensions(**kw))
    random.Random(seed).shuffle(order)
    return hello(order, grease=[0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A][seed % 4], **kw)


# ---------------------------------------------------------------------------
# TLS
# ---------------------------------------------------------------------------

def test_grease():
    assert cc.grease(0x0A0A) and cc.grease(0xFAFA)
    assert not cc.grease(0x0A0B) and not cc.grease(29)


def test_features_ignore_grease_and_order():
    a, b = cc.tls_features(shuffled(0)), cc.tls_features(shuffled(1))
    assert a["order"] != b["order"]
    for field in ("ja4", "ja3_sorted", "extensions", "ciphers", "groups", "key_share", "versions"):
        assert a[field] == b[field], field
    assert a["ja3"] != b["ja3"]  # plain JA3 keeps the order
    assert a["grease"] and a["ech_grease"] and a["session_ticket"] and not a["padding"]
    assert a["groups"] == GROUPS and a["key_share"] == [4588, 29]
    assert a["alps"] == [17613] and a["compress_certificate"] == [2] and a["record_size_limit"] is None
    assert a["alpn"] == ["h2", "http/1.1"] and a["versions"] == ["0x0304", "0x0303"]


def test_compare_tls_same_set_randomized():
    ref = [shuffled(0), shuffled(1)]
    res = cc.compare_tls([shuffled(2), shuffled(3), shuffled(4)], ref)
    assert {f: c["status"] for f, c in res["fields"].items()} == {f: "match" for f, _ in cc.TLS_FIELDS}
    assert res["randomized"] is True and res["chrome_randomized"] is True


def test_compare_tls_fixed_order_and_differences():
    fixed = [hello(groups=[29, 23, 24], key_share=(29,), alps=17513, ech=False, compress=(2, 1)) for _ in range(3)]
    res = cc.compare_tls(fixed, [shuffled(0), shuffled(1)])
    f = res["fields"]
    assert res["randomized"] is False
    assert f["ja4"]["status"] == "differs"
    assert f["groups"]["detail"] == "missing X25519MLKEM768 (4588)"
    assert f["key_share"]["detail"] == "missing X25519MLKEM768 (4588)"
    assert f["alps"]["detail"] == "17513, Chrome 17613"
    assert f["ech_grease"]["detail"] == "not sent, Chrome sent"
    assert f["compress_certificate"]["detail"] == "brotli,zlib, Chrome brotli"
    assert "encrypted_client_hello (65037)" in f["extensions"]["detail"]
    assert f["ciphers"]["status"] == f["sig_algs"]["status"] == f["alpn"]["status"] == "match"


def test_cipher_order_and_reference_variance():
    swapped = [CIPHERS[1], CIPHERS[0], *CIPHERS[2:]]
    res = cc.compare_tls([hello(ciphers=swapped)], [hello()])
    assert res["fields"]["ciphers"]["detail"] == "same values, different order"
    assert res["randomized"] is None  # one connection
    # a value Chrome sends in one capture only still matches
    assert cc.compare_field("ech_grease", False, [True, False])["status"] == "match"
    assert cc.compare_tls([], [hello()])["fields"]["ja4"]["status"] == "n/a"


# ---------------------------------------------------------------------------
# HTTP/2 and headers
# ---------------------------------------------------------------------------

AKAMAI = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
H2_HEADERS = [[":method", "GET"], [":authority", "localhost:5000"], [":scheme", "https"], [":path", "/"],
              ["sec-ch-ua", '"Chromium";v="160", "Not-A.Brand";v="24", "HeadlessChrome";v="160"'],
              ["sec-ch-ua-mobile", "?0"], ["sec-ch-ua-platform", '"Windows"'],
              ["upgrade-insecure-requests", "1"],
              ["user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                             "HeadlessChrome/160.0.0.0 Safari/537.36"],
              ["accept", "text/html"], ["accept-encoding", "gzip, deflate, br, zstd"],
              ["accept-language", "en-US,en;q=0.9"], ["priority", "u=0, i"]]


def headed(headers):
    return cc.normalize_reference(headers)


def test_normalize_reference_headless():
    out = dict(headed(H2_HEADERS))
    assert "HeadlessChrome" not in out["user-agent"] and "Chrome/160.0.0.0" in out["user-agent"]
    assert out["sec-ch-ua"] == '"Chromium";v="160", "Not-A.Brand";v="24", "Google Chrome";v="160"'


@pytest.mark.parametrize("headless, branded", [
    ('"Not)A;Brand";v="99", "Chromium";v="160"', '"Chromium";v="160", "Google Chrome";v="160", "Not)A;Brand";v="99"'),
    ('"Not?A_Brand";v="24", "Chromium";v="152"', '"Chromium";v="152", "Not?A_Brand";v="24", "Google Chrome";v="152"'),
    ('"Chromium";v="137", "Not/A)Brand";v="24"', '"Google Chrome";v="137", "Chromium";v="137", "Not/A)Brand";v="24"'),
    ('"Not A(Brand";v="99", "Chromium";v="154"', '"Chromium";v="154", "Google Chrome";v="154", "Not A(Brand";v="99"'),
])
def test_branded_sec_ch_ua(headless, branded):
    """Chrome for Testing's two brands -> branded Chrome's three (headless values as captured)."""
    assert cc.branded_sec_ch_ua(headless) == branded
    assert cc.branded_sec_ch_ua(branded) == branded


def test_compare_headers_match_ignores_port_and_headless():
    got = [[n, v.replace("localhost:5000", "localhost:6000")] for n, v in headed(H2_HEADERS)]
    res = cc.compare_headers(got, H2_HEADERS)
    assert res["order"]["status"] == res["values"]["status"] == "match"
    assert res["platform"] is None


def test_compare_headers_order_values_missing():
    got = [h for h in headed(H2_HEADERS) if h[0] != "priority"]
    got[5], got[6] = got[6], got[5]
    got = [[n, "*/*" if n == "accept" else v] for n, v in got] + [["cache-control", "no-cache"]]
    res = cc.compare_headers(got, H2_HEADERS)
    assert res["order"]["detail"] == "missing priority; extra cache-control; different order"
    assert res["values"]["status"] == "differs"
    assert res["values"]["diffs"] == [{"name": "accept", "got": "*/*", "want": "text/html"}]
    assert res["values"]["missing"] == ["priority"]


def test_compare_headers_case_h1():
    want = [["Host", "localhost:1"], ["Connection", "keep-alive"], ["User-Agent", "x"]]
    res = cc.compare_headers([["host", "localhost:2"], ["connection", "keep-alive"], ["user-agent", "x"]], want)
    assert res["order"] == {"status": "differs", "detail": "different case"}
    assert res["values"]["status"] == "match"


def test_compare_headers_other_platform():
    mac = [[n, v.replace("Windows NT 10.0; Win64; x64", "Macintosh; Intel Mac OS X 10_15_7")
            .replace('"Windows"', '"macOS"')] for n, v in headed(H2_HEADERS)]
    res = cc.compare_headers(mac, H2_HEADERS)
    assert res["platform"] == "macOS"
    assert res["values"]["status"] == "match"


def test_compare_h2():
    ref = [{"alpn": "h2", "akamai": AKAMAI, "header_priority": "1:0:256", "headers": H2_HEADERS}]
    same = cc.compare_h2(dict(ref[0]), ref)
    assert same["status"] == "match" and all(p["status"] == "match" for p in same["parts"].values())
    other = cc.compare_h2({"akamai": "1:65536;4:6291456|15663105|0|m,p,a,s", "header_priority": None}, ref)
    assert other["status"] == "differs"
    assert other["parts"]["SETTINGS"]["detail"] == "1:65536;4:6291456, Chrome 1:65536;2:0;4:6291456;6:262144"
    assert other["parts"]["WINDOW_UPDATE"]["status"] == "match"
    assert other["parts"]["Pseudo-header order"]["detail"] == "m,p,a,s, Chrome m,a,s,p"
    assert other["parts"]["HEADERS priority"]["detail"] == "none, Chrome 1:0:256"
    h1 = cc.compare_h2({"alpn": None, "headers": [["Host", "x"]]}, ref)
    assert h1["status"] == "differs" and h1["detail"] == "sent HTTP/1.1 (no ALPN)"


# ---------------------------------------------------------------------------
# discovery, plan and the docs
# ---------------------------------------------------------------------------

def test_newest_target():
    names = ["chrome99", "chrome154", "chrome133a", "chrome152_macos", "chrome131_android", "safari26"]
    assert cc._newest(names, r"chrome(\d+)") == ("chrome154", 154)
    assert cc._newest(["firefox_1"], r"chrome_(\d+)") is None


def test_plan_adds_tamamo_for_competitor_milestones():
    found = {"tamamo": {"target": "chrome_160", "milestone": 160, "names": {"152": "chrome_152", "160": "chrome_160"}},
             "curl_cffi": {"target": "chrome154", "milestone": 154},
             "tls_client": {"target": "chrome_152", "milestone": 152}}
    keys = [s.key for s in cc.plan(found)]
    assert keys == ["tamamo:chrome_160", "tamamo:chrome_152", "curl_cffi:chrome154", "tls_client:chrome_152",
                    "requests", "httpx", "aiohttp"]
    assert [s.milestone for s in cc.plan(found)][-1] == 160


def _cap(hellos: list[bytes], request: dict) -> dict:
    return {"ok": True, "hellos": [h.hex() for h in hellos], "requests": [request]}


def _fixture() -> dict:
    h1_headers = [["Host", "localhost:1"], ["Connection", "keep-alive"], *[[n.title(), v] for n, v in H2_HEADERS[4:]]]
    ref_h2 = {"alpn": "h2", "akamai": AKAMAI, "header_priority": "1:0:256", "headers": H2_HEADERS}
    chrome = {"160": {"build": {"version": "160.0.8195.19"},
                      "h2": [_cap([shuffled(0)], ref_h2), _cap([shuffled(1)], ref_h2)],
                      "http/1.1": [_cap([shuffled(2)], {"alpn": "http/1.1", "headers": h1_headers})]}}
    good = {"hellos": [shuffled(i).hex() for i in range(3, 6)], "errors": [],
            "requests": [dict(ref_h2, headers=headed(H2_HEADERS))]}
    bad = {"hellos": [hello(alps=17513).hex()] * 3, "errors": [],
           "requests": [{"alpn": "h2", "akamai": AKAMAI.replace("m,a,s,p", "m,p,a,s"), "header_priority": None,
                         "headers": H2_HEADERS[:4] + [["user-agent", "lib/1.0"], ["accept", "*/*"]]}]}
    base = {"hellos": [hello(alpn=("http/1.1",)).hex()], "errors": ["timed out after 90 s"],
            "requests": [{"alpn": "http/1.1", "headers": [["Host", "localhost:9"], ["User-Agent", "python"]]}]}
    h1 = {"hellos": [], "errors": [], "requests": [{"alpn": "http/1.1", "headers": headed(h1_headers)}]}
    return {
        "meta": {"date": "2026-12-19", "python": "3.14.7", "platform": "Windows-11-10.0.26200-SP0",
                 "tamamo_commit": "abc1234", "connections": 3, "repeat": 2},
        "chrome": chrome,
        "clients": [
            {"library": "tamamo", "version": "0.5.0", "target": "chrome_160", "milestone": 160, "baseline": False,
             "runs": {"h2": good, "http/1.1": h1}},
            {"library": "curl_cffi", "version": "0.17.1", "target": "chrome154", "milestone": 160, "baseline": False,
             "runs": {"h2": bad, "http/1.1": h1}},
            {"library": "requests", "version": "2.34.2", "target": None, "milestone": 160, "baseline": True,
             "runs": {"h2": base}},
        ],
    }


def test_compare_client_fixture():
    res = cc.compare_client(_fixture()["clients"][1], _fixture()["chrome"]["160"])
    assert res["tls"]["fields"]["alps"]["status"] == "differs"
    assert res["tls"]["randomized"] is False
    assert res["h2"]["status"] == "differs" and res["headers"]["values"]["status"] == "differs"
    base = cc.compare_client(_fixture()["clients"][2], _fixture()["chrome"]["160"])
    assert base["h2"]["detail"] == "sent HTTP/1.1 (ALPN http/1.1)"
    assert base["headers"]["note"].startswith("HTTP/1.1 request")
    assert base["headers_h1"]["order"]["status"] == "n/a"
    assert base["errors"] == ["timed out after 90 s"]


def test_render_fixture(tmp_path):
    text = cc.render(_fixture())
    assert text.startswith("# How tamamo compares with other clients\n")
    assert not any(ord(ch) > 127 for ch in text)
    rows = [line for line in text.splitlines() if line.startswith("| [")]
    assert rows[0] == ("| [tamamo](#tamamo-chrome_160) | 0.5.0 | `chrome_160` | 160.0.8195.19 | match | match | yes "
                       "| match | match | match |")
    assert "| differs | differs | no | differs | differs | differs |" in rows[1]  # ALPS 17513 is another extension
    assert rows[2].startswith("| [requests](#requests-no-impersonation) | 2.34.2 | none |")
    assert "* TLS ALPS: 17513, Chrome 17613" in text
    assert "* HTTP/2 Pseudo-header order: m,p,a,s, Chrome m,a,s,p" in text
    assert "* Error: `timed out after 90 s`" in text
    assert "No differences were measured." in text  # tamamo in the fixture
    page = tmp_path / "comparison.md"
    page.write_text(text, encoding="utf-8")
    parsed = Page(page)
    for link in parsed.links:
        if link.startswith("#"):
            assert link[1:] in parsed.anchors(), link


def test_docs_page_is_current():
    """docs/comparison.md is what the renderer makes of the results it came from:
    tests/fixtures/compare_results.json.gz, or the results in TAMAMO_COMPARE_RESULTS."""
    path = Path(os.environ.get("TAMAMO_COMPARE_RESULTS") or cc.RESULTS_FILE)
    assert (ROOT / "docs" / "comparison.md").read_text(encoding="utf-8") == cc.render(cc.load_results(path))


def test_readme_table_is_current():
    """The comparison table in README.md is the one made from the same results."""
    path = Path(os.environ.get("TAMAMO_COMPARE_RESULTS") or cc.RESULTS_FILE)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    table = cc.readme_table(cc.load_results(path))
    assert table in readme
    assert cc.with_readme_table(readme, cc.load_results(path)) == readme


# ---------------------------------------------------------------------------
# fairness: platforms, reference choice, differences, inputs
# ---------------------------------------------------------------------------

ANDROID_UA = ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/158.0.0.0 Mobile Safari/537.36")


def _with_ua(headers, ua: str, platform: str | None = None):
    out = []
    for n, v in headers:
        if n.lower() == "user-agent":
            v = ua
        elif n.lower() == "sec-ch-ua-platform" and platform:
            v = platform
        out.append([n, v])
    return out


def test_mobile_and_unknown_user_agent_not_substituted():
    res = cc.compare_headers(_with_ua(headed(H2_HEADERS), ANDROID_UA, '"Android"'), H2_HEADERS)
    assert res["client_os"] is None and res["named_os"] == "Android" and res["platform"] is None
    assert {d["name"] for d in res["values"]["diffs"]} == {"user-agent", "sec-ch-ua-platform"}
    plain = cc.compare_headers(_with_ua(headed(H2_HEADERS), "lib/1.0"), H2_HEADERS)
    assert plain["client_os"] is None and plain["named_os"] is None
    assert cc.named_os([["User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)"]]) == "iOS"


def _platform_client(h2_ua: str, h1_ua: str, library: str = "primp") -> tuple[dict, dict]:
    fx = _fixture()
    h1_headers = fx["chrome"]["160"]["http/1.1"][0]["requests"][0]["headers"]
    client = {"library": library, "version": "2.0.2", "target": "chrome_158", "milestone": 160, "baseline": False,
              "runs": {"h2": {"hellos": [shuffled(3).hex()], "errors": [],
                              "requests": [dict(fx["chrome"]["160"]["h2"][0]["requests"][0],
                                                headers=_with_ua(headed(H2_HEADERS), h2_ua))]},
                       "http/1.1": {"hellos": [shuffled(4).hex()], "errors": [],
                                    "requests": [{"alpn": "http/1.1",
                                                  "headers": _with_ua(headed(h1_headers), h1_ua)}]}}}
    return client, cc.compare_client(client, fx["chrome"]["160"])


def test_platform_note_per_protocol():
    win = dict(headed(H2_HEADERS))["user-agent"]
    mac = win.replace("Windows NT 10.0; Win64; x64", "Macintosh; Intel Mac OS X 10_15_7")
    client, cmp = _platform_client(win, mac)
    assert cmp["headers"]["platform"] is None and cmp["headers_h1"]["platform"] == "macOS"
    notes = cc.platform_notes(client, cmp)
    assert notes == ["The target presents Chrome on macOS. For the HTTP/1.1 headers, the platform strings of the "
                     "reference (`User-Agent` and `sec-ch-ua-platform`) were replaced with those of macOS."]
    client, cmp = _platform_client(win, ANDROID_UA)
    notes = cc.platform_notes(client, cmp)
    assert len(notes) == 1 and "names Android, not a desktop operating system" in notes[0]
    assert notes[0].startswith("The `User-Agent` of the HTTP/1.1 headers (")
    client, cmp = _platform_client("lib/1.0", "lib/1.0")
    assert cc.platform_notes(client, cmp)[0].startswith("The `User-Agent` of the HTTP/2 headers and HTTP/1.1 "
                                                         "headers (`lib/1.0`) names no operating system.")
    assert cc.platform_notes(dict(client, baseline=True), cmp) == []


def test_compare_h2_one_reference_for_status_and_parts():
    a = {"akamai": AKAMAI, "header_priority": "1:0:256"}
    b = {"akamai": AKAMAI.replace("m,a,s,p", "m,s,a,p"), "header_priority": "1:0:220"}
    c = {"akamai": AKAMAI, "header_priority": "1:0:220"}
    res = cc.compare_h2(dict(b), [a, b])  # matches the second capture: compared with it
    assert res["status"] == "match" and res["want"] == b["akamai"]
    assert all(p["status"] == "match" for p in res["parts"].values())
    res = cc.compare_h2({"akamai": AKAMAI, "header_priority": "1:0:220"}, [a, c])
    assert res["status"] == "match" and res["parts"]["HEADERS priority"]["status"] == "match"
    res = cc.compare_h2({"akamai": AKAMAI, "header_priority": "1:0:220"}, [a])  # Akamai matches, priority not
    assert res["status"] == "match" and res["parts"]["HEADERS priority"]["detail"] == "1:0:220, Chrome 1:0:256"
    res = cc.compare_h2({"akamai": AKAMAI.replace("15663105", "1"), "header_priority": None}, [a, b])
    assert res["status"] == "differs" and res["want"] == a["akamai"]  # none matches: the first


def test_compare_headers_refs_uses_the_matching_capture():
    other = [[n, "*/*" if n == "accept" else v] for n, v in H2_HEADERS]
    reordered = [H2_HEADERS[5], *H2_HEADERS[:5], *H2_HEADERS[6:]]
    got = headed(H2_HEADERS)
    res = cc.compare_headers_refs(got, [other, H2_HEADERS])
    assert res["values"]["status"] == "match" and res["order"]["status"] == "match"
    res = cc.compare_headers_refs(got, [reordered, other])  # order from the second, values from the first
    assert res["order"]["status"] == "match" and res["values"]["status"] == "match"
    res = cc.compare_headers_refs([[n, "x"] for n, v in reversed(got)], [reordered, other])  # none: the first
    assert res["order"]["status"] == "differs" and res["want"] == [n for n, _ in reordered if not n.startswith(":")]
    assert res["values"]["diffs"][0] == {"name": "sec-ch-ua-mobile", "got": "x", "want": "?0"}
    assert cc.compare_headers_refs(got, [])["order"]["detail"] == "no reference"


def test_case_and_order_reported_together():
    want = [["Host", "localhost:1"], ["Connection", "keep-alive"], ["sec-ch-ua", "a"], ["User-Agent", "x"]]
    got = [["Host", "localhost:2"], ["Sec-Ch-Ua", "a"], ["User-Agent", "x"], ["Connection", "keep-alive"]]
    assert cc.compare_headers(got, want)["order"]["detail"] == "different order; different case"
    got = [["host", "localhost:2"], ["user-agent", "x"], ["priority", "u=0"], ["sec-ch-ua", "a"]]
    assert (cc.compare_headers(got, want)["order"]["detail"]
            == "missing Connection; extra priority; different order; different case")


def test_seq_diff_keeps_order_with_missing_and_extra():
    assert cc._seq_diff([1, 2, 3], [1, 2, 3]) == ""
    assert cc._seq_diff([2, 1, 3], [1, 2, 3]) == "same values, different order"
    assert cc._seq_diff([2, 1, 4], [1, 2, 3]) == "missing 3; extra 4; different order"
    assert cc._seq_diff([1, 2, 4], [1, 2, 3]) == "missing 3; extra 4"


def test_is_document():
    assert cc._is_document({"headers": [[":path", "/"], ["sec-fetch-dest", "document"]]})
    assert not cc._is_document({"headers": [[":path", "/favicon.ico"], ["sec-fetch-dest", "image"]]})
    assert cc._is_document({"headers": [[":path", "/"]]})  # a client without fetch metadata
    assert not cc._is_document({"headers": [[":path", "/favicon.ico"]]})
    assert cc._is_document({"headers": [["Host", "x"]], "request_line": "GET / HTTP/1.1"})
    assert not cc._is_document({"headers": [["Host", "x"]], "request_line": "GET /favicon.ico HTTP/1.1"})


def test_fetch_args_only_pin_primp_os():
    ca = "ca.pem"
    session, request = cc.fetch_args("primp", "chrome_158", ca)
    assert session == {"impersonate": "chrome_158", "impersonate_os": "windows", "ca_cert_file": ca, "timeout": 20}
    assert cc.fetch_args("curl_cffi", "chrome154", ca) == ({"impersonate": "chrome154", "verify": ca}, {"timeout": 20})
    assert cc.fetch_args("rnet", "Chrome137", ca)[0] == {"impersonate": "Chrome137", "verify": ca, "timeout": 20}
    assert cc.fetch_args("tamamo", "chrome_160", ca)[0] == {"client_identifier": "chrome_160", "verify": ca}
    # tls_client has no CA option; its defaults otherwise (no random_tls_extension_order, no headers)
    assert cc.fetch_args("tls_client", "chrome_152", ca) == (
        {"client_identifier": "chrome_152"}, {"insecure_skip_verify": True, "timeout_seconds": 20})
    # the baselines trust the test CA (its certificates have the key identifiers ssl requires)
    assert cc.fetch_args("requests", None, ca)[1]["verify"] == ca
    assert cc.fetch_args("httpx", None, ca)[0]["verify"] == ca
    assert cc.fetch_args("aiohttp", None, ca)[1] == {"ssl": ca}
    for lib in ("tamamo", "curl_cffi", "rnet", "tls_client", "requests", "httpx", "aiohttp"):
        session, request = cc.fetch_args(lib, "x", ca)
        assert "impersonate_os" not in session and "headers" not in session and "headers" not in request


def test_test_ca_has_key_identifiers(tmp_path):
    import ssl
    pytest.importorskip("cryptography")
    from browser_hellos import make_cert
    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID
    chain, _, ca_file = make_cert(str(tmp_path))
    leaf = x509.load_pem_x509_certificate(Path(chain).read_bytes())  # the first certificate of the chain
    ca = x509.load_pem_x509_certificate(Path(ca_file).read_bytes())
    ski = ca.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value
    aki = leaf.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_KEY_IDENTIFIER).value
    assert aki.key_identifier == ski.digest
    ssl.create_default_context(cafile=ca_file)  # loads


def test_randomized_cell_names_the_option():
    tls = {"library": "tls_client", "version": "2.0.0"}
    off = {"tls": {"randomized": False}}
    assert cc.randomized_cell(tls, off) == "no (off by default; `random_tls_extension_order=True` turns it on)"
    assert cc.randomized_cell(dict(tls, version="3.0.0"), off) == "no"
    assert cc.randomized_cell(tls, {"tls": {"randomized": True}}) == "yes"
    assert cc.randomized_cell({"library": "primp", "version": "2.0.2"}, off) == "no"


def test_compare_tls_all_connections():
    res = cc.compare_tls([shuffled(2), shuffled(3, alps=17513)], [shuffled(0), shuffled(1)])
    assert res["fields"]["alps"]["status"] == "match"  # the first connection
    assert res["varying"]["alps"] == [[17613], [17513]] and res["connections"] == 2
    assert cc.compare_tls([shuffled(2), shuffled(3)], [shuffled(0)])["varying"] == {}


def test_reference_skips_incomplete_captures():
    ok = _cap([shuffled(0)], {"alpn": "h2", "akamai": AKAMAI, "headers": H2_HEADERS})
    favicon = _cap([shuffled(1)], {"alpn": "h2", "headers": [[":path", "/favicon.ico"], ["sec-fetch-dest", "image"]]})
    failed = {"ok": False, "hellos": [], "requests": []}
    assert cc.capture_complete(ok) and not cc.capture_complete(favicon) and not cc.capture_complete(failed)
    hellos, reqs = cc.reference({"h2": [failed, favicon, ok]}, "h2")
    assert hellos == [shuffled(0)] and reqs == [ok["requests"][0]]


def test_reuse_chrome_recaptures_only_incomplete(tmp_path, monkeypatch):
    import json
    import browser_hellos
    import h3_browsers
    ok = _cap([shuffled(0)], {"alpn": "h2", "akamai": AKAMAI, "headers": H2_HEADERS})
    failed = {"ok": False, "hellos": [], "requests": []}
    build = {"version": "160.0.8195.19"}
    (tmp_path / "chrome_160.json").write_text(json.dumps({"build": build, "h2": [ok, failed],
                                                          "http/1.1": [ok, ok]}), encoding="utf-8")
    calls = []
    monkeypatch.setattr(h3_browsers, "chrome_build", lambda m, cache: ("chrome.exe", build))
    monkeypatch.setattr(browser_hellos, "capture_chrome",
                        lambda exe, alpn: calls.append(alpn) or (failed if len(calls) == 1 else ok))
    out = cc.capture_milestone(160, tmp_path, 2, tmp_path, reuse=True)
    assert calls == ["h2", "h2"]  # one failed attempt, then a complete capture
    assert len(out["h2"]) == 2 and all(cc.capture_complete(c) for c in out["h2"]) and len(out["http/1.1"]) == 2
    assert out["failed"] == {"h2": 1, "http/1.1": 0}
    calls.clear()
    cc.capture_milestone(160, tmp_path, 2, tmp_path, reuse=True)  # complete now: nothing captured
    assert calls == []


def test_derived_sec_ch_ua_senders():
    fx = _fixture()
    rows = [(c, fx["chrome"]["160"], cc.compare_client(c, fx["chrome"]["160"])) for c in fx["clients"]]
    assert cc.derived_sec_ch_ua_senders(rows) == []  # tamamo doesn't count, curl_cffi sends none
    good = dict(fx["clients"][0], library="primp", target="chrome_158")
    rows.append((good, fx["chrome"]["160"], cc.compare_client(good, fx["chrome"]["160"])))
    assert cc.derived_sec_ch_ua_senders(rows) == ["primp `chrome_158`"]


def test_os_description(monkeypatch):
    import platform
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(platform, "machine", lambda: "AMD64")
    monkeypatch.setattr(platform, "version", lambda: "10.0.22631")
    assert cc.os_description() == "Windows 11 x64"
    monkeypatch.setattr(platform, "version", lambda: "10.0.19045")
    assert cc.os_description() == "Windows 10 x64"


def test_results_file_trimmed_and_loadable(tmp_path):
    fx = _fixture()
    fx["chrome"]["160"]["h2"][0]["hellos"].append(shuffled(7).hex())
    trimmed = cc.trim_results(fx)
    first = bytes.fromhex(trimmed["clients"][0]["runs"]["h2"]["hellos"][0])
    assert first[11:43] == bytes(32) and first[44:76] == bytes(32)  # random, session ID
    assert cc.tls_features(first) == cc.tls_features(shuffled(3))
    assert len(trimmed["chrome"]["160"]["h2"][0]["hellos"]) == 1
    path = tmp_path / "r.json.gz"
    cc.write_results_file(fx, path)
    assert cc.load_results(path) == trimmed
    assert cc.render(cc.load_results(path)) == cc.render(fx)
    (tmp_path / "results.json").write_text(__import__("json").dumps(fx), encoding="utf-8")
    assert cc.load_results(tmp_path) == fx


def test_render_notes():
    fx = _fixture()
    fx["meta"].update(os="Windows 11 x64", tamamo_dirty=True,
                      native=[{"name": "tamamo.dll", "sha256": "ab" * 32}])
    text = cc.render(fx)
    assert "on Windows 11 x64 with Python" in text
    assert text.count("tamamo 0.5.0") == 2  # the versions sentence and the section
    assert "tamamo 0.5.0 from commit `abc1234` with uncommitted changes (`tamamo.dll` SHA-256 `" in text
    assert "* Header order (HTTP/1.1 headers to the h2 server)" in text
    assert "| Captures (h2 + http/1.1) |" in text and "| 160 | 160.0.8195.19 | 2 + 1 |" in text
    assert "Values of common headers" in text and "assumes that" in text
