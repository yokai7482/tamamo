"""docs/conformance.md is what scripts/conformance.py writes today, and its fingerprint
functions agree with outside references where there are any.

The page is regenerated live (every profile against the loopback servers, about half a
minute) rather than from a cached result: a cache would have to be refreshed by hand
whenever the library changes, and a stale one is the thing this test exists to catch.

What the fingerprints are checked against, and how independent that is:
- external vectors: FoxIO's JA4 of its sigalg-grease capture and JA4H of its HTTP
  captures (tests/fixtures/foxio_vectors.json, from FoxIO's own test data), the JA4
  example of FoxIO's technical details, the JA3 README example (Salesforce), Firefox's
  published Akamai string and the Akamai paper's nghttp2 example, and Wireshark 4.6's
  JA3/JA4 of okhttp on Conscrypt (tests/test_wire.py);
- hand-built inputs whose fingerprints are computed by hand in this file;
- this project's own code, which is not independent: the JA3/JA4 that
  scripts/browser_hellos.py stored when it recorded the browsers, the parser of
  tests/test_wire.py, and summarize_h2 (scripts/browser_hellos.py) for Akamai.
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import pytest

for _module in ("aioquic", "h2", "hpack"):  # scripts/conformance.py exits without them
    pytest.importorskip(_module)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import conformance as cf  # noqa: E402
import tamamo  # noqa: E402
from browser_hellos import summarize_h2  # noqa: E402
from tamamo import Session  # noqa: E402
from tamamo.profiles import ALL_IDENTIFIERS  # noqa: E402
from test_protocol import H2Server  # noqa: E402
from test_wire import CONSCRYPT_JA3, CONSCRYPT_JA3_MD5, CONSCRYPT_JA4, CONSCRYPT_JA4_R, Sniffer, parse_hello  # noqa: E402


def _native() -> None:
    try:
        Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")


@pytest.fixture(scope="module")
def results():
    _native()
    return cf.collect()


@pytest.fixture(scope="module")
def sniffer():
    _native()
    s = Sniffer()
    yield s
    s.close()


def _sha12(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


# ---------------------------------------------------------------------------
# the page
# ---------------------------------------------------------------------------

def test_page_is_up_to_date(results):
    assert cf.render(results) == cf.DOC.read_text(encoding="utf-8"), \
        "docs/conformance.md is stale: run python scripts/conformance.py --docs"


def test_page_covers_every_profile(results):
    assert list(results) == sorted(ALL_IDENTIFIERS)
    page = cf.DOC.read_text(encoding="utf-8")
    assert cf.HEADER in page and "(provenance.md)" in page
    for name in ALL_IDENTIFIERS:
        assert f"\n### {name}\n" in page and f"| [{name}](#{name.lower()}) |" in page


def test_apple_cells_follow_the_provenance_table(results):
    # the page does not classify Apple layers itself: tests/fixtures/apple_provenance.toml does
    for name, layers in cf.PROV.items():
        for layer in cf.LAYERS:
            cell, status = results[name]["cells"][layer], layers[layer]["status"]
            if status == "unrecorded":
                assert cell["state"] == "not recorded", (name, layer)
            elif status == "not-sent":
                assert cell["state"] == "n/a", (name, layer)
            else:
                assert cell["state"] in ("match", "match*", "differs", "not compared"), (name, layer)
                assert ("ss" in cell["tag"].split()) == (status == "same-stack"), (name, layer)
                assert ("ov" in cell["tag"].split()) == (status == "other-version"), (name, layer)


def test_every_compared_cell_names_its_evidence(results):
    for name, r in results.items():
        for layer, cell in r["cells"].items():
            if cell["state"] in ("not recorded", "n/a"):
                assert not (cell["source"] or cell["known"] or cell["detail"]), (name, layer)
                continue
            assert cell["recording"] and (ROOT / cell["source"]).is_file(), (name, layer)
            assert all((ROOT / t).is_file() for t in cell["test"].split(", ")), (name, layer)
            assert (cell["state"] == "match*") == bool(cell["known"]), (name, layer)
            assert (cell["state"] == "differs") == bool(cell["detail"]), (name, layer)


# ---------------------------------------------------------------------------
# JA3 and JA4
# ---------------------------------------------------------------------------

def _ext(kind: int, data: bytes) -> bytes:
    return kind.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data


def _u16(*values: int) -> bytes:
    return b"".join(v.to_bytes(2, "big") for v in values)


def _clientHello(ciphers: list[int], extensions: bytes) -> bytes:
    """A ClientHello handshake message, built here independently of the parser."""
    body = (_u16(0x0303) + bytes(32) + b"\x20" + bytes(32) + _u16(2 * len(ciphers)) + _u16(*ciphers)
            + b"\x01\x00" + _u16(len(extensions)) + extensions)
    return b"\x01" + len(body).to_bytes(3, "big") + body


HAND_HELLO = _clientHello([0x0A0A, 0x1301, 0xC02B], b"".join([
    _ext(0x2A2A, b""),  # GREASE
    _ext(0x0000, _u16(14) + b"\x00" + _u16(11) + b"example.com"),
    _ext(0x0010, _u16(12) + b"\x02h2\x08http/1.1"),
    _ext(0x002B, b"\x06" + _u16(0x7A7A, 0x0304, 0x0303)),
    _ext(0x000D, _u16(4, 0x0403, 0x0804)),
    _ext(0x000A, _u16(6, 0x4A4A, 29, 23)),
    _ext(0x000B, b"\x01\x00"),
]))


def test_fingerprints_of_a_hand_built_hello():
    # computed by hand from the hello above: GREASE out everywhere, TLS 1.3 from
    # supported_versions, d for the SNI, 2 ciphers, 6 extensions, h2
    for data, transport in ((b"\x16\x03\x01" + _u16(len(HAND_HELLO)) + HAND_HELLO, "t"), (HAND_HELLO, "q")):
        h = cf.parseHello(data)
        assert cf.ja3(h) == "771,4865-49195,0-16-43-13-10-11,29-23,0"
        assert cf.ja3Hash(h) == hashlib.md5(b"771,4865-49195,0-16-43-13-10-11,29-23,0").hexdigest()
        assert cf.ja4Raw(h, transport) == f"{transport}13d0206h2_1301,c02b_000a,000b,000d,002b_0403,0804"
        assert cf.ja4(h, transport) == f"{transport}13d0206h2_{_sha12('1301,c02b')}_{_sha12('000a,000b,000d,002b_0403,0804')}"


def test_ja4_of_the_foxio_example():
    # the ja4_r example of the JA4 technical details (FoxIO), with the SNI and ALPN it
    # leaves out of the extension list, and GREASE values
    raw = ("t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_"
           "0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_"
           "0403,0804,0401,0503,0805,0501,0806,0601")
    _, ciphers, exts, sigalgs = raw.split("_")
    h = {"version": 0x0303, "ciphers": [0x1A1A] + [int(c, 16) for c in ciphers.split(",")][::-1],
         "extensions": [0x0A0A, 0x0000, 0x0010] + [int(e, 16) for e in exts.split(",")],
         "sigalgs": [int(s, 16) for s in sigalgs.split(",")], "versions": [0x5A5A, 0x0304, 0x0303],
         "alpn": ["h2", "http/1.1"], "groups": [], "points": []}
    assert cf.ja4Raw(h) == raw
    assert cf.ja4(h) == "t13d1516h2_8daaf6152771_e5627efa2ab1"  # FoxIO's JA4 of that hello
    assert _sha12(raw.split("_", 1)[1].split("_")[0]) == "8daaf6152771"


def test_ja3_of_the_salesforce_example():
    # the JA3 README's example string and MD5 (Salesforce)
    h = {"version": 769, "ciphers": [47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4],
         "extensions": [0, 10, 11], "groups": [23, 24, 25], "points": [0]}
    assert cf.ja3(h) == "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0"
    assert cf.ja3Hash(h) == "ada70206e40642a3e4461f35503241d5"
    greased = {**h, "ciphers": [0xDADA] + h["ciphers"], "extensions": [0x3A3A] + h["extensions"] + [0xFAFA]}
    assert cf.ja3Hash(greased) == "ada70206e40642a3e4461f35503241d5"


def test_ja4_leaves_grease_out_of_the_signature_algorithms():
    # FoxIO's JA4 specification ignores GREASE "anywhere it sees them", and its reference
    # implementations drop it from signature_algorithms too (since 2026-08-31); Chrome 159
    # puts GREASE there. Wireshark 4.6.8 keeps it (the page says so)
    hello = _clientHello([0x1301], b"".join([
        _ext(0x0000, _u16(14) + b"\x00" + _u16(11) + b"example.com"),
        _ext(0x002B, b"\x02" + _u16(0x0304)),
        _ext(0x000D, _u16(6, 0x1A1A, 0x0403, 0x0804)),
    ]))
    h = cf.parseHello(hello)
    assert cf.ja4Raw(h) == "t13d010300_1301_000d,002b_0403,0804"
    assert cf.ja4(h) == f"t13d010300_{_sha12('1301')}_{_sha12('000d,002b_0403,0804')}"


FOXIO = json.loads((ROOT / "tests" / "fixtures" / "foxio_vectors.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("vector", FOXIO["ja4"], ids=lambda v: v["pcap"])
def test_ja4_of_foxios_captures(vector):
    # the ClientHello of FoxIO's sigalg-grease.pcapng (GREASE first among the signature
    # algorithms) and the JA4 FoxIO's Rust and Zeek implementations give it
    assert cf.ja4(cf.parseHello(bytes.fromhex(vector["client_hello"]))) == vector["ja4"]


def _request(text: str) -> tuple[str, str, list[tuple[str, str]]]:
    line, *fields = text.split("\r\n\r\n")[0].split("\r\n")
    method, _, version = line.split(" ")
    return method, version.split("/")[1].replace(".", ""), [
        (k, v.strip(" ")) for k, v in (f.split(":", 1) for f in fields)]


@pytest.mark.parametrize("vector", FOXIO["ja4h"]["requests"], ids=lambda v: f"{v['pcap']}#{v['frame']}")
def test_ja4h_of_foxios_captures(vector):
    # FoxIO's HTTP/1.1 requests and the JA4H of its Wireshark plugin's test data, including
    # Accept-Language values the language field normalizes ("e-n-U-S", " en - US", "*")
    assert cf.ja4h(*_request(vector["request"])) == vector["ja4h"]


def test_alpn_characters():
    assert cf._alpnCode([]) == "00" and cf._alpnCode(["http/1.1"]) == "h1" and cf._alpnCode(["h3"]) == "h3"
    assert cf._alpnCode(["\xabx\xcd"]) == "ad"  # not alphanumeric: first and last hex digit


def test_recorded_hellos_give_the_recorders_fingerprints():
    # the real browsers' hellos in native/*_hellos.json, with the JA3 and JA4 that
    # scripts/browser_hellos.py computed when it recorded them
    for path in ("chrome_hellos.json", "firefox_hellos.json"):
        captures = json.loads((ROOT / "native" / path).read_text(encoding="utf-8"))["captures"]
        for key, c in captures.items():
            h = cf.parseHello(bytes.fromhex(c["client_hello"]))
            assert cf.ja4(h) == c["ja4"], key
            assert cf.ja3(h) == c["ja3"], key


def test_conscrypt_fingerprints_are_wiresharks(sniffer):
    # Wireshark 4.6's JA3 and JA4 of okhttp on the phone (tests/test_wire.py)
    with Session(client_identifier="okhttp4_conscrypt", verify=False, timeout=10) as s:
        s.get(f"https://localhost:{sniffer.port}/")
    h = cf.parseHello(sniffer.hellos[-1])
    assert (cf.ja3(h), cf.ja3Hash(h)) == (CONSCRYPT_JA3, CONSCRYPT_JA3_MD5)
    assert (cf.ja4(h), cf.ja4Raw(h)) == (CONSCRYPT_JA4, CONSCRYPT_JA4_R)


@pytest.mark.parametrize("name", ["chrome_160", "firefox_102", "safari_ios_18_0", "chrome_69_android", "tor_145"])
def test_fingerprints_agree_with_the_wire_tests_parser(sniffer, name):
    with Session(client_identifier=name, verify=False, timeout=10) as s:
        s.get(f"https://localhost:{sniffer.port}/")
    rec = sniffer.hellos[-1]
    ours, theirs = cf.parseHello(rec), parse_hello(rec)
    assert (cf.ja3(ours), cf.ja4(ours), cf.ja4Raw(ours)) == (theirs["ja3"], theirs["ja4"], theirs["ja4_r"])


# ---------------------------------------------------------------------------
# Akamai HTTP/2 and JA4H
# ---------------------------------------------------------------------------

def test_hpack_pseudo_header_reader():
    import hpack
    block = hpack.Encoder().encode([(":method", "GET"), (":authority", "example.com"), (":scheme", "https"),
                                    (":path", "/x"), ("user-agent", "u")])  # Huffman-coded values
    assert cf._pseudoHeaders(block) == [":method", ":authority", ":scheme", ":path"]
    # a table size update, a literal :authority of 300 bytes (multi-byte length), :method
    # GET after it, then a field with a new name ends the pseudo-headers
    block = b"\x20" + b"\x41\x7f\xad\x01" + b"a" * 300 + b"\x82\x87\x84" + b"\x40\x03foo\x03bar" + b"\x83"
    assert cf._pseudoHeaders(block) == [":authority", ":method", ":scheme", ":path"]


def _frame(kind: int, flags: int, stream: int, payload: bytes) -> tuple[int, int, int, bytes]:
    return kind, flags, stream, payload


def test_akamai_of_hand_built_frames():
    settings = _frame(4, 0, 0, b"".join(k.to_bytes(2, "big") + v.to_bytes(4, "big")
                                        for k, v in ((1, 65536), (4, 131072), (5, 16384))))
    window = _frame(8, 0, 0, (12517377).to_bytes(4, "big"))
    priorities = [_frame(2, 0, stream, dep.to_bytes(4, "big") + bytes([weight - 1]))
                  for stream, dep, weight in ((3, 0, 201), (5, 0, 101), (7, 0, 1), (9, 7, 1), (11, 3, 1), (13, 0, 241))]
    # HEADERS, PADDED and PRIORITY: pad length 2, exclusive dependency on 13, weight 42
    headers = _frame(1, 0x4 | 0x8 | 0x20, 15, b"\x02" + (0x8000000D).to_bytes(4, "big") + b"\x29"
                     + b"\x82\x84\x41\x01a\x87" + b"\x00\x00")
    frames = [settings, _frame(4, 1, 0, b""), window, *priorities, headers]
    # Firefox's published Akamai fingerprint (up to Firefox 123, as recorded from Firefox 102)
    assert cf.akamai(frames) == ("1:65536;4:131072;5:16384|12517377|3:0:0:201,5:0:0:101,7:0:0:1,9:0:7:1,"
                                 "11:0:3:1,13:0:0:241|m,p,a,s")
    assert cf.headerPriority(frames) == "1:13:42"
    # no WINDOW_UPDATE ("00", as the paper writes it) and no PRIORITY ("0")
    assert cf.akamai(frames[:1] + frames[-1:]).endswith("|00|0|m,p,a,s")


def test_akamai_of_the_papers_nghttp2_example():
    # Shuster, "Passive Fingerprinting of HTTP/2 Clients" (Akamai, Black Hat EU 2017),
    # example 9: nghttp2 "3:100;4:65535|00|3:0:0:201,5:0:0:101,7:0:0:1,9:0:7:1,11:0:3:1"
    # (the paper's examples leave out the pseudo-header part)
    settings = _frame(4, 0, 0, (3).to_bytes(2, "big") + (100).to_bytes(4, "big")
                      + (4).to_bytes(2, "big") + (65535).to_bytes(4, "big"))
    priorities = [_frame(2, 0, stream, dep.to_bytes(4, "big") + bytes([weight - 1]))
                  for stream, dep, weight in ((3, 0, 201), (5, 0, 101), (7, 0, 1), (9, 7, 1), (11, 3, 1))]
    headers = _frame(1, 0x4, 13, b"\x82\x87\x84\x41\x01a")
    fingerprint = cf.akamai([settings, *priorities, headers])
    assert fingerprint == "3:100;4:65535|00|3:0:0:201,5:0:0:101,7:0:0:1,9:0:7:1,11:0:3:1|m,s,p,a"


@pytest.mark.parametrize("name,published", [
    ("chrome_160", "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"),
    ("firefox_102", "1:65536;4:131072;5:16384|12517377|3:0:0:201,5:0:0:101,7:0:0:1,9:0:7:1,11:0:3:1,13:0:0:241|m,p,a,s"),
    ("safari_ios_18_0", None),
    ("edge_159", None),
])
def test_akamai_agrees_with_the_recorder(name, published):
    # scripts/browser_hellos.py summarizes the recorded browsers' frames with the hpack decoder
    _native()
    srv = H2Server()
    try:
        with Session(client_identifier=name, verify=False, timeout=5) as s:
            s.get(f"https://127.0.0.1:{srv.port}/")
        frames = list(srv.frames)
    finally:
        srv.close()
    summary = summarize_h2(frames)
    assert (cf.akamai(frames), cf.headerPriority(frames)) == (summary["akamai"], summary["header_priority"])
    assert published in (None, cf.akamai(frames))


def test_ja4h_by_hand():
    headers = [(":method", "GET"), ("user-agent", "u"), ("accept", "*/*"), ("accept-language", "en-US,en;q=0.9"),
               ("referer", "https://example.com/"), ("cookie", "b=2; a=1")]
    assert cf.ja4h("GET", "20", headers) == "_".join(
        ["ge20cr03enus", _sha12("user-agent,accept,accept-language"), _sha12("a,b"), _sha12("a=1,b=2")])
    assert cf.ja4h("POST", "11", [("Host", "h"), ("Accept", "*/*")]) == f"po11nn020000_{_sha12('Host,Accept')}_{'0' * 12}_{'0' * 12}"
    # no header besides Cookie and Referer: the header part is zeros too (FoxIO's JA4H)
    assert cf.ja4h("GET", "11", [("Cookie", "a=1")]) == f"ge11cn000000_{'0' * 12}_{_sha12('a')}_{_sha12('a=1')}"
    assert cf._ja4hLanguage("") == "0000" and cf._ja4hLanguage("zh-Hant-TW") == "zhha"


# ---------------------------------------------------------------------------
# the run itself
# ---------------------------------------------------------------------------

def test_nothing_differs(results):
    # an exception in one layer becomes a "differs" cell carrying it, so this is also where
    # such an exception shows
    broken = {(name, layer): cell["detail"] for name, r in results.items()
              for layer, cell in r["cells"].items() if cell["state"] == "differs"}
    broken.update({(name, "fingerprints"): r["fingerprints"]["error"]
                   for name, r in results.items() if "error" in r["fingerprints"]})
    assert not broken


def test_recordings_from_another_platform_are_tagged(results):
    from tamamo.profiles import validate_os
    for name, r in results.items():
        for layer, cell in r["cells"].items():
            other = cell["platform"] and cell["platform"] != validate_os(None, name) \
                and cell["state"] not in ("not recorded", "n/a")
            assert ("os" in cell["tag"].split()) == bool(other), (name, layer)
            assert not other or f"recorded on {cf.PLATFORMS[cell['platform']]}" in cell["note"], (name, layer)


def test_an_error_in_one_layer_does_not_stop_the_run(monkeypatch):
    _native()
    run = cf.Run.__new__(cf.Run)  # no servers: only the failing layer is called

    def boom(name):
        raise KeyError("no such recording")
    for layer in ("tls", "http2", "headers", "http1"):
        monkeypatch.setattr(run, layer, boom, raising=False)
    monkeypatch.setattr(run, "quicHttp3", boom, raising=False)
    monkeypatch.setattr(run, "fingerprints", boom, raising=False)
    r = run.profile("chrome_160")
    assert {c["state"] for c in r["cells"].values()} == {"differs"}
    assert r["cells"]["tls"]["detail"].startswith("KeyError at ") and "no such recording" in r["cells"]["tls"]["detail"]
    assert "KeyError" in r["fingerprints"]["error"]


def test_a_proxy_in_the_environment_does_not_matter(results, monkeypatch):
    # an unreachable proxy for every scheme: the run still reaches its loopback servers,
    # and the environment is as it was afterwards
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "all_proxy"):
        monkeypatch.setenv(key, "http://127.0.0.1:9")
    monkeypatch.setenv("NO_PROXY", "nothing.invalid")
    names = ["chrome_160", "firefox_147", "safari_ios_18_0", "okhttp4_android_13"]
    assert cf.collect(names) == {name: results[name] for name in names}
    import os
    assert os.environ["HTTPS_PROXY"] == "http://127.0.0.1:9" and os.environ["NO_PROXY"] == "nothing.invalid"


def test_the_run_stops_its_servers():
    # every server thread is joined (and its event loop closed) when collect() returns
    import threading
    _native()
    before = {t.ident for t in threading.enumerate()}
    cf.collect(["chrome_160", "safari_ios_18_0"])
    deadline = time.monotonic() + 5  # a thread woken by its closed socket returns soon after
    while True:
        left = [t.name for t in threading.enumerate() if t.ident not in before and t.is_alive()]
        if not left or time.monotonic() > deadline:
            break
        time.sleep(0.05)
    assert not left
