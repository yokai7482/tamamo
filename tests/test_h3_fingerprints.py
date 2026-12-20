"""Every profile with HTTP/3 data (native/h3profiles.json, captured from the real
browsers by scripts/h3_browsers.py) sends that browser's QUIC and HTTP/3 handshake:
the QUIC ClientHello (JA4, extensions), transport parameters, connection ID lengths,
Initial packet size and layout, SETTINGS, control stream, priorities and QPACK
streams. A local aioquic server records what arrives (scripts/h3_capture.py)."""
from __future__ import annotations

import json
import re
import sys
import time
import warnings
from pathlib import Path

import pytest

pytest.importorskip("aioquic")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import h3_capture  # noqa: E402

import tamamo  # noqa: E402

DATA = json.loads((ROOT / "native" / "h3profiles.json").read_text(encoding="utf-8"))
PROFILES = sorted(DATA["profiles"])


@pytest.fixture(scope="module")
def server():
    try:
        tamamo.Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")
    srv = h3_capture.CaptureServer()
    yield srv
    srv.close()


def _capture(server, profile: str, decoder: bool = False, prepare=None, updates: int = 0, **options) -> dict:
    with server.recorder.lock:
        server.recorder.conns.clear()
        server.recorder.by_addr.clear()
    url = f"https://localhost:{server.port}/"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with tamamo.Session(client_identifier=profile, verify=False, timeout=8, http_version="3", **options) as s:
            if prepare:
                prepare(s)
            for path in ("", "favicon.ico"):  # a second request: QPACK decoder stream, PRIORITY_UPDATE
                r = s.get(url + path)
                assert r.used_protocol == "HTTP/3.0"
            # The last frames are still on their way; the connection stays open meanwhile
            # (closing it drops what is still queued). Like Chromium, the client opens the
            # QPACK decoder stream with its first acknowledgment, sent when a decoded
            # response refers to the dynamic table or after entries arrived on the encoder
            # stream. If the server's encoder stream came after both responses (under load),
            # nothing is due yet: one more request triggers the Insert Count Increment.
            # updates: the PRIORITY_UPDATE frames expected on the control stream, which a
            # lost packet can deliver after the request they announce
            def complete() -> bool:
                found = server.recorder.results()
                if not found or len(found[0]["h3"]["requests"]) < 2:
                    return False
                uni = found[0]["h3"]["uni_streams"]
                if decoder and not any(u["type"] == "qpack_decoder" for u in uni):
                    return False
                control = [f for u in uni if u["type"] == "control" for f in u["frames"]]
                return sum(f["type"] == "PRIORITY_UPDATE" for f in control) >= updates

            for extra in (False, True):
                if extra:
                    assert s.get(url + "robots.txt").used_protocol == "HTTP/3.0"
                deadline = time.monotonic() + 3
                while not complete() and time.monotonic() < deadline:
                    time.sleep(0.02)
                if complete():
                    break
            results = server.recorder.results()
    assert len(results) == 1, "one QUIC connection"
    return results[0]


def _tp_name(tid: int) -> str:
    return h3_capture.TP_NAMES.get(tid, f"0x{tid:x}")


@pytest.mark.parametrize("profile", PROFILES)
def test_profile_sends_the_captured_browser_handshake(server, profile):
    meta = DATA["profiles"][profile]
    entry = DATA["captures"][meta["capture"]]
    q, h3 = entry["quic"], entry["h3"]
    conn = _capture(server, profile, decoder=bool(h3["qpack"]), updates=2 if h3["priority_updates"] else 0)
    expected = h3_capture.parse_client_hello(bytes.fromhex(q["client_hello"]))
    got = conn["tls"]
    assert expected["ja4"] == q["ja4"]
    if meta.get("alps_codepoint"):
        # the profile sends the capture's ALPS under another codepoint, which changes the JA4
        old = str(next(e for e in expected["extensions"] if e in (17513, 17613)))
        new = str(meta["alps_codepoint"])
        expected["extensions"] = [int(new) if str(e) == old else e for e in expected["extensions"]]
        expected["extension_data"] = {new if k == old else k: v for k, v in expected["extension_data"].items()}
        expected["ja4"] = meta["ja4"]

    # QUIC ClientHello: same JA4, cipher suites, extensions and their contents
    assert got["ja4"] == expected["ja4"]
    for key in ("ciphers", "groups", "signature_algorithms", "versions", "alpn"):
        assert got[key] == expected[key], key
    assert sorted(map(str, got["extensions"])) == sorted(map(str, expected["extensions"]))
    if not q["shuffle_extensions"]:
        assert got["extensions"] == expected["extensions"]
    stable = lambda d: {k: v for k, v in d.items() if k != "65037"}  # noqa: E731  GREASE ECH is random
    assert stable(got["extension_data"]) == stable(expected["extension_data"])
    assert [g for g, _ in got["key_share"]] == [g for g, _ in expected["key_share"]]

    # transport parameters: the same set and values (the first connection to a
    # server announces no google_initial_rtt)
    tps = conn["transport_parameters"]
    want = [t for t in q["transport_parameters"] if t["kind"] != "initial_rtt"]
    assert sorted(t["name"] for t in tps) == sorted("grease" if t["kind"] == "grease" else _tp_name(t["id"]) for t in want)
    values = {t["name"]: t.get("value") for t in tps}
    for t in want:
        if t["kind"] == "varint":
            assert values[_tp_name(t["id"])] == t["value"], _tp_name(t["id"])
        elif t["kind"] == "bytes":
            assert (values[_tp_name(t["id"])] or "") == t["hex"], _tp_name(t["id"])
        elif t["kind"] == "version_information":
            v = values[_tp_name(t["id"])]
            words = [w[2:] for w in v] if isinstance(v, list) else [v[i:i + 8] for i in range(0, len(v), 8)]
            words = [w if int(w, 16) & 0x0F0F0F0F != 0x0A0A0A0A else "0a0a0a0a" for w in words]
            # QUIC v2 stays out: the client cannot switch to it mid-handshake (native negotiableVersions)
            expected = [w for w in (t["hex"][i:i + 8] for i in range(8, len(t["hex"]), 8)) if w != "6b3343cf"]
            assert words[0] + "".join(sorted(words[1:])) == t["hex"][:8] + "".join(sorted(expected))
            assert "6b3343cf" not in words

    if q.get("rotate_transport_parameters"):
        # the captured order, started at a random parameter (Network.framework); the
        # pinned parameters keep their place
        names = [_tp_name(t["id"]) for t in want]
        got_names = [t["name"] for t in tps]
        pinned = [i for i, t in enumerate(want) if t.get("pinned")]
        assert [got_names[i] for i in pinned] == [names[i] for i in pinned], got_names
        cycle = [n for i, n in enumerate(names) if i not in pinned]
        rest = [n for i, n in enumerate(got_names) if i not in pinned]
        assert any(rest == cycle[i:] + cycle[:i] for i in range(len(cycle))), got_names

    # packets: connection ID lengths, datagram size, first packet number
    quic = conn["quic"]
    assert quic["scid_len"] == q["scid_len"]
    if q["dcid_len"]:
        assert quic["dcid_len"] == q["dcid_len"]
    else:  # random
        assert 8 <= quic["dcid_len"] <= 20
    assert set(quic["initial_datagrams"]) == {q["initial_packet_size"]}
    packets = [p for p in quic["initial_packets"] if "CRYPTO" in " ".join(p["frames"])]
    if q["first_packet_number"] >= 0:
        assert packets[0]["pn"] == q["first_packet_number"]
    else:  # random, never 0
        assert 1 <= packets[0]["pn"] <= 1024
    # zero bytes after the Initial packet, or PADDING frames inside it
    assert (packets[0]["len"] < quic["initial_datagrams"][0]) == q["pad_with_zeros"]
    _check_first_flight(packets, q["chaos"], got["hs_len"] + 4)
    first = packets[:2] if len(packets) > 1 else packets
    if q.get("max_initial_crypto_data"):
        # one CRYPTO frame of at most that size per packet, the first one full
        n = q["max_initial_crypto_data"]
        sizes = [int(re.findall(r"\d+", f)[1]) for p in first for f in p["frames"] if f.startswith("CRYPTO")]
        assert sizes[0] == n and max(sizes) <= n, sizes
    if q.get("initial_padding_last"):
        assert all(p["frames"][0].startswith("CRYPTO") and p["frames"][-1].startswith("PADDING") for p in first)
        acks = [p for p in quic["initial_packets"] if p["frames"] == ["ACK"]]
        assert all(p["len"] == q["initial_packet_size"] for p in acks), "Initial ACKs go alone, padded"
    if q.get("initial_packet_number_len"):
        # one byte while the number fits (neqo: the bytes of pn+1; Firefox 162 sent 224 in one)
        n = q["initial_packet_number_len"]
        assert all(p["pn_len"] == (n if p["pn"] < 255 else 2) for p in first), first

    # HTTP/3: SETTINGS, control stream, priorities, QPACK streams, pseudo-headers
    control = next(u for u in conn["h3"]["uni_streams"] if u["type"] == "control")
    frames = control["frames"]
    settings = next(f["settings"] for f in frames if f["type"] == "SETTINGS")
    assert [["GREASE"] if s[0] == "GREASE" else [_setting_id(s[0]), s[1]] for s in settings] == h3["settings"]
    kinds = [f["type"] for f in frames]
    assert kinds[0] == "SETTINGS"
    assert (kinds[1:2] == ["GREASE"]) == h3["grease_frame"]
    if h3.get("max_push_id") is not None:
        # MAX_PUSH_ID right after SETTINGS (Apple before iOS 26)
        assert kinds[1] == "MAX_PUSH_ID" and frames[1]["value"] == h3["max_push_id"]
    else:
        assert "MAX_PUSH_ID" not in kinds
    updates = [f for f in frames if f["type"] == "PRIORITY_UPDATE"]
    if h3["priority_updates"]:
        # one PRIORITY_UPDATE per request: streams 0, 4 (and 8 after an extra request)
        assert len(updates) >= 2
        assert [(f["element"], f["value"]) for f in updates] == [(4 * i, h3["priority"]) for i in range(len(updates))]
    else:
        assert not updates
    req = conn["h3"]["requests"][0]["headers"]
    assert [k for k, _ in req if k.startswith(":")] == h3["pseudo_header_order"]
    if h3.get("header_orders"):
        # a hashed header order (Apple before iOS 17): the captured order that has them
        names = [k for k, _ in req if not k.startswith(":")]
        best = min((o for o in h3["header_orders"] if set(names) <= set(o)), key=len)
        assert names == [n for n in best if n in names], names
    elif h3.get("priority_after"):
        names = [k for k, _ in req]
        assert names[names.index("priority") - 1] == h3["priority_after"], names
    assert dict(req).get("priority") == (h3["priority"] if h3["priority_header"] else dict(req).get("priority"))
    if h3["qpack"]:
        ids = {u["type"]: u["stream"] for u in conn["h3"]["uni_streams"]}
        assert "qpack_decoder" in ids  # the server used its dynamic table: acknowledged
        if "qpack_encoder" in ids:
            assert (ids["qpack_decoder"] < ids["qpack_encoder"]) == h3["qpack"]["decoder_first"]


def _setting_id(name: str) -> int:
    ids = {v: k for k, v in h3_capture.H3_SETTING_NAMES.items()}
    return ids[name] if name in ids else int(name, 16)


def _check_first_flight(packets: list[dict], chaos: str, length: int) -> None:
    """The ClientHello arrives whole, once, in the browser's layout."""
    covered = []
    per_packet = []
    for p in packets:
        crypto = [tuple(map(int, re.findall(r"\d+", f))) for f in p["frames"] if f.startswith("CRYPTO")]
        per_packet.append(crypto)
        covered += crypto
        assert {f.split("(")[0] for f in p["frames"]} <= {"CRYPTO", "PING", "PADDING"}
        if sum(n for _, n in covered) >= length:
            break  # later packets are retransmissions (the local server is slow at times)
    covered.sort()
    end = 0
    for off, n in covered:
        assert off == end, "CRYPTO frames neither overlap nor leave gaps"
        end = off + n
    assert end == length
    if chaos == "off":
        assert all(len(c) == 1 for c in per_packet)
    elif chaos == "last_packet" and len(per_packet) > 1:
        assert per_packet[0] == [(0, per_packet[0][0][1])]  # the first packet is in order
    elif chaos == "sni_slice":
        first = per_packet[0]
        assert len(first) == 2 and first[1][0] == 0 and first[0][0] > 0  # after the SNI cut first
    elif chaos == "multi_packet" and len(per_packet) > 1:
        first = per_packet[0]
        assert any(off == 0 for off, _ in first) and any(off + n == length for off, n in first)


def test_chrome_124_on_android_has_no_kyber_share(server):
    # Chrome 124 on the Android 15 emulator: groups GREASE, X25519, P-256, P-384 and an
    # X25519 key share over QUIC
    desktop = h3_capture.parse_client_hello(bytes.fromhex(DATA["captures"]["chrome_124"]["quic"]["client_hello"]))
    got = _capture(server, "chrome_124", client_os="android")["tls"]
    real = lambda groups: [g for g in groups if not _grease(g)]  # noqa: E731
    assert 0x6399 in desktop["groups"]
    assert real(got["groups"]) == [g for g in real(desktop["groups"]) if g != 0x6399] == [29, 23, 24]
    assert real(g for g, _ in got["key_share"]) == [29]
    assert got["ja4"] == "q13d0311h3_55b375c5d22e_5a1f323ef56d"


def _grease(v: int) -> bool:
    return v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF


def test_an_explicit_header_order_keeps_its_priority_slot(server):
    # URLSession moves "priority" after "accept" over HTTP/3; an order the caller set
    # that names it keeps it where it is (here: URLSession's HTTP/2 slot)
    order = ["accept", "user-agent", "priority", "accept-language", "accept-encoding"]
    for options, before in (({}, "accept"), ({"header_order": order}, "user-agent")):
        req = _capture(server, "cfnetwork_ios_27_2", **options)["h3"]["requests"][0]["headers"]
        names = [k for k, _ in req]
        assert names[names.index("priority") - 1] == before, (options, names)


@pytest.mark.parametrize("profile, capture", [("safari_ios_16_7", "safari_ios_16.6"),
                                              ("safari_ios_17_0", "safari_ios_17.0")])
def test_safari_16_and_17_take_the_hashed_header_order_of_their_headers(server, profile, capture):
    # Safari 16.6 over HTTP/3 (iPhone 8, iOS 16.7.8) and Safari 17.0 (the iOS 17.0
    # Simulator): the order depends on the set of headers; a page load with a Referer
    # and a fetch() POST, as captured (17.0 sent a Cookie with each: the order without it)
    orders = DATA["captures"][capture]["h3"]["header_orders"]
    nav = next(o for o in orders if "content-type" not in o and "cache-control" not in o)
    post = next(o for o in orders if "content-type" in o)
    req = _capture(server, profile, headers={"Referer": "https://localhost/"})["h3"]["requests"][0]
    assert [k for k, _ in req["headers"] if not k.startswith(":")] == [n for n in nav if n != "cookie"]
    with server.recorder.lock:
        server.recorder.conns.clear()
        server.recorder.by_addr.clear()
    headers = {"Origin": "https://localhost", "Referer": "https://localhost/", "Accept": "*/*",
               "Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin"}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with tamamo.Session(client_identifier=profile, verify=False, timeout=8, http_version="3") as s:
            assert s.post(f"https://localhost:{server.port}/", json={"a": 1}, headers=headers).used_protocol == "HTTP/3.0"
            deadline = time.monotonic() + 3
            while not server.recorder.results() and time.monotonic() < deadline:
                time.sleep(0.02)
    req = server.recorder.results()[0]["h3"]["requests"][0]
    assert [k for k, _ in req["headers"] if not k.startswith(":")] == [n for n in post if n != "cookie"]


def test_safari_17_places_cookie_and_cache_control_over_http3_as_recorded(server):
    # the Simulator's page loads and reloads, each with a Cookie
    orders = DATA["captures"]["safari_ios_17.0"]["h3"]["header_orders"]
    for extra, want in (({}, next(o for o in orders if "content-type" not in o and "cache-control" not in o)),
                        ({"Cache-Control": "max-age=0"}, next(o for o in orders if "cache-control" in o))):
        req = _capture(server, "safari_ios_17_0", headers={"Referer": "https://localhost/", "Cookie": "a=1", **extra})
        req = req["h3"]["requests"][0]
        assert [k for k, _ in req["headers"] if not k.startswith(":")] == want, extra


@pytest.mark.parametrize("profile", ["chrome_144", "firefox_147"])
def test_quic_through_socks5_keeps_the_fingerprint(server, profile):
    """QUIC through a SOCKS5 relay (proxy= or udp_proxy=) sends the same handshake as a
    direct connection (the stock SOCKS5 dialer would give it a 4-byte source connection ID)."""
    from socks5udp import Socks5

    # random per connection: CID length and first packet number (neqo), the frames of the
    # first flight (Chromium's chaos protection places PINGs at random; checked in
    # test_profile_sends_the_captured_browser_handshake with tolerance)
    random = ("quic.dcid_len", "quic.first_packet_number", "quic.first_flight_frame_kinds")
    # wait for the QPACK decoder stream too: it opens after the first dynamic-table
    # section, which can land after the second response (flaky on CI otherwise)
    decoder = bool(DATA["captures"][DATA["profiles"][profile]["capture"]]["h3"]["qpack"])
    direct = h3_capture.fingerprint({"connections": [_capture(server, profile, decoder=decoder)]})
    socks = Socks5()
    try:
        for options in ({"proxy": socks.url}, {"udp_proxy": socks.url}):
            proxied = h3_capture.fingerprint({"connections": [_capture(server, profile, decoder=decoder, **options)]})
            assert {k: v for k, v in proxied.items() if k not in random} ==                    {k: v for k, v in direct.items() if k not in random}, options
        assert ("udp", "127.0.0.1", server.port) in socks.log
    finally:
        socks.close()


@pytest.mark.parametrize("profile", ["safari_ios_16_7", "safari_ios_17_0", "safari_ios_27_2"])
def test_safari_priority_follows_the_destination_over_http3(server, profile):
    # Safari 16.6 (iPhone 8), 17.0 (the iOS 17.0 Simulator) and 27.2 (iPhone 13 Pro)
    # over HTTP/3: u=1 for scripts, u=3 for fetch(), u=5 for images; Safari 16 and 17
    # send no priority header over HTTP/1.1 and HTTP/2 (test_safari_header_order.py)
    for dest, want in (("script", "u=1, i"), ("empty", "u=3, i"), ("image", "u=5, i")):
        reqs = _capture(server, profile, headers={"Sec-Fetch-Dest": dest})["h3"]["requests"]
        assert [dict(r["headers"]).get("priority") for r in reqs[:2]] == [want, want], (dest, reqs)


def test_a_priority_removed_from_the_session_is_not_sent_over_http3(server):
    # HTTP/3 does not add the fingerprint's priority back (test_safari_header_order.py)
    def remove(s):
        del s.headers["Priority"]

    for profile, options in (("safari_ios_27_2", {"prepare": remove}), ("safari_ios_27_2", {"headers": {"Priority": None}}),
                             ("safari_ios_17_0", {"headers": {"Priority": None}})):
        reqs = _capture(server, profile, **options)["h3"]["requests"]
        assert not any("priority" in dict(r["headers"]) for r in reqs), (profile, options)
