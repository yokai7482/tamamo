"""TLS session resumption over QUIC (Session(tls_resumption=), HTTP/3): the resumed
ClientHello of Chrome 160 and Firefox 162, GETs sent as 0-RTT data, POSTs waiting for the
handshake, and a request whose 0-RTT data the server rejects. A local aioquic server
(scripts/h3_capture.py, CaptureServer(resume=True)) issues tickets that allow 0-RTT and
closes each connection after its page. Reference: captures of both browsers resuming over
QUIC against the same server (tamamo-notes/resumption-captures.md)."""
from __future__ import annotations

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

PSK, EARLY_DATA, QUIC_TP, ECH = 41, 42, 57, 65037


@pytest.fixture
def server():
    try:
        tamamo.Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")
    srv = h3_capture.CaptureServer(resume=True)
    yield srv
    srv.close()


def _requests(server, ident, methods=("GET", "GET"), between=None, **kw):
    """One request per connection (the server closes each after its page); the responses
    and what the server recorded of every connection."""
    url = f"https://localhost:{server.port}/"
    out = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with tamamo.Session(client_identifier=ident, verify=False, timeout=8, http_version="3", **kw) as s:
            for i, method in enumerate(methods):
                if i:
                    time.sleep(1.0)  # the server closes the connection 0.5 s after the page
                    if between:
                        between()
                r = s.request(method, url, data=b"x" * 8 if method == "POST" else None)
                assert r.status_code == 200 and r.used_protocol == "HTTP/3.0"
                out.append(r)
    for _ in range(100):  # the last frames may still be on their way
        conns = server.recorder.results()
        if sum(len(c["h3"]["requests"]) for c in conns) >= len(methods) and all(c["tls"] for c in conns):
            break
        time.sleep(0.05)
    return out, server.recorder.results()


def _ech_len(hello) -> int:
    return int(hello["extension_data"][str(ECH)][1:].split()[0])


def test_chrome_resumes_and_sends_get_as_0rtt(server):
    (r1, r2), conns = _requests(server, "chrome_160")
    first, second = conns
    assert PSK not in first["tls"]["extensions"] and EARLY_DATA not in first["tls"]["extensions"]
    assert not first["resumption"]["resumed"]
    exts = second["tls"]["extensions"]
    # the 12 extensions and early_data shuffled together, pre_shared_key last
    assert exts[-1] == PSK and EARLY_DATA in exts and len(exts) == len(first["tls"]["extensions"]) + 2
    assert second["resumption"]["resumed"] and second["resumption"]["early_data_accepted"]
    assert 0 in second["resumption"]["zero_rtt_streams"]  # the GET
    # BoringSSL's GREASE ECH payload does not depend on the ticket
    assert _ech_len(second["tls"]) in (186, 218, 250, 282)
    assert r1.connection_info["tls_resumed"] is False and r1.connection_info["tls_early_data"] is False
    assert r2.connection_info["tls_resumed"] is True and r2.connection_info["tls_early_data"] is True
    assert r2.connection_info["tls_version"] == "1.3" and r2.connection_info["alpn_negotiated"] == "h3"


def test_firefox_resumes_and_sends_get_as_0rtt(server):
    (_, r2), conns = _requests(server, "firefox_162")
    first, second = conns
    # Firefox shuffles all but quic_transport_parameters and ECH, also in a first hello
    assert first["tls"]["extensions"][-2:] == [QUIC_TP, ECH]
    exts = second["tls"]["extensions"]
    assert exts[-3:] == [QUIC_TP, ECH, PSK] and EARLY_DATA in exts[:-3]
    # NSS grows the GREASE ECH payload with the ticket: 282 -> 410 (Firefox 162, same server)
    assert _ech_len(first["tls"]) == 282 and _ech_len(second["tls"]) == 410
    assert second["resumption"]["resumed"] and second["resumption"]["early_data_accepted"]
    assert 0 in second["resumption"]["zero_rtt_streams"]
    assert r2.connection_info["tls_early_data"] is True


def test_firefox_first_hellos_keep_their_fixed_tail(server):
    _, conns = _requests(server, "firefox_162", methods=("GET",), tls_resumption=False)
    _, more = _requests(server, "firefox_162", methods=("GET",), tls_resumption=False)
    orders = [c["tls"]["extensions"] for c in more]
    assert all(o[-2:] == [QUIC_TP, ECH] for o in orders)


def test_post_waits_for_the_handshake(server):
    (_, r2), conns = _requests(server, "chrome_160", methods=("GET", "POST"))
    second = conns[1]
    assert second["resumption"]["resumed"] and second["resumption"]["early_data_accepted"]
    zero_rtt = second["resumption"]["zero_rtt_streams"]
    # the control stream goes out in 0-RTT, the POST after the handshake (Chrome 160)
    assert 0 not in zero_rtt and any(sid % 4 == 2 for sid in zero_rtt)
    assert r2.connection_info["tls_resumed"] is True


def test_rejected_0rtt_is_sent_again_on_the_same_connection(server):
    def reject():
        for ticket in server.tickets.values():
            ticket.max_early_data_size = None  # the server resumes, but without 0-RTT

    (_, r2), conns = _requests(server, "chrome_160", between=reject)
    assert r2.status_code == 200 and len(conns) == 2
    rejected = conns[1]
    assert EARLY_DATA in rejected["tls"]["extensions"] and rejected["resumption"]["zero_rtt_packets"]
    assert rejected["resumption"]["resumed"] and not rejected["resumption"]["early_data_accepted"]
    assert rejected["resumption"]["zero_rtt_streams"] == []  # dropped by the server
    # as Chrome resends its 0-RTT data: the same streams, after the handshake
    h3 = rejected["h3"]
    assert [r["stream"] for r in h3["requests"]] == [0]
    assert [u["type"] for u in h3["uni_streams"]][:1] == ["control"] and h3["uni_streams"][0]["stream"] == 2
    assert r2.connection_info["tls_resumed"] is True and r2.connection_info["tls_early_data"] is False


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_rejected_0rtt_firefox(server, method):
    def reject():
        for ticket in server.tickets.values():
            ticket.max_early_data_size = None

    (_, r2), conns = _requests(server, "firefox_162", methods=("GET", method), between=reject)
    assert len(conns) == 2 and not conns[1]["resumption"]["early_data_accepted"]
    # the eager QPACK streams and the control stream open again, in their order
    assert [u["type"] for u in conns[1]["h3"]["uni_streams"]] == [u["type"] for u in conns[0]["h3"]["uni_streams"]]
    assert [r["stream"] for r in conns[1]["h3"]["requests"]] == [0]


def test_no_resumption_over_quic_when_off(server):
    (_, r2), conns = _requests(server, "chrome_160", tls_resumption=False)
    for c in conns:
        assert PSK not in c["tls"]["extensions"] and EARLY_DATA not in c["tls"]["extensions"]
        assert not c["resumption"]["resumed"]
    assert r2.connection_info["tls_resumed"] is False


@pytest.mark.parametrize("ident", ["safari_ios_27_2", "firefox_133"])
def test_resumption_without_captured_0rtt(server, ident):
    """Apple's clients resume over QUIC without 0-RTT (not captured offering it); NSS before
    it shuffled QUIC extensions puts early_data after key_share, as over TCP."""
    (_, r2), conns = _requests(server, ident, tls_resumption=True)
    exts = conns[1]["tls"]["extensions"]
    assert exts[-1] == PSK and conns[1]["resumption"]["resumed"]
    if ident.startswith("safari"):
        assert EARLY_DATA not in exts and not conns[1]["resumption"]["early_data_accepted"]
        assert r2.connection_info["tls_early_data"] is False
    else:
        assert exts[exts.index(51) + 1] == EARLY_DATA and conns[1]["resumption"]["early_data_accepted"]
