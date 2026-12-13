"""TLS session resumption (Session(tls_resumption=)): which profiles resume by default, how
the resumed ClientHello looks and how tickets are kept, against a local OpenSSL server
(Python ssl) that issues TLS 1.3 tickets. Reference: captures of Chrome 160 and Firefox 162
resuming over TCP, and of Safari/CFNetwork never offering a session."""
from __future__ import annotations

import hashlib
import ssl

import pytest

import tamamo
from tamamo import Session, SessionConfigurationError
from tamamo.profiles import ALL_IDENTIFIERS, resumes_by_default

from test_wire import Sniffer, _grease, parse_hello

PSK, SESSION_TICKET, PADDING, ECH = 41, 35, 21, 65037


@pytest.fixture
def sniffer():
    try:
        Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")
    s = Sniffer()
    yield s
    s.close()


def _run(sniffer, ident=None, n=3, ports=None, after_first=None, **kw):
    """n requests, each on a new connection; (hellos, tls_resumed per request)."""
    if ident is not None:
        kw["client_identifier"] = ident
    start = len(sniffer.hellos)
    resumed = []
    with Session(verify=False, timeout=10, **kw) as s:
        for i in range(n):
            port = ports[i] if ports else sniffer.port
            r = s.get(f"https://localhost:{port}/close{i}")
            assert r.status_code == 200
            resumed.append(r.fingerprint["tls_resumed"])
            if i == 0 and after_first:
                after_first()
    return [parse_hello(h) for h in sniffer.hellos[start:]], resumed


def nss_ech_growth(psk: bytes, early_data: bool = False) -> int:
    """How much NSS grows the GREASE ECH payload for this pre_shared_key: its length with
    the header, without the binders, plus early_data, padded (Firefox 162 captures: TCP
    208-byte ticket +256, 32-byte ticket with early_data +96; QUIC 40-62-byte tickets with
    early_data +96, 63 and more +128)."""
    n = int.from_bytes(psk[0:2], "big")
    binders = psk[2 + n + 2:]
    size, i = len(psk) + 4, 0
    while i < len(binders):
        size -= 1 + binders[i]
        i += 1 + binders[i]
    size += 4 if early_data else 0
    return (size + 47) // 32 * 32


def test_nss_ech_growth_matches_captures():
    def psk(ticket, binder):
        ids = len(ticket).to_bytes(2, "big") + ticket + b"\0" * 4
        bs = bytes([binder]) + b"\0" * binder
        return len(ids).to_bytes(2, "big") + ids + len(bs).to_bytes(2, "big") + bs
    assert nss_ech_growth(psk(b"t" * 208, 32)) == 256
    assert nss_ech_growth(psk(b"t" * 32, 32), early_data=True) == 96
    for t, early, grow in [(40, True, 96), (48, True, 96), (62, True, 96), (63, True, 128), (63, False, 96),
                           (67, False, 128), (69, False, 128)]:
        assert nss_ech_growth(psk(b"t" * t, 48), early_data=early) == grow


def _identity(hello):
    psk = hello["exts"].get(PSK)
    if psk is None:
        return None
    n = int.from_bytes(psk[2:4], "big")
    return hashlib.sha256(psk[4:4 + n]).hexdigest()


RESUMING = ["chrome_160", "chrome_131", "edge_131", "brave_146", "opera_91", "firefox_162", "firefox_148",
            "okhttp4_android_13", "conscrypt_android_latest", "zalando_android_mobile"]
NOT_RESUMING = ["safari_ios_27_2", "safari_macos_27_2", "safari_ios_16_7", "cfnetwork_ios_27_2",
                "chrome_ios_27_2", "tor_145", "mms_ios", "zalando_ios_mobile", "okhttp4_android_8"]


def test_resumes_by_default_covers_every_profile():
    for ident in ALL_IDENTIFIERS:
        assert isinstance(resumes_by_default(ident), bool)
    assert all(resumes_by_default(i) for i in RESUMING)
    # cloudscraper is Python requests (urllib3) on OpenSSL, which never offers a session
    assert not any(resumes_by_default(i) for i in NOT_RESUMING + ["cloudscraper"])


@pytest.mark.parametrize("ident", RESUMING)
def test_browsers_and_android_resume(sniffer, ident):
    hellos, resumed = _run(sniffer, ident)
    assert resumed == [False, True, True]
    assert PSK not in hellos[0]["exts"]
    assert all(h["order"][-1] == PSK for h in hellos[1:])
    # a TLS 1.3 session is used once: every connection offers another ticket
    assert len({_identity(h) for h in hellos[1:]}) == 2


@pytest.mark.parametrize("ident", NOT_RESUMING)
def test_apple_tor_and_python_do_not_resume(sniffer, ident):
    hellos, resumed = _run(sniffer, ident)
    assert resumed == [False, False, False]
    assert not any(PSK in h["exts"] for h in hellos)


def test_chrome_resumed_hello(sniffer):
    # Chrome 160: 41 after the trailing GREASE, 35 still sent (empty), no padding
    hellos, _ = _run(sniffer, "chrome_160", n=2)
    first, again = hellos
    assert _grease(again["order"][-2]) and again["order"][-1] == PSK
    assert again["exts"][SESSION_TICKET] == b"" and PADDING not in again["exts"]
    assert sorted(t for t in again["order"] if not _grease(t)) == sorted(
        [t for t in first["order"] if not _grease(t)] + [PSK])
    assert again["ciphers"][1:] == first["ciphers"][1:] and again["groups"][1:] == first["groups"][1:]
    psk = again["exts"][PSK]
    n = int.from_bytes(psk[0:2], "big")
    binders = psk[2 + n:]
    # one identity, one binder: 32 or 48 bytes, by the hash of the session's cipher suite
    assert int.from_bytes(binders[:2], "big") == len(binders) - 2 == binders[2] + 1 and binders[2] in (32, 48)
    assert list(again["exts"][45]) == [1, 1]  # psk_dhe_ke


def test_firefox_resumed_hello(sniffer):
    # Firefox 162: 35 dropped, 41 last, the GREASE ECH payload grows by 41 without its
    # binders, padded like NSS pads the inner hello
    hellos, _ = _run(sniffer, "firefox_162", n=2)
    first, again = hellos
    assert again["order"] == [t for t in first["order"] if t != SESSION_TICKET] + [PSK]
    grow = nss_ech_growth(again["exts"][PSK])
    assert len(again["exts"][ECH]) == len(first["exts"][ECH]) + grow


def test_firefox_tls12_resumption_keeps_session_ticket(sniffer):
    sniffer.ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    hellos, resumed = _run(sniffer, "firefox_162", n=4)
    # a TLS 1.2 ticket is used once (Firefox): full and resumed handshakes alternate
    assert resumed == [False, True, False, True]
    assert hellos[1]["exts"][SESSION_TICKET] != b"" and PSK not in hellos[1]["exts"]
    assert hellos[1]["order"] == hellos[0]["order"]


def test_chrome_tls12_reuses_its_ticket(sniffer):
    sniffer.ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    hellos, resumed = _run(sniffer, "chrome_160", n=3)
    assert resumed == [False, True, True]
    assert hellos[1]["exts"][SESSION_TICKET] == hellos[2]["exts"][SESSION_TICKET] != b""


@pytest.mark.parametrize("ident", ["okhttp4_android_7", "okhttp4_android_9"])
def test_okhttp_old_android_resumes_tls12(sniffer, ident):
    sniffer.ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    hellos, resumed = _run(sniffer, ident, n=2)
    assert resumed == [False, True]
    # API 24 and 28 captures: the ticket and a 32-byte session ID, then padding
    first, again = hellos
    assert first["sid_len"] == 0 and again["sid_len"] == 32
    assert again["exts"][SESSION_TICKET] != b"" and again["order"] == first["order"] + [PADDING]


def test_okhttp_android_8_keeps_sending_an_empty_ticket(sniffer):
    # API 26 capture: session_ticket stays in the hello, empty, on every connection
    sniffer.ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    hellos, resumed = _run(sniffer, "okhttp4_android_8", n=2)
    assert resumed == [False, False]
    assert all(h["exts"][SESSION_TICKET] == b"" and h["sid_len"] == 0 for h in hellos)


@pytest.mark.parametrize("ident, used", [("chrome_160", 2), ("firefox_162", 2), ("okhttp4_android_13", 2)])
def test_tickets_are_single_use(sniffer, ident, used):
    # the server issues two tickets on the first connection and none afterwards
    def no_more_tickets():
        sniffer.ctx.num_tickets = 0
    hellos, resumed = _run(sniffer, ident, n=4, after_first=no_more_tickets)
    assert resumed == [False] + [True] * used + [False] * (3 - used)
    assert len({_identity(h) for h in hellos[1:1 + used]}) == used


def test_reused_ticket_without_single_use_policy(sniffer):
    # Safari never resumes; forced on, the session keeps crypto/tls's reuse
    def no_more_tickets():
        sniffer.ctx.num_tickets = 0
    hellos, resumed = _run(sniffer, "safari_ios_27_2", n=4, after_first=no_more_tickets, tls_resumption=True)
    assert resumed == [False, True, True, True]
    assert len({_identity(h) for h in hellos[1:]}) == 1


def test_tickets_are_kept_per_port(sniffer):
    other = Sniffer()
    try:
        ports = [sniffer.port, other.port, sniffer.port]
        start_a, start_b = len(sniffer.hellos), len(other.hellos)
        _, resumed = _run(sniffer, "chrome_160", n=3, ports=ports)
        assert resumed == [False, False, True]
        assert PSK not in parse_hello(other.hellos[start_b])["exts"]
        assert PSK in parse_hello(sniffer.hellos[start_a + 1])["exts"]
    finally:
        other.close()


def test_tls_resumption_off(sniffer):
    hellos, resumed = _run(sniffer, "chrome_160", tls_resumption=False)
    assert resumed == [False] * 3 and not any(PSK in h["exts"] for h in hellos)
    hellos, resumed = _run(sniffer, "firefox_162", disable_session_tickets=True)
    assert resumed == [False] * 3 and not any(PSK in h["exts"] for h in hellos)


def test_tls_resumption_on(sniffer):
    hellos, resumed = _run(sniffer, "cfnetwork_ios_27_2", tls_resumption=True)
    assert resumed == [False, True, True] and hellos[1]["order"][-1] == PSK


def test_a_failed_request_keeps_the_tickets(sniffer):
    # a request that fails, here to another server, leaves the session its tickets,
    # as in browsers: the next connection resumes. The session was rebuilt after such
    # a failure, and its next handshake was a full one
    with Session(verify=False, timeout=10, client_identifier="chrome_133") as s:
        assert s.get(f"https://localhost:{sniffer.port}/close0").fingerprint["tls_resumed"] is False
        with pytest.raises(tamamo.RequestError):
            s.get("https://localhost:1/")
        assert s.get(f"https://localhost:{sniffer.port}/close1").fingerprint["tls_resumed"] is True


def test_ja3_session_follows_tls_resumption(sniffer):
    ja3 = ("771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,"
           "0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17613,4588-29-23-24,0")
    _, resumed = _run(sniffer, ja3_string=ja3)
    assert resumed == [False] * 3  # no 41 in the JA3
    hellos, resumed = _run(sniffer, ja3_string=ja3, tls_resumption=True)
    assert resumed == [False, True, True] and hellos[1]["order"][-1] == PSK


def test_tls_resumption_options():
    with pytest.raises(SessionConfigurationError):
        Session(tls_resumption="yes")
    with pytest.raises(SessionConfigurationError):
        Session(tls_resumption=True, disable_session_tickets=True)
    with Session(client_identifier="safari_ios_27_2") as s:
        with pytest.raises(AttributeError):
            s.tls_resumption = True
    profile = Session(client_identifier="chrome_160", tls_resumption=False).export_profile(include_fingerprint=False)
    assert profile["transport"]["tls_resumption"] is False
    assert "tls_resumption" not in Session(client_identifier="chrome_160").export_profile()["transport"]
    with Session.from_profile(profile) as s:
        assert s._core.tls_resumption is False


def test_describe_reports_tls_resumption():
    assert tamamo.describe("chrome_160")["tls_resumption"] is True
    assert tamamo.describe("safari_ios_27_2")["tls_resumption"] is False
    assert tamamo.describe("safari_ios_27_2", tls_resumption=True)["tls_resumption"] is True
