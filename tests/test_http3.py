"""HTTP/3 parameters on the wire (needs aioquic for the local HTTP/3 server).

Upstream defines the Chrome 146-152 / Brave 146 profiles without HTTP/3 parameters (only
SETTINGS_H3_DATAGRAM would go out); they send what real Chrome sends
(tests/fixtures/chrome_157_wire.json).
"""
from __future__ import annotations

import asyncio
import datetime
import json
import os
import socket
import tempfile
import threading
import time
import warnings
from pathlib import Path

import pytest

aioquic = pytest.importorskip("aioquic")
from aioquic.asyncio import serve  # noqa: E402
from aioquic.asyncio.protocol import QuicConnectionProtocol  # noqa: E402
from aioquic.buffer import Buffer  # noqa: E402
from aioquic.h3.connection import H3_ALPN, H3Connection  # noqa: E402
from aioquic.h3.events import HeadersReceived  # noqa: E402
from aioquic.quic.configuration import QuicConfiguration  # noqa: E402
from aioquic.quic.events import ProtocolNegotiated, StreamDataReceived  # noqa: E402

import tamamo  # noqa: E402
from tamamo import Session  # noqa: E402

from test_protocol import H2Server, native  # noqa: E402,F401
from test_wire import _PEM  # noqa: E402
from test_proxies import proxies, target  # noqa: E402,F401

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "chrome_157_wire.json"
_GREASE = lambda v: v >= 0x21 and (v - 0x21) % 0x1F == 0  # noqa: E731


class H3Server:
    """aioquic HTTP/3 server on 127.0.0.1 (UDP only: protocol racing has nothing on TCP)."""

    def __init__(self, port: int = 0):
        fd, self._pem = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w") as fh:
            fh.write(_PEM)
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.bind(("127.0.0.1", port))  # OSError here when the port is unusable
            self.port = probe.getsockname()[1]
        except OSError:
            os.unlink(self._pem)
            raise
        finally:
            probe.close()
        self.settings: list[list[int]] = []
        self.requests: list[list[tuple[str, str]]] = []
        self.delay = 0.0  # seconds before each response
        self.response_headers = [(b":status", b"200")]
        self.connections = 0
        self.uni: dict[int, bytes] = {}  # client unidirectional streams by ID
        self.reset = False  # reset every request stream (H3_INTERNAL_ERROR) instead
        self.fail = False  # close the connection with H3_GENERAL_PROTOCOL_ERROR on a request
        self.ask_cert = False  # ask new connections for a client certificate
        self.peers: list[str | None] = []  # the common name of the client certificate of each request
        # (paths starting with /reset are always reset)
        # Windows' default proactor loop stops reading a UDP socket after its first
        # ConnectionResetError (ICMP port unreachable from a client that closed its
        # socket): the server would go deaf. The selector loop keeps reading.
        self._loop = asyncio.SelectorEventLoop()
        ready = threading.Event()
        threading.Thread(target=self._run, args=(ready,), daemon=True).start()
        assert ready.wait(10)

    def _run(self, ready):
        asyncio.set_event_loop(self._loop)
        cfg = QuicConfiguration(alpn_protocols=H3_ALPN, is_client=False, max_datagram_frame_size=65536)
        cfg.load_cert_chain(self._pem, self._pem)
        server = self

        class Proto(QuicConnectionProtocol):
            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)
                self.h3, self.control = None, b""
                if server.ask_cert:  # aioquic has no option for it, only this test flag of its TLS context
                    quic, initialize = self._quic, self._quic._initialize

                    def ask(peer_cid):
                        initialize(peer_cid)
                        quic.tls._request_client_certificate = True

                    quic._initialize = ask

            def quic_event_received(self, event):
                if isinstance(event, ProtocolNegotiated):
                    self.h3 = H3Connection(self._quic)
                    server.connections += 1
                if isinstance(event, StreamDataReceived) and event.stream_id % 4 == 2:
                    server.uni[event.stream_id] = server.uni.get(event.stream_id, b"") + event.data
                if isinstance(event, StreamDataReceived) and event.stream_id % 4 == 2 and not server.settings:
                    # the control stream (type 0x00); QPACK streams may arrive first
                    data = server.uni[event.stream_id]
                    if data[:1] == b"\x00":
                        server._parse_control(data)
                if self.h3 is not None:
                    for ev in self.h3.handle_event(event):
                        if isinstance(ev, HeadersReceived):
                            server.requests.append([(k.decode(), v.decode()) for k, v in ev.headers])
                            peer = self._quic.tls._peer_certificate
                            server.peers.append(peer.subject.rfc4514_string().removeprefix("CN=") if peer else None)
                            if server.fail:
                                self._quic.close(error_code=0x101, reason_phrase="broken")
                                self.transmit()
                            elif server.reset or dict(ev.headers)[b":path"].startswith(b"/reset"):
                                self._quic.reset_stream(ev.stream_id, 0x102)
                                self.transmit()
                            else:
                                server._loop.call_later(server.delay, self.respond, ev.stream_id)

            def respond(self, stream_id):
                self.h3.send_headers(stream_id, list(server.response_headers))
                self.h3.send_data(stream_id, b"ok", end_stream=True)
                self.transmit()

        self._loop.run_until_complete(serve("127.0.0.1", self.port, configuration=cfg, create_protocol=Proto))
        ready.set()
        self._loop.run_forever()

    def _parse_control(self, data: bytes) -> None:
        try:
            buf = Buffer(data=data)
            if buf.pull_uint_var() != 0 or buf.pull_uint_var() != 4:  # control stream, SETTINGS first
                return
            length = buf.pull_uint_var()
            body = Buffer(data=buf.pull_bytes(length))
            while not body.eof():
                self.settings.append([body.pull_uint_var(), body.pull_uint_var()])
        except Exception:  # incomplete: wait for more data
            self.settings.clear()

    def close(self):
        self._loop.call_soon_threadsafe(self._loop.stop)
        os.unlink(self._pem)


@pytest.fixture()
def h3():
    try:
        Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")
    s = H3Server()
    yield s
    s.close()


def _get(h3, **options):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with Session(verify=False, timeout=8, http_version="3", **options) as s:
            r = s.get(f"https://localhost:{h3.port}/")
    assert r.status_code == 200 and r.used_protocol == "HTTP/3.0", r.used_protocol
    for _ in range(100):  # the control stream may arrive after the request stream
        if h3.settings:
            break
        time.sleep(0.01)
    return [["GREASE", "GREASE"] if _GREASE(k) else [k, v] for k, v in h3.settings], dict(h3.requests[0]), h3.requests[0]


@pytest.mark.parametrize("identifier", ["chrome_152", "chrome_146", "brave_146"])
def test_chromium_profiles_send_chrome_http3_settings(h3, identifier):
    real = json.loads(FIXTURE.read_text(encoding="utf-8"))["http3"]
    settings, headers, ordered = _get(h3, client_identifier=identifier)
    assert settings == real["settings"]
    assert headers.get("priority") == real["priority_header"] == "u=0, i"
    assert [k for k, _ in ordered if k.startswith(":")] == [k for k in real["header_order"] if k.startswith(":")]


def test_http3_sends_the_client_certificate(h3, tmp_path):
    # cert= over QUIC, direct and through a SOCKS5 proxy (UDP ASSOCIATE): aioquic does
    # not check the certificate, the server records its name
    from clientcerts import EC_CLIENT
    from socks5udp import Socks5
    path = tmp_path / "client.pem"
    path.write_text(EC_CLIENT)
    h3.ask_cert = True
    _get(h3, cert=str(path))
    _get(h3)
    socks = Socks5()
    try:
        _get(h3, cert=str(path), proxy=socks.url)
    finally:
        socks.close()
    assert h3.peers == ["tamamo-ec-client", None, "tamamo-ec-client"]
    assert [entry[0] for entry in socks.log] == ["udp_associate", "udp"]


def test_http3_sends_the_host_name_in_one_form(h3):
    # the :authority of HTTP/3 is the name that the connection uses, a host_override or a
    # Host header too
    wide = "\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with Session(verify=False, timeout=8, http_version="3") as s:
            assert s.get(f"https://{wide}:{h3.port}/").used_protocol == "HTTP/3.0"
            s.get(f"https://localhost:{h3.port}/", host_override="B\u00dcCHER.example")
            s.get(f"https://LocalHost:{h3.port}/", headers={"Host": "b\u00fccher.example"})
    assert [dict(r)[":authority"] for r in h3.requests] == [f"localhost:{h3.port}", "xn--bcher-kva.example",
                                                           "xn--bcher-kva.example"]


def test_http3_refuses_a_host_that_is_not_a_host(h3):
    # an error at once, with no request stream (before, a host_override such as "a/b"
    # waited for a response until the timeout); the connection still works
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with Session(verify=False, timeout=8, http_version="3") as s:
            assert s.get(f"https://localhost:{h3.port}/").used_protocol == "HTTP/3.0"
            for options in ({"headers": {"Host": "a b"}}, {"host_override": "a/b"}, {"host_override": "a@b"}):
                with pytest.raises(tamamo.InvalidRequestError, match="invalid"):
                    s.get(f"https://localhost:{h3.port}/", **options)
            assert s.get(f"https://localhost:{h3.port}/").used_protocol == "HTTP/3.0"
    assert len(h3.requests) == 2 and h3.connections == 1


def test_verify_ca_file_covers_quic(h3):
    # verify='ca.pem' reaches the QUIC handshake too (the server has no TCP side, so the race
    # can only be won by QUIC); without the CA the QUIC handshake fails and so does the request
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with Session(verify=h3._pem, timeout=8, http_version="3") as s:
            assert s.get(f"https://localhost:{h3.port}/").used_protocol == "HTTP/3.0"
        with Session(timeout=8, http_version="3") as s:
            with pytest.raises(tamamo.ConnectError):
                s.get(f"https://localhost:{h3.port}/")
        # a CA file without the server's CA: the handshake fails, no request reaches the server
        from test_proxies import _UNRELATED_CA
        unrelated = Path(h3._pem).with_suffix(".unrelated.pem")
        unrelated.write_text(_UNRELATED_CA)
        try:
            h3.requests.clear()
            with Session(verify=unrelated, timeout=8, http_version="3") as s:
                with pytest.raises(tamamo.ConnectError):
                    s.get(f"https://localhost:{h3.port}/")
            assert h3.requests == []
        finally:
            unrelated.unlink()


def test_custom_ja3_with_chrome_fill_sends_chrome_http3_settings(h3):
    ja3 = ("771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,"
           "0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17613-21,29-23-24,0")
    settings, _, _ = _get(h3, ja3_string=ja3)
    assert settings == json.loads(FIXTURE.read_text(encoding="utf-8"))["http3"]["settings"]


@pytest.mark.parametrize("fill", [True, False])
def test_custom_ja3_with_mlkem_uses_http3(h3, fill):
    # X25519MLKEM768 (4588) in the JA3, as in every current Chrome: such sessions must not
    # stay on TCP without a word (the QUIC hello does not take the JA3's curves)
    ja3 = ("771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,"
           "0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17613-65037,4588-29-23-24,0")
    settings, _, _ = _get(h3, ja3_string=ja3, fill_custom_with_chrome_defaults=fill)
    if fill:
        assert settings == json.loads(FIXTURE.read_text(encoding="utf-8"))["http3"]["settings"]


def test_none_removes_the_http3_priority_header(h3):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with Session(verify=False, timeout=8, http_version="3", client_identifier="chrome_152") as s:
            r = s.get(f"https://localhost:{h3.port}/", headers={"priority": None, "accept-encoding": None})
    assert r.used_protocol == "HTTP/3.0"
    assert not {"priority", "accept-encoding"} & set(dict(h3.requests[0]))


@pytest.mark.parametrize("identifier", ["safari_macos_27_2", "safari_ios_27_2", "cfnetwork_ios_27_2"])
def test_apple_profiles_send_one_priority_header(h3, identifier):
    # the default headers carry Priority, and HTTP/3 would add it from the capture: once
    _, _, ordered = _get(h3, client_identifier=identifier)
    assert [k for k, _ in ordered].count("priority") == 1


@pytest.mark.parametrize("identifier", ["chrome_144", "firefox_147"])
def test_responses_using_the_qpack_dynamic_table(h3, identifier):
    # The profiles announce the browsers' SETTINGS_QPACK_MAX_TABLE_CAPACITY, so a
    # server may refer to its dynamic table (aioquic does, so do Google's servers).
    # A static-only decoder would fail every such response ("expected Required Insert
    # Count to be zero"), and each failure would re-race on a new connection.
    h3.response_headers = [(b":status", b"200"), (b"content-type", b"text/plain"),
                           (b"x-served-by", b"h3-test"), (b"cache-control", b"private, max-age=0")]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with Session(client_identifier=identifier, verify=False, timeout=8, http_version="3") as s:
            for _ in range(4):
                r = s.get(f"https://localhost:{h3.port}/")
                assert r.status_code == 200 and r.used_protocol == "HTTP/3.0"
                assert r.headers["X-Served-By"] == ["h3-test"]
    assert h3.connections == 1
    # the decoder stream (type 0x03) acknowledged the field sections
    decoder = [data for data in h3.uni.values() if data[:1] == b"\x03"]
    assert decoder and len(decoder[0]) > 1


def _servers_on_one_port():
    """An HTTP/2 (TCP) and an HTTP/3 (UDP) server on the same port number. A port free
    for UDP may be taken or reserved for TCP (Windows excluded port ranges), so try a
    few TCP ports."""
    for _ in range(20):
        h2 = H2Server()
        try:
            return h2, H3Server(port=h2.port)
        except OSError:
            h2.close()
    pytest.skip("no port usable for both TCP and UDP")


def test_racing_sends_a_request_once(native):
    # protocol racing (http_version="3") must not send the request over HTTP/3 and, 300 ms
    # later, over HTTP/2 too: a POST would reach the server twice whenever HTTP/3 answers slowly
    h2, h3 = _servers_on_one_port()
    h3.delay = 0.8
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=8, http_version="3") as s:
                r = s.post(f"https://localhost:{h3.port}/order", data=b"once")
            time.sleep(0.5)  # a duplicate HTTP/2 attempt would start after 300 ms
        assert r.status_code == 200 and r.used_protocol == "HTTP/3.0"
        assert len(h3.requests) == 1 and h2.streams == 0 and h2.connections == 0
    finally:
        h2.close()
        h3.close()


def test_racing_falls_back_to_http2_once(native):
    # nothing on UDP: the HTTP/3 attempt fails and HTTP/2 carries the request alone
    h2 = H2Server()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=8, http_version="3") as s:
                r = s.post(f"https://127.0.0.1:{h2.port}/order", data=b"once")
        assert r.status_code == 200 and r.used_protocol == "HTTP/2.0" and h2.streams == 1
    finally:
        h2.close()


def test_broken_http3_falls_back_to_tcp(native):
    # HTTP/3 connected, then the server closed the connection with an HTTP/3 error: the
    # request fails, and every later race would be won by HTTP/3 and fail again.
    # Like Chrome: HTTP/3 is marked broken for the server, a GET goes again over TCP
    h2, h3 = _servers_on_one_port()
    try:
        h3.fail = True
        url = f"https://localhost:{h3.port}/"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=8, http_version="3") as s:
                r = s.get(url)
                assert r.status_code == 200 and r.used_protocol == "HTTP/2.0"
                assert len(h3.requests) == 1 and h2.streams == 1
                r = s.get(url)  # straight to TCP: no new QUIC connection
                assert r.used_protocol == "HTTP/2.0" and h3.connections == 1
            with Session(verify=False, timeout=8, http_version="3") as s:
                # a POST may have been processed: not sent again, but HTTP/3 is broken
                with pytest.raises(tamamo.RequestError):
                    s.post(url, data=b"once")
                assert s.post(url, data=b"twice").used_protocol == "HTTP/2.0"
        assert len(h3.requests) == 2 and h2.streams == 3
    finally:
        h2.close()
        h3.close()


def test_a_reset_request_goes_again_over_tcp_and_breaks_http3(native):
    # the server resets a request's HTTP/3 stream (H3_INTERNAL_ERROR): as Chrome
    # (ERR_QUIC_PROTOCOL_ERROR, retry_without_alt_svc_on_quic_errors) a GET goes again
    # over TCP alone, and once TCP has served it HTTP/3 is broken for the server, as
    # Chrome marks the alternative service broken: the next request goes over TCP too.
    # A POST fails, and its QUIC connection serves the next request, as Chrome keeps the
    # session. Before, the connection was dropped and a GET raced again over a new one
    h2, h3 = _servers_on_one_port()
    try:
        url = f"https://localhost:{h3.port}"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=8, http_version="3") as s:
                assert s.get(url + "/warm").used_protocol == "HTTP/3.0"
                with pytest.raises(tamamo.RequestError):
                    s.post(url + "/reset", data=b"once")
                r = s.get(url + "/again")
                assert (r.used_protocol, r.connection_info["connection_reused"]) == ("HTTP/3.0", True)
                r = s.get(url + "/reset")
                assert (r.status_code, r.used_protocol) == (200, "HTTP/2.0")
                assert s.get(url + "/next").used_protocol == "HTTP/2.0"
                # the TCP connection drops: the GET races again, over TCP alone
                respond = h2._respond

                def drop_once(sock, stream):
                    h2._respond = respond
                    raise ConnectionError

                h2._respond = drop_once
                assert s.get(url + "/lost").used_protocol == "HTTP/2.0"
            with Session(verify=False, timeout=8, http_version="3") as s:
                # HTTP/3 wins the race, and the server resets the POST: its QUIC
                # connection stays for the next request
                with pytest.raises(tamamo.RequestError):
                    s.post(url + "/reset", data=b"once")
                r = s.get(url + "/again")
                assert (r.used_protocol, r.connection_info["connection_reused"]) == ("HTTP/3.0", True)
            with Session(verify=False, timeout=8, http_version="3") as s:
                # HTTP/3 wins the race, and the server resets the GET
                r = s.get(url + "/reset")
                assert (r.status_code, r.used_protocol) == (200, "HTTP/2.0")
                assert s.get(url + "/next").used_protocol == "HTTP/2.0"
        paths = ["/warm", "/reset", "/again", "/reset", "/reset", "/again", "/reset"]
        assert [dict(q)[":path"] for q in h3.requests] == paths
        assert h3.connections == 3 and h2.streams == 6
    finally:
        h2.close()
        h3.close()


def test_a_reset_request_whose_tcp_retry_fails_keeps_http3(h3):
    # nothing on TCP: the GET that the server reset fails over TCP, with TCP's error, as
    # in Chrome, and HTTP/3 is not broken: the next request takes the QUIC connection
    url = f"https://127.0.0.1:{h3.port}"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with Session(verify=False, timeout=8, http_version="3") as s:
            assert s.get(url + "/warm").used_protocol == "HTTP/3.0"
            with pytest.raises(tamamo.ConnectError):
                s.get(url + "/reset")
            r = s.get(url + "/again")
            assert (r.used_protocol, r.connection_info["connection_reused"]) == ("HTTP/3.0", True)
    assert [dict(q)[":path"] for q in h3.requests] == ["/warm", "/reset", "/again"]
    assert h3.connections == 1


def test_a_failed_request_leaves_the_session_as_it_is(native):
    # a request that fails, here to another server, leaves the session its
    # connections and the servers where HTTP/3 is broken, as in browsers. The session
    # was rebuilt after such a failure: the next request opened a new connection,
    # and a POST went again over the broken HTTP/3 and failed
    h2, h3 = _servers_on_one_port()
    try:
        h3.fail = True
        url = f"https://localhost:{h3.port}/"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=8, http_version="3") as s:
                assert s.get(url).used_protocol == "HTTP/2.0"
                with pytest.raises(tamamo.RequestError):
                    s.get("https://localhost:1/")
                r = s.post(url, data=b"once")
                assert (r.used_protocol, r.connection_info["connection_reused"]) == ("HTTP/2.0", True)
        assert (len(h3.requests), h3.connections, h2.connections, h2.streams) == (1, 1, 1, 2)
    finally:
        h2.close()
        h3.close()


def test_closed_http3_sessions_release_their_sockets(h3):
    # a closed HTTP/3 session leaves no UDP socket, QUIC connection or goroutine behind
    # (the racing transport that won is closed with the session too)
    before = tamamo._debugStats()["goroutines"]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for _ in range(3):
            with Session(verify=False, timeout=8, http_version="3") as s:
                assert s.get(f"https://localhost:{h3.port}/").used_protocol == "HTTP/3.0"
    deadline = time.monotonic() + 3
    while tamamo._debugStats()["goroutines"] > before + 1 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert tamamo._debugStats()["goroutines"] <= before + 1


@pytest.fixture()
def bad(native):
    """An HTTP/3 server resetting every request: a failure that removes the session."""
    s = H3Server()
    s.reset = True
    yield s
    s.close()


def test_failed_request_leaves_other_requests_alone(h3):
    # a failed request removes its session: that must not close the session's HTTP/3
    # connections under the requests still running on them (the GET below would be cut
    # off, re-raced and reach the server twice)
    before = tamamo._debugStats()["goroutines"]
    out = {}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with Session(verify=False, timeout=10, http_version="3") as s:
            assert s.get(f"https://localhost:{h3.port}/warm").used_protocol == "HTTP/3.0"
            h3.delay = 1.5

            def slow():
                r = s.get(f"https://localhost:{h3.port}/slow")
                out["slow"] = (r.status_code, r.content)

            t = threading.Thread(target=slow)
            t.start()
            time.sleep(0.3)
            with pytest.raises(tamamo.RequestError):
                s.post(f"https://localhost:{h3.port}/reset", data=b"x")
            t.join(10)
    assert out["slow"] == (200, b"ok")
    assert [dict(r)[":path"] for r in h3.requests] == ["/warm", "/slow", "/reset"]
    deadline = time.monotonic() + 3
    while tamamo._debugStats()["goroutines"] > before + 1 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert tamamo._debugStats()["goroutines"] <= before + 1


def test_redirect_survives_a_failed_sibling_request(bad):
    # the session of a failed request is closed once its other requests are done,
    # counted per request rather than per hop, so a redirect being followed keeps its
    # session between the hops (no "http3: transport is closed")
    class Redirecting(H2Server):
        def _respond(self, s, stream):
            if self.conn.request == 2:
                time.sleep(1.0)
                # :status 302, location: /final (HPACK literals, static name indexes 8 and 46)
                s.sendall(self._frame(1, 5, stream, b"\x08\x03302\x0f\x1f\x06/final"))
            else:
                super()._respond(s, stream)

    srv = Redirecting()
    out = {}
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=10, http_version="3") as s:
                assert s.get(f"https://localhost:{srv.port}/warm").used_protocol == "HTTP/2.0"

                def follow():
                    try:
                        r = s.get(f"https://localhost:{srv.port}/r")
                        out["r"] = (r.status_code, [h.status_code for h in r.history], r.content)
                    except Exception as exc:  # noqa: BLE001 - reported by the assert below
                        out["r"] = exc

                t = threading.Thread(target=follow)
                t.start()
                time.sleep(0.3)
                with pytest.raises(tamamo.RequestError):
                    s.post(f"https://localhost:{bad.port}/bad", data=b"x")
                t.join(10)
        assert out["r"] == (200, [302], b"ok")
    finally:
        srv.close()


def test_http3_read_timeout(h3):
    # stage timers apply to HTTP/3: read=0.5 does not wait for the whole response (2 s)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with Session(verify=False, http_version="3",
                     timeout=tamamo.TimeoutConfig(total=10, read=0.5)) as s:
            url = f"https://localhost:{h3.port}/"
            assert s.get(url).used_protocol == "HTTP/3.0"
            h3.delay = 2
            t0 = time.monotonic()
            with pytest.raises(tamamo.ReadTimeout) as err:
                s.get(url)
    assert err.value.stage == "read" and time.monotonic() - t0 < 1.5


def test_http3_connect_timeout(native):
    # nothing answers on UDP and nothing listens on TCP: ConnectError after connect=0.5,
    # not after QUIC's 5 s handshake timeout
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, http_version="3",
                         timeout=tamamo.TimeoutConfig(total=10, connect=0.5)) as s:
                t0 = time.monotonic()
                with pytest.raises(tamamo.ConnectTimeout) as err:
                    s.get(f"https://localhost:{udp.getsockname()[1]}/")
        assert err.value.stage == "connect" and time.monotonic() - t0 < 1.5
    finally:
        udp.close()


def test_racing_recovers_when_http3_goes_silent(native):
    # a timeout on the remembered protocol forgets it and the next request races again
    # (keeping it, with HTTP/3 packets dropped every request would time out until QUIC's idle timeout)
    h2, h3 = _servers_on_one_port()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=1, http_version="3") as s:
                url = f"https://localhost:{h3.port}/"
                assert s.get(url).used_protocol == "HTTP/3.0"
                h3.close()  # the UDP socket stays open, nothing answers: a black hole
                with pytest.raises(tamamo.Timeout):
                    s.get(url)
                t0 = time.monotonic()
                r = s.get(url)
        assert r.used_protocol == "HTTP/2.0" and time.monotonic() - t0 < 0.9
    finally:
        h2.close()


def test_concurrent_requests_with_failures_each_sent_once(bad):
    # failing requests remove the session while others run on it, new requests
    # rebuild it concurrently: every request still goes out exactly once and
    # nothing is left behind (overwriting concurrently built sessions would leak
    # their connections and send racing requests twice)
    h2, h3 = _servers_on_one_port()
    h3.delay = 0.05
    before = tamamo._debugStats()["goroutines"]
    ok, errors = [], []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=10, http_version="3") as s:

                def send(i):
                    try:
                        r = s.post(f"https://localhost:{h3.port}/g{i}", data=b"x", stream=i % 3 == 0)
                        ok.append((r.status_code, r.content))
                        r.close()
                    except Exception as exc:  # noqa: BLE001 - reported by the assert below
                        errors.append(exc)

                def fail():
                    with pytest.raises(tamamo.RequestError):
                        s.post(f"https://localhost:{bad.port}/bad", data=b"x")

                threads = []
                for i in range(80):
                    threads.append(threading.Thread(target=send, args=(i,)))
                    if i % 4 == 0:
                        threads.append(threading.Thread(target=fail))
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(20)
        assert errors == [] and ok == [(200, b"ok")] * 80
        sent = len([r for r in h3.requests if dict(r)[":path"].startswith("/g")])
        assert sent + h2.streams == 80
        deadline = time.monotonic() + 3
        while tamamo._debugStats()["goroutines"] > before + 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert tamamo._debugStats()["goroutines"] <= before + 1
    finally:
        h2.close()
        h3.close()


def test_invalid_header_rejected_before_sending(h3):
    # an invalid header value fails before the transport: a failure there would cost the
    # session its connections and the protocol cache, and race a GET out again
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with Session(verify=False, timeout=5, http_version="3") as s:
            url = f"https://localhost:{h3.port}/"
            first = s.get(url)
            for headers in ({"X-Bad": "a\x01b"}, {"X-Bad": "a\r\nInjected: 1"}, {"Bad Name": "v"}):
                with pytest.raises(tamamo.InvalidRequestError):
                    s.get(url, headers=headers)
            second = s.get(url, headers={"X-Ok": "tab\tand caf\u00e9"})
    assert len(h3.requests) == 2
    assert second.used_protocol == "HTTP/3.0" and second.connection_info["connection_reused"]
    assert first.connection_info["local_address"] == second.connection_info["local_address"]


def test_http2_timeout_keeps_the_connection(native):
    # racing mode with HTTP/2 remembered: a slow response (timeout) is not a broken
    # protocol — the next request reuses the connection instead of racing again
    class Slow(H2Server):
        def _respond(self, s, stream):
            if self.conn.request == 2:
                time.sleep(1.5)
            super()._respond(s, stream)

    srv = Slow()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=5, http_version="3") as s:
                url = f"https://localhost:{srv.port}/"
                assert s.get(url).used_protocol == "HTTP/2.0"
                with pytest.raises(tamamo.Timeout):
                    s.get(url, timeout=0.5)
                r = s.get(url)
        assert r.used_protocol == "HTTP/2.0" and r.connection_info["connection_reused"]
        assert srv.connections == 1
    finally:
        srv.close()


@pytest.mark.parametrize("headers", [{"Connection": "Upgrade", "Upgrade": "websocket"},
                                     {"Transfer-Encoding": "gzip"}])
def test_header_http2_refuses_keeps_the_connection(native, headers):
    # valid tokens HTTP/2 cannot carry: refused before sending, which must not cost the
    # remembered protocol its connection, re-race the GET or drop the session
    srv = H2Server()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=5, http_version="3") as s:
                url = f"https://localhost:{srv.port}/"
                assert s.get(url).used_protocol == "HTTP/2.0"
                with pytest.raises(tamamo.InvalidRequestError):
                    s.get(url, headers=headers)
                r = s.get(url)
        assert r.used_protocol == "HTTP/2.0" and r.connection_info["connection_reused"]
        assert srv.connections == 1 and srv.streams == 2
    finally:
        srv.close()


def test_a_refused_stream_keeps_the_connection(native):
    # a server that refuses the streams of a request (REFUSED_STREAM) after its
    # resends refuses that request only: the remembered protocol keeps its
    # connection for the next request, as Chrome keeps the session
    import struct

    class Refusing(H2Server):
        def _respond(self, s, stream: int) -> None:
            if 2 <= self.conn.request <= 4:
                s.sendall(self._frame(3, 0, stream, struct.pack(">I", 0x7)))
            else:
                super()._respond(s, stream)

    srv = Refusing()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=5, http_version="3") as s:
                url = f"https://localhost:{srv.port}/"
                assert s.get(url).used_protocol == "HTTP/2.0"
                with pytest.raises(tamamo.ConnectError, match="REFUSED_STREAM"):
                    s.get(url)
                r = s.get(url)
        assert r.used_protocol == "HTTP/2.0" and r.connection_info["connection_reused"]
        assert srv.connections == 1 and srv.streams == 5
    finally:
        srv.close()


@pytest.mark.parametrize("code, identifier, resent", [
    (0x0, "chrome_160", True), (0xB, "chrome_160", False), (0xB, "firefox_147", True),
    (0x0, "chrome_160", None)])
def test_a_goaway_refusal_goes_again_through_a_race(native, code, identifier, resent):
    # a request that the server's GOAWAY refused goes again through a race, as Chrome
    # resends it through the job controller and Firefox through its connection
    # manager: HTTP/3, which has come up meanwhile, wins. Before, it went again over
    # HTTP/2 alone. Chrome does not resend it after a GOAWAY with an error
    # (ENHANCE_YOUR_CALM): it raises ConnectError, and its connection is gone, so the
    # next request races again. With nothing on UDP (resent None), each race goes
    # over TCP, and the 2 resends that Chrome allows count across the races
    import struct

    refusals = 3

    class Draining(H2Server):
        def _respond(self, s, stream: int) -> None:
            if 2 <= self.conn.request <= 1 + refusals:
                s.sendall(self._frame(7, 0, 0, struct.pack(">II", max(stream - 2, 0), code)))
                time.sleep(0.3)
                raise ConnectionError
            super()._respond(s, stream)

    for _ in range(20):
        srv = Draining()
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            udp.bind(("127.0.0.1", srv.port))
            break
        except OSError:
            srv.close()
        finally:
            udp.close()
    else:
        pytest.skip("no port usable for both TCP and UDP")
    h3 = None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=5, http_version="3", client_identifier=identifier) as s:
                url = f"https://localhost:{srv.port}/"
                assert s.get(url).used_protocol == "HTTP/2.0"  # nothing on UDP yet
                if resent is None:
                    with pytest.raises(tamamo.ConnectError, match="GOAWAY"):
                        s.post(url, data=b"x")
                    assert s.get(url).used_protocol == "HTTP/2.0"
                    assert srv.streams == 1 + refusals + 1
                    return
                try:
                    h3 = H3Server(port=srv.port)
                except OSError:  # taken since the probe
                    pytest.skip("the UDP port is no longer free")
                if resent:
                    r = s.post(url, data=b"x")
                    assert (r.status_code, r.used_protocol) == (200, "HTTP/3.0")
                else:
                    with pytest.raises(tamamo.ConnectError, match="GOAWAY") as info:
                        s.post(url, data=b"x")
                    assert info.value.stage == "connect"
                assert s.get(url).used_protocol == "HTTP/3.0"
        # the POST went out once over HTTP/2, then over HTTP/3 if resent; then the GET
        assert srv.streams == 2
        assert [dict(q)[":method"] for q in h3.requests] == ["POST", "GET"] if resent else ["GET"]
    finally:
        srv.close()
        if h3 is not None:
            h3.close()


# --- adversarial servers (raw HTTP/3) -------------------------------------------------

def _raw_get(respond, on_conn=None, **options):
    from h3raw import RawH3Server
    srv = RawH3Server(respond, on_conn)
    t0 = time.monotonic()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, http_version="3", **options) as s:
                try:
                    return s.get(f"https://127.0.0.1:{srv.port}/"), time.monotonic() - t0, srv
                except tamamo.RequestError as exc:
                    return exc, time.monotonic() - t0, srv
    finally:
        srv.close()


@pytest.mark.parametrize("identifier", ["chrome_144", "firefox_147"])
def test_http3_response_header_limit_is_enforced(native, identifier):
    # the fingerprinted profiles keep the limit: without it a HEADERS frame claiming 2^40
    # bytes would make the client allocate them (out of memory, the process dies), a 60 KB
    # dynamic table entry referenced 2000 times would become 120 MB of headers
    from h3raw import STATUS_200, frame, qint, qstr, varint

    def huge(proto, sid):
        proto._quic.send_stream_data(sid, varint(1) + varint(1 << 40), end_stream=False)

    result, _, _ = _raw_get(huge, client_identifier=identifier, timeout=10)
    assert isinstance(result, tamamo.RequestError) and "too large" in str(result)

    def on_conn(proto):
        proto._quic.send_stream_data(proto.enc, qint(5, 0x20, 65536) + qstr(5, 0x40, b"x-amp") + qstr(7, 0x00, b"a" * 60000))

    def amplify(proto, sid):
        block = qint(8, 0, 2) + qint(7, 0, 0) + STATUS_200 + bytes([0x80]) * 2000  # RIC 1, 2000 refs
        proto._quic.send_stream_data(sid, frame(1, block) + frame(0, b"ok"), end_stream=True)

    result, _, _ = _raw_get(amplify, on_conn, client_identifier=identifier, timeout=10)
    assert isinstance(result, tamamo.RequestError) and "too large" in str(result)


def test_http3_blocked_trailers_respect_the_timeout(native):
    # trailers referring to a dynamic table entry that never comes must not wait for it
    # past every timeout (the connection kept alive by the server)
    from h3raw import STATUS_200, frame, qint

    def on_conn(proto):
        proto._quic.send_stream_data(proto.enc, qint(5, 0x20, 4096))  # capacity, no inserts

    def respond(proto, sid):
        trailers = qint(8, 0, 2) + qint(7, 0, 0) + bytes([0x80])  # RIC 1: blocked forever
        proto._quic.send_stream_data(sid, frame(1, b"\x00\x00" + STATUS_200) + frame(0, b"ok") + frame(1, trailers))

    result, elapsed, _ = _raw_get(respond, on_conn, client_identifier="chrome_144", timeout=2)
    assert isinstance(result, tamamo.Timeout) and elapsed < 4


def test_server_forgetting_a_connection_does_not_break_http3(native):
    # the server lost the pooled QUIC connection: the next request would run into QUIC's idle
    # timeout and mark HTTP/3 broken for the server (5 minutes of TCP and up to 2 days);
    # like Chrome, a new QUIC connection is the cure
    from h3raw import STATUS_200, RawH3Server, frame

    def respond(proto, sid):
        proto._quic.send_stream_data(sid, frame(1, b"\x00\x00" + STATUS_200) + frame(0, b"ok"), end_stream=True)

    srv = RawH3Server(respond, idle_timeout=2)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=15, http_version="3") as s:
                url = f"https://127.0.0.1:{srv.port}/"
                assert s.get(url).used_protocol == "HTTP/3.0"
                srv.forget_connections()
                time.sleep(0.5)
                assert s.get(url).used_protocol == "HTTP/3.0"  # after the idle timeout, a new connection
                assert s.get(url).used_protocol == "HTTP/3.0" and srv.connections == 2
    finally:
        srv.close()


def test_short_server_idle_timeout_is_honoured(native):
    # the server's max_idle_timeout is not raised to at least 5 s: after the server has
    # dropped an idle connection, the next request would wait up to 5 s on it
    from h3raw import RawH3Server, STATUS_200, frame

    def respond(proto, sid):
        proto._quic.send_stream_data(sid, frame(1, bytes(2) + STATUS_200) + frame(0, b"ok"), end_stream=True)

    srv = RawH3Server(respond, idle_timeout=1)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=15, http_version="3") as s:
                url = f"https://127.0.0.1:{srv.port}/"
                assert s.get(url).used_protocol == "HTTP/3.0"
                time.sleep(1.6)
                t0 = time.monotonic()
                assert s.get(url).used_protocol == "HTTP/3.0"
                assert time.monotonic() - t0 < 1.5 and srv.connections == 2
    finally:
        srv.close()


def test_peer_withholding_stream_credit_does_not_hold_requests(native):
    # the server grants our unidirectional streams 40 bytes and never more, and every
    # response refers to the dynamic table (a Section Acknowledgment each): the
    # acknowledgments and Chrome's PRIORITY_UPDATEs must not be written on the request
    # path, where they would block it past every timeout once the credit ran out
    from h3raw import STATUS_200, RawH3Server, frame, qint, qstr

    def on_init(proto):
        quic = proto._quic
        quic._local_max_stream_data_uni = 40
        limits = quic._write_stream_limits
        quic._write_stream_limits = lambda builder, space, stream: (
            None if stream.stream_id % 4 == 2 else limits(builder=builder, space=space, stream=stream))

    def on_conn(proto):
        proto._quic.send_stream_data(proto.enc, qint(5, 0x20, 4096) + qstr(5, 0x40, b"x-a") + qstr(7, 0, b"1"))

    def respond(proto, sid):
        block = qint(8, 0, 2) + qint(7, 0, 0) + STATUS_200 + bytes([0x80])  # RIC 1: the dynamic entry
        proto._quic.send_stream_data(sid, frame(1, block) + frame(0, b"ok"), end_stream=True)

    srv = RawH3Server(respond, on_conn, on_init=on_init)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for identifier in ("chrome_144", "firefox_147"):
                with Session(client_identifier=identifier, verify=False, http_version="3", timeout=3) as s:
                    t0 = time.monotonic()
                    for i in range(250):
                        r = s.get(f"https://127.0.0.1:{srv.port}/{i}")
                        assert r.used_protocol == "HTTP/3.0" and r.headers["X-A"] == ["1"]
                    assert time.monotonic() - t0 < 20
    finally:
        srv.close()


def test_an_upload_the_server_takes_no_more_of_ends_at_the_timeout(native):
    # the server grants a request stream 64 KB and never more (HTTP/2's and HTTP/1.1's
    # server that stops reading: tests/test_protocol.py): the body's write blocks for
    # good, and the request ends at its timeout all the same
    from h3raw import RawH3Server

    def on_init(proto):
        quic = proto._quic
        quic._local_max_stream_data_bidi_remote = 65536
        quic._write_stream_limits = lambda builder, space, stream: None
        quic._write_connection_limits = lambda builder, space: None

    streams = []
    srv = RawH3Server(lambda proto, sid: streams.append(sid), on_init=on_init)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, http_version="3", timeout=1.5) as s:
                t0 = time.monotonic()
                with pytest.raises(tamamo.Timeout):
                    s.post(f"https://127.0.0.1:{srv.port}/", data=b"x" * (8 << 20))
                assert time.monotonic() - t0 < 3
        assert streams == [0]
    finally:
        srv.close()


@pytest.mark.parametrize("close", ["quic_no_error", "quic_application_error", "app_zero", "app_reserved", "h3_no_error"])
def test_graceful_close_does_not_break_http3(native, close):
    # a server closing the connection without an error (QUIC NO_ERROR, application code
    # 0, a reserved or unknown code - RFC 9114 8.1 equates those with H3_NO_ERROR)
    # must not mark HTTP/3 broken (the session would go over TCP for 5 minutes and more)
    from h3raw import STATUS_200, RawH3Server, frame
    count = [0]

    def respond(proto, sid):
        count[0] += 1
        if count[0] == 2:
            quic = proto._quic
            if close == "quic_no_error":
                quic.close(error_code=0x0, frame_type=0, reason_phrase="bye")
            elif close == "quic_application_error":
                # an application close during the handshake travels as a transport
                # APPLICATION_ERROR (RFC 9000 10.2.3): its code is unknown
                quic.close(error_code=0xC, frame_type=0, reason_phrase="bye")
            else:
                quic.close(error_code={"app_zero": 0x0, "app_reserved": 0x21, "h3_no_error": 0x100}[close], reason_phrase="bye")
            return
        proto._quic.send_stream_data(sid, frame(1, bytes(2) + STATUS_200) + frame(0, b"ok"), end_stream=True)

    for _ in range(20):
        h2 = H2Server()
        try:
            srv = RawH3Server(respond, port=h2.port)
            break
        except OSError:
            h2.close()
    else:
        pytest.skip("no TCP+UDP port pair")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=10, http_version="3") as s:
                protocols = [s.get(f"https://localhost:{srv.port}/{i}").used_protocol for i in range(4)]
        assert protocols == ["HTTP/3.0"] * 4 and h2.streams == 0, protocols
    finally:
        h2.close()
        srv.close()


@pytest.mark.parametrize("close", ["alert", "alert_and_reason", "loaded", "reason"])
def test_a_close_after_the_request_is_told_by_its_code(native, close):
    # a server that closes the connection once the request has gone out. With a TLS
    # alert (CRYPTO_ERROR 0x100 + the alert) that refuses, as TLS 1.3 refuses a client
    # certificate after the handshake: TLSError of that stage, not retried (the same
    # refusal again). With one that refuses nothing (internal_error of a loaded
    # server): the connection broke, ConnectionClosed. Its reason phrase is the
    # server's words: "connection reset" makes it no ConnectionClosed. A POST, which
    # does not fall back to TCP and is not sent again
    from h3raw import RawH3Server

    code, reason = {"alert": (0x174, ""), "alert_and_reason": (0x174, "tls: certificate required"),
                    "loaded": (0x150, ""),
                    "reason": (0x10C, "connection reset")}[close]  # 0x10C: H3_REQUEST_CANCELLED
    requests = []

    def respond(proto, sid):
        requests.append(sid)
        if close == "reason":
            proto._quic.close(error_code=code, reason_phrase=reason)
        else:
            proto._quic.close(error_code=code, frame_type=6, reason_phrase=reason)

    srv = RawH3Server(respond)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=10, http_version="3", retries=tamamo.Retry(total=2, backoff=0)) as s:
                with pytest.raises(tamamo.RequestError) as info:
                    s.post(f"https://127.0.0.1:{srv.port}/", data=b"pay=1")
    finally:
        srv.close()
    error = info.value
    assert error.attempts == 1 and len(requests) == 1
    if close == "reason":
        assert type(error) is tamamo.RequestError and "connection reset" in str(error), repr(error)
    elif close == "loaded":
        assert isinstance(error, tamamo.ConnectionClosed) and error.retryable, repr(error)
    else:
        assert isinstance(error, tamamo.TLSError) and "certificate required" in str(error), repr(error)
    assert error.retryable == (close == "loaded")
    assert error.stage in ("write", "read")


@pytest.mark.parametrize("method, close", [("POST", "stream"), ("POST", "connection"), ("GET", "stream")])
def test_a_request_that_the_server_wants_over_http1_is_not_sent_again(native, method, close):
    # H3_VERSION_FALLBACK (0x110): the server cannot serve the request over HTTP/3 and
    # asks for HTTP/1.1, as HTTP_1_1_REQUIRED does over HTTP/2. A ProtocolError of its
    # stage that says what to do, sent once. A POST, which does not fall back to TCP,
    # and a GET on the connection that won the race, refused by its stream: it was
    # raced again (sent twice), and the session dropped its HTTP/3 connection, which
    # serves the next request
    from h3raw import STATUS_200, RawH3Server, frame

    requests = []

    def respond(proto, sid):
        requests.append((sid, id(proto)))
        if method == "GET" and len(requests) != 2:  # the GET before the refused one, and after
            proto._quic.send_stream_data(sid, frame(1, b"\x00\x00" + STATUS_200) + frame(0, b"ok"), end_stream=True)
        elif close == "stream":
            proto._quic.reset_stream(sid, 0x110)
        else:
            proto._quic.close(error_code=0x110)

    srv = RawH3Server(respond)
    url = f"https://127.0.0.1:{srv.port}/"
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=10, http_version="3", retries=tamamo.Retry(total=2, backoff=0)) as s:
                if method == "GET":
                    assert s.get(url).used_protocol == "HTTP/3.0"
                with pytest.raises(tamamo.ProtocolError, match=r"http_version='1\.1'") as info:
                    s.request(method, url, data=b"pay=1" if method == "POST" else None)
                if method == "GET":
                    assert s.get(url).used_protocol == "HTTP/3.0"
    finally:
        srv.close()
    error = info.value
    assert (error.retryable, error.attempts) == (False, 1), repr(error)
    assert error.stage in ("write", "read")
    if method == "GET":
        assert len(requests) == 3 and len({conn for _, conn in requests}) == 1, requests
    else:
        assert len(requests) == 1, requests


@pytest.mark.parametrize("code, connections", [(0x10B, 1), (0x10C, 1), (0x110, 1)],
                         ids=["rejected", "cancelled", "fallback"])
def test_a_reset_request_leaves_no_connection_open(native, code, connections):
    # the server resets the second request: H3_REQUEST_REJECTED (0x10b, not processed)
    # sends it again on the same connection; H3_REQUEST_CANCELLED (0x10c) fails it (a POST
    # does not go again over TCP), and the connection serves the next request, as Chrome
    # keeps the session (before, the next request raced on a new connection);
    # H3_VERSION_FALLBACK (0x110) refuses it and the connection serves the next request.
    # No connection stays open after
    # Session.close(): a connection with a reset stream was taken out of the pool and
    # left open until the server closed it, and the next request opened another one
    from aioquic.quic.events import ConnectionTerminated
    from h3raw import STATUS_200, RawH3Server, frame

    requests, ended = [], set()

    def respond(proto, sid):
        requests.append(id(proto))
        if len(requests) == 2:
            proto._quic.reset_stream(sid, code)
        else:
            proto._quic.send_stream_data(sid, frame(1, b"\x00\x00" + STATUS_200) + frame(0, b"ok"), end_stream=True)

    def on_event(proto, ev):
        if isinstance(ev, ConnectionTerminated):
            ended.add(id(proto))

    srv = RawH3Server(respond, on_event=on_event)
    url = f"https://127.0.0.1:{srv.port}/"
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=10, http_version="3") as s:
                assert s.get(url).used_protocol == "HTTP/3.0"
                if code == 0x10B:
                    assert s.post(url, data=b"once").status_code == 200
                else:
                    with pytest.raises(tamamo.RequestError):
                        s.post(url, data=b"once")
                r = s.get(url)
                assert (r.used_protocol, r.connection_info["connection_reused"]) == ("HTTP/3.0", connections == 1)
        deadline = time.monotonic() + 5
        while set(requests) - ended and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        srv.close()
    assert len(set(requests)) == connections and set(requests) <= ended, (requests, ended)


def test_a_request_rejected_by_a_server_that_shuts_down_goes_on_a_new_connection(native):
    # graceful shutdown (RFC 9114 5.2): while a GET is in flight, the server sends
    # GOAWAY with the id of the POST and resets it with H3_REQUEST_REJECTED, so the POST
    # was not processed. Sent again on its connection, it found the connection shutting
    # down and failed; it goes on a new connection, the transport's own resend, and the
    # GET is answered on the old one
    import asyncio

    from h3raw import STATUS_200, RawH3Server, frame, varint

    requests = []

    def ok(proto, sid):
        proto._quic.send_stream_data(sid, frame(1, b"\x00\x00" + STATUS_200) + frame(0, b"ok"), end_stream=True)
        proto.transmit()

    def reject(proto, sid):
        proto._quic.reset_stream(sid, 0x10B)
        proto.transmit()

    def respond(proto, sid):
        requests.append(id(proto))
        loop = asyncio.get_event_loop()
        if len(requests) == 2:  # the GET, answered once the POST has been rejected
            loop.call_later(1.5, ok, proto, sid)
        elif len(requests) == 3:  # the POST
            proto._quic.send_stream_data(3, frame(7, varint(sid)))  # GOAWAY, on the control stream
            loop.call_later(0.2, reject, proto, sid)
        else:
            ok(proto, sid)

    srv = RawH3Server(respond)
    url = f"https://127.0.0.1:{srv.port}/"
    slow = {}
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=10, http_version="3", retries=tamamo.Retry(total=0)) as s:
                assert s.get(url).used_protocol == "HTTP/3.0"
                get = threading.Thread(target=lambda: slow.update(r=s.get(url + "slow")))
                get.start()
                deadline = time.monotonic() + 5
                while len(requests) < 2 and time.monotonic() < deadline:
                    time.sleep(0.02)
                r = s.post(url, data=b"once")
                assert (r.status_code, r.used_protocol, r.connection_info["connection_reused"]) == (200, "HTTP/3.0", False)
                get.join(10)
                assert slow["r"].status_code == 200
    finally:
        srv.close()
    assert len(requests) == 4 and len(set(requests[:3])) == 1 and requests[3] != requests[0], requests


@pytest.mark.parametrize("goaway", ["first", "second", "late"])
def test_a_request_rejected_together_with_a_goaway_goes_on_a_new_connection(native, goaway):
    # a server shutting down sends GOAWAY and rejects the request in the same flush.
    # The client reads the two on different goroutines, so the rejection could win:
    # the request went again on the dying connection, was rejected again and failed,
    # about 1 time in 5. A request that the GOAWAY says the server did not process
    # goes on a new connection, whichever comes first. "late": the GOAWAY comes only
    # after the second rejection (its packet was lost), and a request rejected twice
    # goes on a new connection too
    import asyncio

    from h3raw import STATUS_200, RawH3Server, frame, varint

    def send_goaway(proto):
        proto._quic.send_stream_data(3, frame(7, varint(0)))
        proto.transmit()

    def respond(proto, sid):
        if proto is not srv.protocols[0]:
            proto._quic.send_stream_data(sid, frame(1, b"\x00\x00" + STATUS_200) + frame(0, b"ok"), end_stream=True)
        elif sid != 0:  # the GOAWAY came: a later stream is rejected too
            proto._quic.reset_stream(sid, 0x10B)
            if goaway == "late":
                asyncio.get_event_loop().call_later(0.3, send_goaway, proto)
        elif goaway == "late":
            proto._quic.reset_stream(sid, 0x10B)
        elif goaway == "first":
            proto._quic.send_stream_data(3, frame(7, varint(0)))  # GOAWAY, on the control stream
            proto._quic.reset_stream(sid, 0x10B)  # H3_REQUEST_REJECTED
        else:
            proto._quic.reset_stream(sid, 0x10B)
            proto._quic.send_stream_data(3, frame(7, varint(0)))

    failures = []
    for i in range(20):
        srv = RawH3Server(respond)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with Session(verify=False, timeout=10, http_version="3", retries=tamamo.Retry(total=0)) as s:
                    try:
                        r = s.post(f"https://127.0.0.1:{srv.port}/", data=b"once")
                        assert (r.status_code, r.text, r.used_protocol) == (200, "ok", "HTTP/3.0")
                    except tamamo.TLSClientError as e:
                        failures.append(f"{i}: {e!r}")
        finally:
            srv.close()
    assert not failures, failures


def test_a_request_that_a_goaway_left_unprocessed_goes_on_a_new_connection_at_once(native):
    # a GOAWAY with the id of a request in flight says the server will not process it
    # (RFC 9114 5.2). As in Chrome, the client cancels it (H3_REQUEST_CANCELLED) and
    # sends it again on a new connection at once. It waited for the server: here until
    # its timeout, as the server never resets it. The connection stays open, as in
    # Chrome: the client sent CONNECTION_CLOSE H3_NO_ERROR once it had no stream
    from aioquic.quic.events import ConnectionTerminated, StopSendingReceived, StreamReset
    from h3raw import STATUS_200, RawH3Server, frame, varint

    cancelled, closed = [], []

    def respond(proto, sid):
        if proto is srv.protocols[0]:
            proto._quic.send_stream_data(3, frame(7, varint(sid)))  # GOAWAY, on the control stream
            return
        proto._quic.send_stream_data(sid, frame(1, b"\x00\x00" + STATUS_200) + frame(0, b"ok"), end_stream=True)

    def on_event(proto, ev):
        if isinstance(ev, (StreamReset, StopSendingReceived)) and proto is srv.protocols[0]:
            cancelled.append((type(ev).__name__, ev.stream_id, ev.error_code))
        if isinstance(ev, ConnectionTerminated):
            closed.append(ev.error_code)

    srv = RawH3Server(respond, on_event=on_event)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=10, http_version="3", retries=tamamo.Retry(total=0)) as s:
                start = time.monotonic()
                r = s.post(f"https://127.0.0.1:{srv.port}/", data=b"once")
                took = time.monotonic() - start
                assert (r.status_code, r.text, r.used_protocol) == (200, "ok", "HTTP/3.0")
                assert took < 3, took
                time.sleep(0.2)
                assert closed == []
    finally:
        srv.close()
    assert srv.connections == 2
    # STOP_SENDING; no RESET_STREAM, as the request had gone out whole
    assert cancelled == [("StopSendingReceived", 0, 0x10C)], cancelled


@pytest.mark.parametrize("field", ["upper", "eof", "pseudo", "content_length", "trailer"])
def test_a_malformed_response_names_no_failure(native, field):
    # the names and values of a malformed HTTP/3 response are the server's words: a
    # header named "Connection reset" made the failure a retryable ConnectionClosed, so a
    # GET was sent again. A RequestError of its stage, sent once
    from h3raw import STATUS_200, RawH3Server, frame, literal

    def respond(proto, sid):
        if field == "trailer":
            data = frame(1, b"\x00\x00" + STATUS_200) + frame(0, b"ok") + frame(1, b"\x00\x00" + literal(b":server closed", b"x"))
        else:
            data = frame(1, b"\x00\x00" + STATUS_200 + {
                "upper": literal(b"Connection reset", b"x"),
                "eof": literal(b"EOF", b"x"),
                "pseudo": literal(b":connection reset", b"x"),
                "content_length": literal(b"content-length", b"1") + literal(b"content-length", b"2 broken pipe"),
            }[field])
        proto._quic.send_stream_data(sid, data, end_stream=True)

    srv = RawH3Server(respond)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=10, http_version="3", retries=tamamo.Retry(total=2, backoff=0)) as s:
                with pytest.raises(tamamo.RequestError) as info:
                    s.get(f"https://127.0.0.1:{srv.port}/").content
    finally:
        srv.close()
    error = info.value
    assert type(error) is tamamo.RequestError and not error.retryable, repr(error)
    assert error.stage == ("body" if field == "trailer" else "read") and error.attempts == 1
    assert srv.requests == 1


def test_aborted_response_cancels_its_qpack_stream(native):
    # a response abandoned before its end (a timeout while reading the body) must not keep
    # the encoder's dynamic table entries pinned: it sends a Stream Cancellation (RFC 9204 4.4.2)
    from h3raw import STATUS_200, RawH3Server, frame, qint, qstr, varint

    def on_conn(proto):
        proto._quic.send_stream_data(proto.enc, qint(5, 0x20, 4096) + qstr(5, 0x40, b"x-a") + qstr(7, 0, b"1"))

    def respond(proto, sid):
        block = qint(8, 0, 2) + qint(7, 0, 0) + STATUS_200 + bytes([0x80])
        proto._quic.send_stream_data(sid, frame(1, block) + varint(0) + varint(100) + b"x", end_stream=False)

    srv = RawH3Server(respond, on_conn)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(client_identifier="chrome_144", verify=False, http_version="3", timeout=1) as s:
                with pytest.raises(tamamo.Timeout):
                    s.get(f"https://127.0.0.1:{srv.port}/")
                deadline = time.monotonic() + 3
                decoder = b""
                while time.monotonic() < deadline:
                    decoder = next((v for v in srv.uni.values() if v[:1] == b"\x03"), b"")
                    if b"\x40" in decoder[1:]:
                        break
                    time.sleep(0.05)
        assert decoder[1:] == b"\x80\x40", decoder  # Section Ack, then Stream Cancellation of stream 0
    finally:
        srv.close()


@pytest.mark.parametrize("identifier", ["chrome_144", "firefox_147"])
def test_fully_read_deflate_response_is_not_cancelled(native, identifier):
    # a deflate body ends with its zlib trailer: when the stream's end (FIN) comes after
    # the last DATA frame, Close must not take the stream for unfinished and send STOP_SENDING
    # and a QPACK Stream Cancellation for a response read to the end - no browser does that
    import zlib

    from aioquic.quic.events import StopSendingReceived, StreamReset
    from h3raw import STATUS_200, RawH3Server, frame, literal
    body = b"hello tamamo " * 200
    data = zlib.compress(body)
    events = []

    def on_event(proto, ev):
        if isinstance(ev, (StopSendingReceived, StreamReset)):
            events.append(ev)

    def respond(proto, sid):
        quic = proto._quic
        fields = bytes(2) + STATUS_200 + literal(b"content-encoding", b"deflate") + \
            literal(b"content-length", str(len(data)).encode())
        quic.send_stream_data(sid, frame(1, fields) + frame(0, data), end_stream=False)

        def fin():
            quic.send_stream_data(sid, b"", end_stream=True)
            proto.transmit()
        proto._loop.call_later(0.06, fin)

    srv = RawH3Server(respond, on_event=on_event)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(client_identifier=identifier, verify=False, http_version="3", timeout=5) as s:
                for i in range(2):
                    assert s.get(f"https://127.0.0.1:{srv.port}/{i}").content == body
                time.sleep(0.5)
        decoder = next((v for v in srv.uni.values() if v[:1] == b"\x03"), b"")
        assert events == [] and decoder[1:] == b"", (events, decoder)
    finally:
        srv.close()


def test_frames_keep_their_order_across_streams(native):
    # writes are queued, yet a request's HEADERS must not overtake its PRIORITY_UPDATE
    # (Chromium writes the PRIORITY_UPDATE first), nor Firefox's QPACK stream types
    # each other and the SETTINGS
    from aioquic.quic.events import StreamDataReceived
    from h3raw import STATUS_200, RawH3Server, frame, varint
    log = []

    def on_event(proto, ev):
        if isinstance(ev, StreamDataReceived) and ev.data:
            log.append((ev.stream_id, ev.data))

    def respond(proto, sid):
        proto._quic.send_stream_data(sid, frame(1, bytes(2) + STATUS_200) + frame(0, b"ok"), end_stream=True)

    srv = RawH3Server(respond, on_event=on_event)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for identifier in ("chrome_144", "firefox_147"):
                log.clear()
                # the server sees the order the packets arrive in: a lost packet (UDP on a busy
                # runner) arrives again later, so a connection passes if one of 3 shows the order
                for attempt in range(3):
                    with Session(client_identifier=identifier, verify=False, http_version="3", timeout=5) as s:
                        for i in range(3):
                            s.get(f"https://127.0.0.1:{srv.port}/{i}")
                    time.sleep(0.2)
                    try:
                        if identifier == "chrome_144":
                            control, requests = b"", set()
                            for sid, data in list(log):
                                if sid == 2:
                                    control += data
                                elif sid % 4 == 0 and sid not in requests:
                                    requests.add(sid)  # its HEADERS: the PRIORITY_UPDATE came first
                                    assert frame(0xF0700, varint(sid) + b"u=0, i") in control, (sid, control.hex())
                            assert len(requests) == 3
                        else:
                            firsts = []
                            for sid, _ in list(log):
                                if sid in (2, 6, 10) and sid not in firsts:
                                    firsts.append(sid)
                            assert firsts[:3] == [6, 10, 2], firsts  # encoder, decoder, control
                    except AssertionError:
                        if attempt == 2:
                            raise
                    else:
                        break
                    finally:
                        log.clear()
    finally:
        srv.close()


def test_tiny_server_idle_timeout_does_not_flood_pings(native):
    # the peer's idle timeout is honoured as announced (no 5 s floor) and profiles without
    # a QUIC fingerprint keep alive at half of it: 1 ms must not mean a PING every PTO
    from h3raw import STATUS_200, RawH3Server, frame

    def respond(proto, sid):
        proto._quic.send_stream_data(sid, frame(1, bytes(2) + STATUS_200) + frame(0, b"ok"), end_stream=True)

    srv = RawH3Server(respond, idle_timeout=0.001)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(client_identifier="safari_16_0", verify=False, http_version="3", timeout=5) as s:
                assert s.get(f"https://127.0.0.1:{srv.port}/").used_protocol == "HTTP/3.0"
                before = srv.datagrams
                time.sleep(1.5)
                idle = srv.datagrams - before
                assert s.get(f"https://127.0.0.1:{srv.port}/").used_protocol == "HTTP/3.0"
        assert idle <= 12, idle  # a PING every PTO would be hundreds; a slow runner sends a few late ACKs
    finally:
        srv.close()


def test_udp_proxy_carries_quic_and_proxy_tcp(native):
    # udp_proxy carries QUIC only (TCP keeps `proxy`), and http_version="3" behind an
    # HTTP proxy works with a SOCKS5 udp_proxy for the QUIC part
    from socks5udp import Socks5
    from test_diagnostics import ConnectProxy

    h2, h3 = _servers_on_one_port()
    tcp, udp = ConnectProxy(), Socks5()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(client_identifier="chrome_144", verify=False, timeout=8, http_version="3",
                         proxy=f"http://127.0.0.1:{tcp.port}", udp_proxy=udp.url) as s:
                assert s.get(f"https://127.0.0.1:{h3.port}/").used_protocol == "HTTP/3.0"
            assert ("udp", "127.0.0.1", h3.port) in udp.log
            with Session(client_identifier="chrome_144", verify=False, timeout=8,
                         proxy=f"http://127.0.0.1:{tcp.port}", udp_proxy=udp.url) as s:
                assert s.get(f"https://127.0.0.1:{h2.port}/").used_protocol == "HTTP/2.0"
        assert tcp.seen == [f"CONNECT 127.0.0.1:{h2.port} HTTP/1.1"]
        assert not [entry for entry in udp.log if entry[0] == "connect"]
        with pytest.raises(tamamo.SessionConfigurationError, match="udp_proxy"):
            Session(udp_proxy="udp://127.0.0.1:1")
        with Session(http_version="3", proxy="http://127.0.0.1:1") as s:  # the https:// request raises
            with pytest.raises(tamamo.SessionConfigurationError, match="QUIC needs UDP"):
                s.get("https://127.0.0.1:1/")
    finally:
        tcp.sock.close(); udp.close(); h2.close(); h3.close()


def test_a_redirect_from_a_proxy_without_udp_to_the_direct_route_keeps_http3(native, proxies, target):
    # the first hop goes through an HTTP proxy, in a session without HTTP/3; the hop to
    # the direct route gets a session of its own, with HTTP/3
    h2, h3 = _servers_on_one_port()
    p = proxies(None)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False, timeout=8, http_version="3", proxy=f"http://{p.address}",
                         no_proxy="localhost") as s:
                r = s.get(f"{target}/redirect?to=https://localhost:{h3.port}/")
        assert r.status_code == 200 and r.used_protocol == "HTTP/3.0" and len(r.history) == 1
        assert [entry[0] for entry in p.log] == ["GET"]
    finally:
        h2.close()
        h3.close()
