"""Protocol selection: conflicting options fail before any network I/O, and an
explicit HTTP version is never silently downgraded. Fully offline."""
from __future__ import annotations

import os
import socket
import ssl
import struct
import tempfile
import threading
import time
import warnings

import pytest

import tamamo
from tamamo import ConnectionClosed, ProtocolError, Session, SessionConfigurationError

from test_okhttp import H1Server
from test_wire import _PEM

JA3 = "771,4865-4866-4867,0-10-11-13-16-43-45-51,29-23,0"


@pytest.fixture(scope="module")
def native():
    try:
        Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")
    return True


class H2Server:
    """Minimal HTTP/2 server: answers every request stream with 200 "ok".
    ``frames`` records what clients sent: (type, flags, stream, payload). In
    ``_respond``, ``self.conn`` (a ``threading.local``, set once the TLS handshake of
    the connection succeeds) is of the connection being served: ``number`` (1 for the
    first one), ``request`` (1 for the first request to the server, over every
    connection), ``streams`` (its request streams so far, this one last) and ``flags``
    (of this request's HEADERS: 1 = END_STREAM, a request without a body).
    ``settings``: the payload of the server's SETTINGS frame."""

    settings = b""

    def __init__(self, port: int = 0, tls: bool = True):
        self.tls = tls  # False: HTTP/2 over cleartext with prior knowledge (h2c)
        fd, self._pem = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w") as fh:
            fh.write(_PEM)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(self._pem)
        self.ctx.set_alpn_protocols(["h2"])
        self.connections = 0
        self.disconnected = 0  # connections the client closed (or that ended)
        self.streams = 0
        self.conn = threading.local()
        self._count = threading.Lock()
        self.frames: list[tuple[int, int, int, bytes]] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    @staticmethod
    def _frame(kind: int, flags: int, stream: int, payload: bytes = b"") -> bytes:
        return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload

    @staticmethod
    def _read(s, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise ConnectionError
            buf += chunk
        return buf

    def _serve(self, c):
        try:
            with (self.ctx.wrap_socket(c, server_side=True) if self.tls else c) as s:
                with self._count:
                    self.connections += 1
                    self.conn.number, self.conn.streams = self.connections, []
                self.preface = self._read(s, 24)  # client preface
                s.sendall(self._frame(4, 0, 0, self.settings))
                while True:
                    head = self._read(s, 9)
                    length = int.from_bytes(head[:3], "big")
                    kind, flags = head[3], head[4]
                    stream = int.from_bytes(head[5:9], "big") & 0x7FFFFFFF
                    payload = self._read(s, length)
                    self.frames.append((kind, flags, stream, payload))
                    if kind == 4 and not flags & 1:
                        s.sendall(self._frame(4, 1, 0))  # SETTINGS ACK
                    elif kind == 1:  # HEADERS (END_HEADERS assumed: small requests)
                        with self._count:
                            self.streams += 1
                            self.conn.request = self.streams
                        self.conn.streams.append(stream)
                        self.conn.flags = flags
                        self._respond(s, stream)
                    elif kind == 7:
                        return
        except (OSError, ConnectionError, ssl.SSLError):
            pass
        finally:
            with self._count:
                self.disconnected += 1

    def _respond(self, s, stream: int) -> None:
        s.sendall(self._frame(1, 4, stream, b"\x88")  # :status 200 (static index 8)
                  + self._frame(0, 1, stream, b"ok"))

    def close(self):
        try: self.sock.shutdown(socket.SHUT_RDWR)  # shutdown wakes accept() on Linux, where close() alone does not
        except OSError: pass
        self.sock.close()
        os.unlink(self._pem)


@pytest.fixture()
def h2(native):
    s = H2Server()
    yield s
    s.close()


@pytest.fixture()
def h1(native):
    s = H1Server()
    yield s
    s.close()


# ---------------------------------------------------------------------------
# configuration conflicts (pure python, no network)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("kwargs, match", [
    (dict(force_http1=True, http_version="2"), "force_http1=True conflicts with http_version='2'"),
    (dict(force_http1=True, http_version="3"), "force_http1=True conflicts with http_version='3'"),
    (dict(disable_http3=True, http_version="3"), "conflicts with disable_http3"),
    (dict(keep_alpn=True), "keep_alpn=True needs"),
    (dict(ja3_string=JA3, alpn_protocols=["h2"], http_version="1.1"), "conflicts with forced HTTP/1.1"),
    (dict(ja3_string=JA3, alpn_protocols=["h2", "http/1.1"], force_http1=True), "conflicts with forced HTTP/1.1"),
    (dict(ja3_string=JA3, alpn_protocols=["h2"], http_version="1.1", keep_alpn=True), "cannot select http/1.1"),
    (dict(ja3_string=JA3, alpn_protocols=["http/1.1"], http_version="2"), "h2 is not offered"),
    (dict(ja3_string=JA3, alpn_protocols=[]), "non-empty list"),
    (dict(http_version="h4"), "invalid http_version"),
])
def test_conflicting_protocol_options_fail_at_construction(kwargs, match):
    with pytest.raises(SessionConfigurationError, match=match):
        Session(**kwargs)


@pytest.mark.parametrize("kwargs", [
    dict(http_version="1.1"), dict(force_http1=True), dict(http_version="2"), dict(http_version="3"),
    dict(http_version="auto", disable_http3=True),
    dict(ja3_string=JA3, alpn_protocols=["http/1.1"], http_version="1.1"),
    dict(ja3_string=JA3, alpn_protocols=["h2", "http/1.1"], http_version="1.1", keep_alpn=True),
    dict(ja3_string=JA3, alpn_protocols=["h2"], http_version="2"),
    dict(ja3_string=JA3, alpn_protocols=["h2", "http/1.1"]),
])
def test_consistent_protocol_options_are_accepted(kwargs):
    Session(**kwargs).close()


@pytest.mark.parametrize("cls", [Session, tamamo.AsyncSession])
def test_transport_options_are_fixed_per_session(cls):
    s = cls()
    for name, value in [("http_version", "1.1"), ("force_http1", True), ("proxy", "http://127.0.0.1:1"),
                        ("timeout", 3), ("client_identifier", "chrome_133"), ("verify", False)]:
        with pytest.raises(AttributeError, match="fixed for the lifetime of a session"):
            setattr(s, name, value)
    s.headers = {"X-Ok": "1"}  # default headers stay assignable
    s.user_attribute = 1  # unrelated attributes too
    assert s.headers["x-ok"] == "1"
    s._core.close()


def test_core_reassignment_is_validated_before_any_io(h1):
    with Session(verify=False, timeout=5) as s:
        s._core.force_http1, s._core.http_version = True, "2"
        with pytest.raises(SessionConfigurationError, match="conflicts"):
            s.get(f"https://127.0.0.1:{h1.port}/x")
    time.sleep(0.1)
    assert h1.requests == [] and h1.connections == []


# ---------------------------------------------------------------------------
# no silent downgrade
# ---------------------------------------------------------------------------

def test_http2_never_falls_back_to_http1(h1):
    with Session(verify=False, timeout=5, http_version="2") as s:
        with pytest.raises(ProtocolError, match='negotiated ALPN "http/1.1" instead of "h2"') as info:
            s.get(f"https://127.0.0.1:{h1.port}/x")
        assert info.value.kind == "protocol" and info.value.stage == "connect" and not info.value.retryable
        assert isinstance(info.value, tamamo.ConnectError)
    # the handshake happened (the error names the negotiated ALPN) but the request was
    # never written; the server may miss the handshake end itself (the client closes
    # right away: a reset on Windows), so its connection list is not asserted exactly
    time.sleep(0.2)
    assert h1.connections in ([], ["http/1.1"])
    assert h1.requests == []


def test_auto_follows_the_server(h1):
    with Session(verify=False, timeout=5) as s:
        r = s.get(f"https://127.0.0.1:{h1.port}/x")
    assert r.used_protocol == "HTTP/1.1" == r.connection_info["http_protocol"]
    assert r.connection_info["alpn_negotiated"] == "http/1.1"


@pytest.mark.parametrize("http_version", ["auto", "3"])
@pytest.mark.parametrize("close", ["stream", "connection", "unprocessed"])
def test_a_request_that_the_server_wants_over_http1_is_not_sent_again(native, close, http_version):
    # HTTP/2 forbids TLS renegotiation, so IIS and Apache refuse a request for which
    # they would renegotiate (a client certificate for some paths only), as IIS does
    # under Windows authentication: RST_STREAM or GOAWAY with HTTP_1_1_REQUIRED. A
    # ProtocolError of the read stage that says what to do, sent once: the same
    # request over HTTP/2 meets it again (a GOAWAY was a ConnectionClosed, so a GET
    # was sent three times). A GOAWAY that did not process the stream: sent once more
    # on a new connection, as the GOAWAY may refuse another request, then a
    # ProtocolError of the connect stage (it was sent again on new connections until
    # the request timed out). With http_version="3", a request after the first one
    # takes the connection that won the race, and one that fails there is raced
    # again when that is safe, but not this one (a GET went out twice, or four times)
    class Refusing(H2Server):
        def _respond(self, s, stream: int) -> None:
            if http_version == "3" and self.conn.request == 1:  # the first request
                super()._respond(s, stream)
            elif close == "stream":
                s.sendall(self._frame(3, 0, stream, struct.pack(">I", 0xD)))
            else:  # and closes the connection once the client has read it
                last = stream if close == "connection" else 0
                s.sendall(self._frame(7, 0, 0, struct.pack(">II", last, 0xD)))
                time.sleep(0.3)
                raise ConnectionError

    srv = Refusing()
    first = 1 if http_version == "3" else 0
    try:
        with Session(verify=False, timeout=5, retries=tamamo.Retry(total=2, backoff=0),
                     http_version=http_version) as s:
            if first:
                assert s.get(f"https://127.0.0.1:{srv.port}/first").used_protocol == "HTTP/2.0"
            with pytest.raises(ProtocolError, match=r"HTTP_1_1_REQUIRED.*http_version='1\.1'") as info:
                s.get(f"https://127.0.0.1:{srv.port}/")
    finally:
        srv.close()
    error = info.value
    sent = 2 if close == "unprocessed" else 1
    assert (error.stage, error.retryable, error.attempts, srv.streams - first, srv.connections) == \
        ("connect" if close == "unprocessed" else "read", False, 1, sent, sent), error


@pytest.mark.parametrize("profile", [None, "okhttp4_android_13", "firefox_117", "h2c"])
@pytest.mark.parametrize("last", ["refused", "none"])
def test_another_request_that_a_goaway_for_http1_did_not_process_is_sent_again(native, last, profile):
    # a GOAWAY with HTTP_1_1_REQUIRED does not say which request it refuses (a POST
    # here, the first request; the server refuses it on every connection). One that
    # it let through fails with it; one that it did not process is sent once more,
    # on a connection of its own: the GET goes through, the POST meets the refusal
    # again. Both went on one new connection, where the refusal of the POST failed
    # the GET too, unless the GET came first; before, the GET failed with it. A
    # connection of its own whose first stream is not 1 (okhttp 3, Firefox 15 after
    # its PRIORITY frames, h2c 3) took no request: it was dialed again until the
    # request timed out
    class Refusing(H2Server):
        def _respond(self, s, stream: int) -> None:
            first = self.conn.number == 1
            if first and len(self.conn.streams) == 1:
                return  # held until the GET comes
            if not first and self.conn.flags & 1:  # END_STREAM: the GET
                super()._respond(s, stream)
                return
            processed = self.conn.streams[0] if last == "refused" and first else 0
            s.sendall(self._frame(7, 0, 0, struct.pack(">II", processed, 0xD)))
            time.sleep(0.3)
            raise ConnectionError

    srv = Refusing(tls=profile != "h2c")
    scheme = "http" if profile == "h2c" else "https"
    kwargs = {"http_version": "2"} if profile == "h2c" else {"client_identifier": profile} if profile else {}
    results = {}

    def send(method, path):
        try:
            results[path] = s.request(method, f"{scheme}://127.0.0.1:{srv.port}{path}",
                                      data=b"x" if method == "POST" else None)
        except tamamo.RequestError as e:
            results[path] = e

    try:
        with Session(verify=False, timeout=5, retries=tamamo.Retry(total=2, backoff=0), **kwargs) as s:
            first = threading.Thread(target=send, args=("POST", "/cert"))
            first.start()
            deadline = time.monotonic() + 5
            while srv.streams < 1 and time.monotonic() < deadline:
                time.sleep(0.01)
            send("GET", "/ok")
            first.join()
    finally:
        srv.close()
    refused, served = results["/cert"], results["/ok"]
    assert isinstance(refused, ProtocolError) and "http_version='1.1'" in str(refused), repr(refused)
    stage = "read" if last == "refused" else "connect"
    assert (refused.stage, refused.retryable, refused.attempts) == (stage, False, 1), refused
    assert isinstance(served, tamamo.Response), repr(served)
    assert (served.status_code, served.text, served.connection_info["connection_reused"]) == (200, "ok", False)
    assert (srv.connections, srv.streams) == ((2, 3) if last == "refused" else (3, 4))


@pytest.mark.parametrize("end", ["closed", "reset"])
@pytest.mark.parametrize("profile", [None, "okhttp4_android_13", "firefox_117", "h2c"])
def test_a_request_that_asks_to_close_the_connection_gets_one_of_its_own(native, profile, end):
    # "Connection: close" over HTTP/2: the request goes on a connection of its own,
    # which closes once the request is done, also when the client closes the response
    # early or the server resets the stream before its response (it stayed open until
    # the idle timeout, and Session.close() left it). Before, with a profile whose
    # first stream is not 1, it took no request and was dialed again until the
    # request timed out
    class Streaming(H2Server):
        def _respond(self, s, stream: int) -> None:
            if self.conn.number != 1:
                super()._respond(s, stream)
            elif end == "closed":  # the headers and part of the body
                s.sendall(self._frame(1, 4, stream, b"\x88") + self._frame(0, 0, stream, b"x" * 100))
            else:  # RST_STREAM HTTP_1_1_REQUIRED
                s.sendall(self._frame(3, 0, stream, struct.pack(">I", 0xD)))

    srv = Streaming(tls=profile != "h2c")
    url = f"{'http' if profile == 'h2c' else 'https'}://127.0.0.1:{srv.port}/"
    kwargs = {"http_version": "2"} if profile == "h2c" else {"client_identifier": profile} if profile else {}
    try:
        with Session(verify=False, timeout=5, **kwargs) as s:
            if end == "closed":
                with s.get(url, headers={"Connection": "close"}, stream=True) as r:
                    assert (r.status_code, r.used_protocol) == (200, "HTTP/2.0")
                    assert next(r.iter_bytes(10))
            else:
                with pytest.raises(ProtocolError, match=r"http_version='1\.1'"):
                    s.get(url, headers={"Connection": "close"})
            deadline = time.monotonic() + 5
            while srv.disconnected < 1 and time.monotonic() < deadline:
                time.sleep(0.01)
            assert srv.disconnected == 1
            r = s.get(url, headers={"Connection": "close"})
            assert (r.status_code, r.text, r.connection_info["connection_reused"]) == (200, "ok", False)
        assert (srv.connections, srv.streams) == (2, 2)
    finally:
        srv.close()


def test_a_response_under_way_is_not_blamed_for_another_request_that_the_server_wants_over_http1(native):
    # the GOAWAY that refuses one request ends every stream of the connection: a
    # response that had begun was served, so its body ends as a broken connection,
    # not as a request to send over HTTP/1.1
    class Refusing(H2Server):
        def _respond(self, s, stream: int) -> None:
            if stream == 1:  # the headers and part of the body
                s.sendall(self._frame(1, 4, stream, b"\x88") + self._frame(0, 0, stream, b"x" * 100))
            else:
                s.sendall(self._frame(7, 0, 0, struct.pack(">II", stream, 0xD)))
                time.sleep(0.3)
                raise ConnectionError

    srv = Refusing()
    try:
        with Session(verify=False, timeout=5, retries=tamamo.Retry(total=2, backoff=0)) as s:
            r = s.get(f"https://127.0.0.1:{srv.port}/slow", stream=True)
            with pytest.raises(ProtocolError, match="HTTP_1_1_REQUIRED"):
                s.get(f"https://127.0.0.1:{srv.port}/cert")
            with pytest.raises(ConnectionClosed) as info:
                r.read()
    finally:
        srv.close()
    error = info.value
    assert (error.stage, error.retryable) == ("body", True), error
    assert "http_version" not in str(error)


@pytest.mark.parametrize("profile, resends", [(None, 2), ("firefox_117", 9)])
@pytest.mark.parametrize("refused", ["resends", "always"])
def test_a_refused_stream_is_sent_again_at_once(native, profile, resends, refused):
    # RST_STREAM REFUSED_STREAM: the server did not process the request, which goes
    # again at once on the same connection, whatever its method, as in the browsers:
    # up to 2 times under the Chromium profiles and 9 under the Firefox ones. Then
    # the refusal raises ConnectError of the connect stage, which retries= repeats
    # for every method. Before, Go's retries waited 1, 2, 4... s between the sends,
    # and the refusal raised RequestError, which retries= did not repeat
    refusals = resends if refused == "resends" else 1000

    class Refusing(H2Server):
        def _respond(self, s, stream: int) -> None:
            if self.conn.request <= refusals:
                s.sendall(self._frame(3, 0, stream, struct.pack(">I", 0x7)))
            else:
                super()._respond(s, stream)

    srv = Refusing()
    kwargs = {"client_identifier": profile} if profile else {}
    try:
        with Session(verify=False, timeout=5, **kwargs) as s:
            start = time.monotonic()
            if refused == "resends":
                r = s.post(f"https://127.0.0.1:{srv.port}/", data=b"x")
                assert (r.status_code, r.text) == (200, "ok")
            else:
                with pytest.raises(tamamo.ConnectError, match="REFUSED_STREAM") as info:
                    s.post(f"https://127.0.0.1:{srv.port}/", data=b"x")
                error = info.value
                assert (error.kind, error.stage, error.retryable) == ("connect", "connect", True), error
            took = time.monotonic() - start
    finally:
        srv.close()
    assert (srv.connections, srv.streams) == (1, resends + 1)
    assert took < 1, took


@pytest.mark.parametrize("code", [0, 0xB], ids=["no_error", "enhance_your_calm"])
@pytest.mark.parametrize("drains", ["2", "all"])
def test_a_request_that_a_goaway_did_not_process_is_sent_again(native, code, drains):
    # a server that drains its connections: a GOAWAY without an error, below the
    # stream of the request, which it did not process. The request goes again at
    # once on a new connection, whatever its method, up to 2 times as in Chrome;
    # then ConnectError of the connect stage, which retries= repeats for every method.
    # A GOAWAY with an error (ENHANCE_YOUR_CALM) fails the request at once, as in
    # Chrome, and so does it with retries=. Before, the request went again on new
    # connections, 1, 2, 4... s apart, and raised ConnectionClosed, which retries=
    # did not repeat for a POST
    class Draining(H2Server):
        def _respond(self, s, stream: int) -> None:
            if drains == "2" and self.conn.number > 2:
                super()._respond(s, stream)
                return
            s.sendall(self._frame(7, 0, 0, struct.pack(">II", 0, code)))
            time.sleep(0.3)
            raise ConnectionError

    srv = Draining()
    try:
        with Session(verify=False, timeout=5, retries=tamamo.Retry(total=1, backoff=0)) as s:
            start = time.monotonic()
            if drains == "2" and code == 0:
                r = s.post(f"https://127.0.0.1:{srv.port}/", data=b"x")
                assert (r.status_code, r.text, r.attempts) == (200, "ok", 1)
            else:
                with pytest.raises(tamamo.ConnectError, match="GOAWAY") as info:
                    s.post(f"https://127.0.0.1:{srv.port}/", data=b"x")
                error = info.value
                assert (error.kind, error.stage, error.retryable) == ("connect", "connect", True), error
            took = time.monotonic() - start
    finally:
        srv.close()
    if drains == "2" and code == 0:
        assert (srv.connections, srv.streams) == (3, 3)
    elif code == 0:  # 3 sends for each of the 2 attempts
        assert (srv.connections, srv.streams, error.attempts) == (6, 6, 2)
    else:  # each attempt failed at once, the second on the second connection
        assert (srv.connections, srv.streams, error.attempts) == (2, 2, 2)
    assert took < 1.5, took


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_server_that_breaks_the_protocol_on_a_new_connection_gets_no_resend(native, method):
    # SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1 before the server answered anything:
    # the request raises RequestError with the FLOW_CONTROL_ERROR, at once, and is not
    # sent again, as in Chrome (ERR_HTTP2_FLOW_CONTROL_ERROR). Before, a request that
    # had not gone out raised a ConnectError, which retries= repeated
    class Breaking(H2Server):
        settings = struct.pack(">HI", 4, 2**31)

    srv = Breaking()
    try:
        with Session(verify=False, timeout=5, retries=tamamo.Retry(total=2, backoff=0)) as s:
            with pytest.raises(tamamo.RequestError, match="FLOW_CONTROL_ERROR") as info:
                s.request(method, f"https://127.0.0.1:{srv.port}/", data=b"x" if method == "POST" else None)
    finally:
        srv.close()
    error = info.value
    assert (type(error), error.kind, error.retryable, error.attempts) == (tamamo.RequestError, "request", False, 1)
    assert srv.connections == 1 and srv.streams <= 1


def test_http2_works_and_is_reported_consistently(h2):
    with Session(verify=False, timeout=5, http_version="2") as s:
        first = s.get(f"https://127.0.0.1:{h2.port}/a")
        second = s.get(f"https://127.0.0.1:{h2.port}/b")
    for r in (first, second):
        assert r.status_code == 200 and r.content == b"ok"
        assert r.used_protocol == "HTTP/2.0" == r.connection_info["http_protocol"] and r.http_version == "2"
        assert r.connection_info["alpn_negotiated"] == "h2"
    assert first.connection_info["connection_reused"] is False
    assert second.connection_info["connection_reused"] is True
    assert h2.connections == 1 and h2.streams == 2


def test_a_server_that_allows_one_stream_at_a_time_keeps_its_connection(native):
    # SETTINGS_MAX_CONCURRENT_STREAMS = 1: the requests one after another share the
    # connection, as in browsers. A connection took requests up to one below the
    # server's limit, so every request here went on a new connection
    class OneStream(H2Server):
        settings = struct.pack(">HI", 3, 1)

    srv = OneStream()
    try:
        with Session(verify=False, timeout=5, http_version="2") as s:
            reused = [s.get(f"https://127.0.0.1:{srv.port}/").connection_info["connection_reused"]
                      for _ in range(3)]
        assert reused == [False, True, True] and (srv.connections, srv.streams) == (1, 3)
    finally:
        srv.close()


@pytest.mark.parametrize("options", [{}, {"client_identifier": "okhttp4_conscrypt"}], ids=["chrome", "okhttp"])
def test_verify_ca_file_covers_http2(h2, options, tmp_path):
    # verify='ca.pem' over HTTP/2: the server's own CA passes; the system roots and a file
    # without it do not
    from test_proxies import _UNRELATED_CA
    with Session(verify=h2._pem, timeout=5, http_version="2", **options) as s:
        assert s.get(f"https://127.0.0.1:{h2.port}/").used_protocol == "HTTP/2.0"
    (tmp_path / "unrelated.pem").write_text(_UNRELATED_CA)
    for verify in (True, tmp_path / "unrelated.pem"):
        with Session(verify=verify, timeout=5, http_version="2", **options) as s:
            with pytest.raises(tamamo.TLSError):
                s.get(f"https://127.0.0.1:{h2.port}/")


def test_closed_session_closes_its_http2_connections(h2):
    # session close reaches the tls-client transports: otherwise every closed session would
    # leave an open HTTP/2 connection (and a goroutine) until the server hung up
    before = tamamo._debugStats()["goroutines"]
    for _ in range(5):
        with Session(verify=False, timeout=5, http_version="2") as s:
            assert s.get(f"https://127.0.0.1:{h2.port}/").status_code == 200
    deadline = time.monotonic() + 3
    while h2.disconnected < 5 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert h2.connections == 5 and h2.disconnected == 5
    assert tamamo._debugStats()["goroutines"] <= before + 1


def test_plain_http_is_http1_unless_http2_is_required(native):
    # no ALPN on plain TCP: http:// is HTTP/1.1 under "auto", "1.1" and "3"
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_GET(self):
            self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        for version in ("auto", "1.1", "3"):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with Session(timeout=5, http_version=version) as s:
                    r = s.get(f"http://127.0.0.1:{srv.server_address[1]}/")
            assert r.status_code == 200 and r.used_protocol == "HTTP/1.1", version
        # http_version="2" speaks h2c, which an HTTP/1.1 server refuses: an error, not HTTP/1.1
        with Session(timeout=5, http_version="2") as s:
            with pytest.raises(tamamo.ProtocolError, match="cleartext"):
                s.get(f"http://127.0.0.1:{srv.server_address[1]}/")
    finally:
        srv.shutdown(); srv.server_close()


@pytest.mark.parametrize("identifier", ["chrome_133", "firefox_147", "okhttp4_android_13"])
def test_http2_prior_knowledge_on_plain_http(native, identifier):
    # http_version="2" on http:// is HTTP/2 with prior knowledge (h2c), not HTTP/1.1,
    # the profile's SETTINGS in the connection preface
    srv = H2Server(tls=False)
    try:
        with Session(client_identifier=identifier, timeout=5, http_version="2") as s:
            r = s.get(f"http://127.0.0.1:{srv.port}/a")
            r2 = s.get(f"http://127.0.0.1:{srv.port}/b")
        assert r.status_code == r2.status_code == 200
        assert r.used_protocol == "HTTP/2.0" and srv.connections == 1
        assert srv.preface == b"PRI * HTTP/2.0" + bytes([13, 10, 13, 10]) + b"SM" + bytes([13, 10, 13, 10])
        settings = next(p for kind, flags, _, p in srv.frames if kind == 4 and not flags & 1)
        sent = [(int.from_bytes(settings[i:i + 2], "big"), int.from_bytes(settings[i + 2:i + 6], "big"))
                for i in range(0, len(settings), 6)]
        with Session(client_identifier=identifier, verify=False, timeout=5, http_version="2") as s:
            tls_srv = H2Server()
            try:
                s.get(f"https://127.0.0.1:{tls_srv.port}/a")
            finally:
                tls_srv.close()
        tls_settings = next(p for kind, flags, _, p in tls_srv.frames if kind == 4 and not flags & 1)
        assert settings == tls_settings, sent  # same fingerprint as over TLS
    finally:
        srv.close()


@pytest.mark.parametrize("identifier", ["okhttp4_android_7", "okhttp4_android_9", "okhttp4_android_13",
                                        "okhttp4_android_16", "okhttp4_conscrypt"])
def test_okhttp_requests_start_on_stream_3(h2, identifier):
    # okhttp's Http2Connection.nextStreamId starts at 3 (stream 1 is for an HTTP/1.1
    # upgrade): its first request goes on stream 3, the next on 5
    with Session(client_identifier=identifier, verify=False, timeout=5) as s:
        assert s.get(f"https://127.0.0.1:{h2.port}/a").used_protocol == "HTTP/2.0"
        s.get(f"https://127.0.0.1:{h2.port}/b")
    assert [stream for kind, _, stream, _ in h2.frames if kind == 1] == [3, 5]


def test_redirect_from_http_to_https_keeps_the_profile(native):
    # http:// requests share the session's client: on a separate one, redirects to https://
    # would go through Go's default TLS stack (Go's ClientHello, verify=False ignored)
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from test_wire import Sniffer, parse_hello
    sniffer = Sniffer()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_GET(self):
            self.send_response(302); self.send_header("Location", f"https://127.0.0.1:{sniffer.port}/x")
            self.send_header("Content-Length", "0"); self.end_headers()
        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with Session(client_identifier="chrome_133", verify=False, timeout=5) as s:
            r = s.get(f"http://127.0.0.1:{srv.server_address[1]}/")
            s.get(f"https://127.0.0.1:{sniffer.port}/direct")
        assert r.status_code == 200 and [h.status_code for h in r.history] == [302]
        hellos = [parse_hello(h) for h in sniffer.hellos]
        assert len({h["ja4"] for h in hellos}) == 1, [h["ja4"] for h in hellos]
    finally:
        srv.shutdown(); srv.server_close(); sniffer.close()


def test_header_http2_refuses_is_an_invalid_request(native):
    # Connection/Upgrade/Transfer-Encoding are valid over HTTP/1.1 but not over
    # HTTP/2: refused before sending, the session keeps its connection
    srv = H2Server()
    try:
        with Session(verify=False, timeout=5) as s:
            url = f"https://localhost:{srv.port}/"
            assert s.get(url).used_protocol == "HTTP/2.0"
            with pytest.raises(tamamo.InvalidRequestError) as info:
                s.get(url, headers={"Connection": "Upgrade", "Upgrade": "websocket"})
            assert info.value.kind == "invalid_request" and "Upgrade" in str(info.value)
            r = s.get(url)
        assert r.connection_info["connection_reused"]
        assert srv.connections == 1 and srv.streams == 2
    finally:
        srv.close()


@pytest.mark.parametrize("scheme,first", [("socks5h", 5), ("socks4", 4), ("socks5", 5)])
def test_plain_http_goes_through_socks_proxies(native, scheme, first):
    # http:// requests through socks5h:// or socks4:// use the SOCKS protocol, not plaintext
    # HTTP-proxy requests ("GET http://...") as a transport knowing only socks5:// would send
    seen = []
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(4)

    def serve():
        try:
            c, _ = ls.accept()
            seen.append(c.recv(64))
            c.close()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    try:
        with Session(timeout=5, proxy=f"{scheme}://127.0.0.1:{ls.getsockname()[1]}") as s:
            with pytest.raises(tamamo.RequestError):
                s.get("http://127.0.0.1:9/plain")
    finally:
        ls.close()
    assert seen and seen[0][0] == first, seen


class _StopsReading:
    """A TLS server that takes a request's first bytes and reads no more: the client's
    writes fill the socket buffers and block. Over "h2" it first sends SETTINGS with a
    2 GB stream window and a 1 GB connection window, so that flow control holds no body."""

    def __init__(self, alpn: str):
        fd, self._pem = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w") as fh:
            fh.write(_PEM)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(self._pem)
        self.ctx.set_alpn_protocols([alpn])
        self.alpn = alpn
        self.conns: list[ssl.SSLSocket] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            s = self.ctx.wrap_socket(c, server_side=True)
            self.conns.append(s)  # held open, as the server takes no more
            if self.alpn == "h2":
                def frame(kind, payload):
                    return struct.pack(">I", len(payload))[1:] + bytes([kind, 0]) + bytes(4) + payload
                s.sendall(frame(4, struct.pack(">HI", 4, (1 << 31) - 1)) + frame(8, struct.pack(">I", 1 << 30)))
            s.recv(100)
        except OSError:
            pass

    def close(self):
        try: self.sock.shutdown(socket.SHUT_RDWR)  # shutdown wakes accept() on Linux, where close() alone does not
        except OSError: pass
        self.sock.close()
        for c in self.conns:
            c.close()
        os.unlink(self._pem)


@pytest.mark.parametrize("alpn", ["http/1.1", "h2"])
def test_an_upload_to_a_server_that_stops_reading_ends_at_the_timeout(native, alpn):
    # the write of the body blocks for good, and the request ends at its timeout all the
    # same. The next request goes to a new connection, over HTTP/2 too: the stuck
    # connection takes no new request, whose HEADERS would wait behind the body's frame.
    # This server answers none, so it ends at its timeout too. The connection is stuck when
    # its write has not moved on for a second (stuckWriteAfter) as the request ends. Filling
    # the buffers of the loopback can take seconds under load, and macOS moves a blocked
    # write on by a record some 5 s after it stopped (its window probe): the upload's
    # timeout leaves room for the first and comes before the second
    srv = _StopsReading(alpn)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(verify=False) as s:
                url = f"https://127.0.0.1:{srv.port}/"
                for send, timeout in ((lambda t: s.post(url, data=b"x" * (32 << 20), timeout=t), 5),
                                      (lambda t: s.get(url, timeout=t), 1)):
                    t0 = time.monotonic()
                    with pytest.raises(tamamo.Timeout):
                        send(timeout)
                    assert time.monotonic() - t0 < timeout + 2
        assert len(srv.conns) == 2
    finally:
        srv.close()
