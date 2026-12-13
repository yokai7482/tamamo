"""TLS 1.2 renegotiation that the server starts after it has read the request, as servers do
that ask for a client certificate only on some paths. tamamo takes part in one, as the
profile's renegotiation_info extension allows; it declines a second one, or one under a
JA3 string without that extension or under a profile that renegotiates never, and the
request raises a TLSError that is not retried."""
import socket
import threading
import time

import pytest

import tamamo
from clientcerts import EC_CLIENT
from tamamo import Retry, Session
from test_wire import _PEM

SSL = pytest.importorskip("OpenSSL.SSL")

# test_custom_ja3's Chrome string without 65281 (renegotiation_info)
_NO_RENEGOTIATION = ("771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,"
                     "0-23-10-11-35-16-5-13-18-51-45-43-27-17513,29-23-24,0")


@pytest.fixture(scope="module")
def native():
    try:
        Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")


@pytest.fixture(scope="module")
def files(tmp_path_factory):
    root = tmp_path_factory.mktemp("renegotiation")
    (root / "server.pem").write_text(_PEM)
    (root / "client.pem").write_text(EC_CLIENT)
    return {"server": str(root / "server.pem"), "client": str(root / "client.pem")}


class _Renegotiating:
    """A TLS 1.2 server that reads a request, renegotiates `times` times, asking for a
    client certificate if `ask`, then answers with the number of renegotiations and
    whether the client sent a certificate."""

    def __init__(self, files, times: int = 1, ask: bool = False):
        self.server, self.times, self.ask = files["server"], times, ask
        self.requests = 0
        self.listener = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=self._accept, daemon=True).start()

    def url(self) -> str:
        return f"https://127.0.0.1:{self.listener.getsockname()[1]}/"

    def close(self) -> None:
        self.listener.close()

    def _accept(self) -> None:
        while True:
            try:
                raw, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(raw,), daemon=True).start()

    def _serve(self, raw: socket.socket) -> None:
        ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
        ctx.set_min_proto_version(SSL.TLS1_2_VERSION)
        ctx.set_max_proto_version(SSL.TLS1_2_VERSION)
        ctx.use_certificate_file(self.server)
        ctx.use_privatekey_file(self.server)
        conn = SSL.Connection(ctx, raw)
        conn.set_accept_state()
        try:  # blocking: pyOpenSSL raises WantReadError on a socket with a timeout
            conn.do_handshake()
            head = b""
            while b"\r\n\r\n" not in head:
                head += conn.recv(65536)
            self.requests += 1
            if self.ask:
                conn.set_verify(SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT, lambda *_: True)
            for _ in range(self.times):
                conn.renegotiate()
                conn.do_handshake()  # the HelloRequest
                raw.setblocking(False)  # the new handshake runs in reads, until it ends
                deadline = time.monotonic() + 5
                while conn.renegotiate_pending() and time.monotonic() < deadline:
                    try:
                        conn.recv(1)
                    except (SSL.WantReadError, SSL.WantWriteError):
                        time.sleep(0.01)
                raw.setblocking(True)
            body = f"{conn.total_renegotiations()} {conn.get_peer_certificate() is not None}".encode()
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
            time.sleep(0.3)
        except (SSL.Error, OSError):
            pass
        finally:
            raw.close()


def test_a_server_renegotiates_once(native, files):
    server = _Renegotiating(files)
    try:
        with Session(verify=False, timeout=10) as s:
            r = s.get(server.url())
    finally:
        server.close()
    assert (r.status_code, r.text, server.requests) == (200, "1 False", 1)


def test_a_server_that_asks_for_a_client_certificate_by_renegotiation(native, files):
    server = _Renegotiating(files, ask=True)
    try:
        with Session(verify=False, timeout=10, cert=files["client"]) as s:
            r = s.get(server.url())
    finally:
        server.close()
    assert (r.status_code, r.text, server.requests) == (200, "1 True", 1)


@pytest.mark.parametrize("case", ["no certificate", "second", "no extension", "declining profile"])
def test_a_renegotiation_that_fails_is_not_retried(native, files, case):
    # the server's handshake_failure for the missing certificate; tamamo's own
    # no_renegotiation for a second renegotiation, one that the JA3 string does not
    # offer, or one under a profile that renegotiates never (docs/limitations.md). Each
    # repeats on another connection: a TLSError of the read stage, once
    server = _Renegotiating(files, times=2 if case == "second" else 1, ask=case == "no certificate")
    extra = {"no extension": {"ja3_string": _NO_RENEGOTIATION},
             "declining profile": {"client_identifier": "okhttp4_android_13"}}.get(case, {})
    try:
        with Session(verify=False, timeout=10, retries=Retry(total=2, backoff=0), **extra) as s:
            with pytest.raises(tamamo.TLSError) as info:
                s.get(server.url())
    finally:
        server.close()
    error = info.value
    assert (error.stage, error.retryable, error.attempts, server.requests) == ("read", False, 1, 1), error
    wanted = "handshake failure" if case == "no certificate" else "no renegotiation"
    assert wanted in str(error)
