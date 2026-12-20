"""resolve= (a static host map) and dns= (DNS over HTTPS, or a DNS server): every
connection of the session finds its addresses through them. Offline: the servers are
local, the names under .test."""
from __future__ import annotations

import base64
import ipaddress
import os
import socket
import ssl
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

import tamamo
from tamamo import AsyncSession, Session, SessionConfigurationError

from test_okhttp import H1Server
from test_wire import _PEM


@pytest.fixture(scope="module")
def native():
    try:
        Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")
    return True


@pytest.fixture()
def server(native):
    s = H1Server()
    yield s
    s.close()


def _answer(query: bytes, names: dict[str, str]) -> bytes:
    """A DNS answer: the A record of a name in names, NOERROR without records for other
    types of it, NXDOMAIN for other names."""
    pos, labels = 12, []
    while query[pos]:
        labels.append(query[pos + 1:pos + 1 + query[pos]].decode())
        pos += 1 + query[pos]
    qtype = int.from_bytes(query[pos + 1:pos + 3], "big")
    question = query[12:pos + 5]
    name = ".".join(labels).lower()
    flags = 0x8180 | (query[2] & 1) << 8
    if name not in names:
        return query[:2] + (flags | 3).to_bytes(2, "big") + b"\x00\x01\x00\x00\x00\x00\x00\x00" + question
    records = b""
    if qtype == 1:
        records = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + ipaddress.IPv4Address(names[name]).packed
    return (query[:2] + flags.to_bytes(2, "big") + b"\x00\x01" + (1 if records else 0).to_bytes(2, "big")
            + b"\x00\x00\x00\x00" + question + records)


class DohServer:
    """DNS over HTTPS (RFC 8484) on 127.0.0.1: POST application/dns-message, GET ?dns=."""

    def __init__(self, names: dict[str, str]):
        self.names, self.seen = names, []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _reply(self, query: bytes):
                outer.seen.append((self.command, self.headers.get("Content-Type"), self.headers.get("Accept"), query[:2]))
                body = _answer(query, outer.names)
                self.send_response(200)
                self.send_header("Content-Type", "application/dns-message")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                self._reply(self.rfile.read(int(self.headers["Content-Length"])))

            def do_GET(self):
                encoded = parse_qs(urlsplit(self.path).query)["dns"][0]
                self._reply(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))

        fd, self._pem = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w") as fh:
            fh.write(_PEM)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self._pem)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        os.unlink(self._pem)


class UdpDns:
    def __init__(self, names: dict[str, str]):
        self.names, self.queries = names, 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                query, peer = self.sock.recvfrom(1500)
            except OSError:
                return
            self.queries += 1
            self.sock.sendto(_answer(query, self.names), peer)

    def close(self):
        self.sock.close()


def _host(request: bytes) -> bytes:
    return next(line for line in request.split(b"\r\n") if line.lower().startswith(b"host:"))


def test_resolve_options_checked():
    for bad in ({"a.test": "nope"}, {"a.test": []}, {"": "127.0.0.1"}, {"a.test:443": "127.0.0.1"},
                {"a.test": "fe80::1%eth0"}, ["a.test:127.0.0.1"], {"192.0.2.1": "127.0.0.1"},
                {"a..b": "127.0.0.1"}, {"a" * 64 + ".test": "127.0.0.1"}, {"b\u00fccher..example": "127.0.0.1"}):
        with pytest.raises(SessionConfigurationError):
            Session(resolve=bad)  # type: ignore[arg-type]
    for bad in ("dns.google", "http://8.8.8.8/dns-query", "8.8.8.8:0", "https://", 53, "8.8.8.8:+53", "8.8.8.8: 53"):
        with pytest.raises(SessionConfigurationError):
            Session(dns=bad)  # type: ignore[arg-type]
    s = Session(resolve={"Example.TEST.": "127.0.0.1", "b.test": ["::1", "[2001:db8::1]"]},
                dns="https://1.1.1.1/dns-query")
    assert s._core.resolve == {"example.test": ["127.0.0.1"], "b.test": ["::1", "2001:db8::1"]}
    assert s._core.dns == "https://1.1.1.1/dns-query"
    with pytest.raises(AttributeError, match="fixed"):
        s.resolve = {}
    # a name that is not ASCII: as the connection encodes it (UTS #46, not IDNA 2003's "fass.de")
    assert Session(resolve={"fa\u00df.de": "127.0.0.1"})._core.resolve == {"xn--fa-hia.de": ["127.0.0.1"]}
    for good in ("8.8.8.8", "8.8.8.8:5353", "udp://1.1.1.1", "UDP://1.1.1.1", "[::1]:53", "2001:db8::1",
                 "https://dns.test/q{?dns}"):
        assert Session(dns=good)._core.dns == good


def test_resolve_https_and_http(server):
    with Session(resolve={"tamamo.test": "127.0.0.1"}, verify=False, http_version="1.1", timeout=10) as s:
        assert s.get(f"https://tamamo.test:{server.port}/a").status_code == 200
    assert _host(server.requests[-1]) == f"Host: tamamo.test:{server.port}".encode()
    plain = H1Server(plain=True)
    try:
        with Session(resolve={"plain.test": ["127.0.0.1"]}, timeout=10) as s:
            assert s.get(f"http://plain.test:{plain.port}/b").status_code == 200
        assert _host(plain.requests[-1]) == f"Host: plain.test:{plain.port}".encode()
    finally:
        plain.close()


def test_resolve_per_session(server):
    """The native session cache tells sessions with different maps apart."""
    with Session(resolve={"first.test": "127.0.0.1"}, verify=False, http_version="1.1", timeout=10) as a, \
            Session(resolve={"second.test": "127.0.0.1"}, verify=False, http_version="1.1", timeout=10) as b:
        assert a.get(f"https://first.test:{server.port}/").status_code == 200
        assert b.get(f"https://second.test:{server.port}/").status_code == 200
        with pytest.raises(tamamo.RequestError):
            a.get(f"https://second.test:{server.port}/", timeout=5)


def test_dns_over_https(server):
    doh = DohServer({"doh.tamamo.test": "127.0.0.1"})
    try:
        # the DoH server's own name from resolve=
        dns = f"https://doh-server.test:{doh.port}/dns-query"
        with Session(dns=dns, resolve={"doh-server.test": "127.0.0.1"}, verify=False, http_version="1.1",
                     timeout=10) as s:
            assert s.get(f"https://doh.tamamo.test:{server.port}/c").status_code == 200
            with pytest.raises(tamamo.RequestError):
                s.get(f"https://missing.tamamo.test:{server.port}/", timeout=5)
        assert _host(server.requests[-1]) == f"Host: doh.tamamo.test:{server.port}".encode()
        assert {method for method, *_ in doh.seen} == {"POST"}
        assert all(kind == "application/dns-message" and accept == "application/dns-message" and qid == b"\0\0"
                   for _, kind, accept, qid in doh.seen)
        doh.seen.clear()
        with Session(dns=f"https://127.0.0.1:{doh.port}/dns-query{{?dns}}", verify=False, http_version="1.1",
                     timeout=10) as s:
            assert s.get(f"https://doh.tamamo.test:{server.port}/d").status_code == 200
        assert doh.seen and {method for method, *_ in doh.seen} == {"GET"}
    finally:
        doh.close()


def test_dns_server_and_async(server):
    udp = UdpDns({"udp.tamamo.test": "127.0.0.1"})

    async def main():
        async with AsyncSession(dns=f"127.0.0.1:{udp.port}", verify=False, http_version="1.1", timeout=10) as s:
            for _ in range(3):
                assert (await s.get(f"https://udp.tamamo.test:{server.port}/e")).status_code == 200

    try:
        import asyncio
        asyncio.run(main())
        assert udp.queries  # answers kept for a minute: not one query per request
        assert udp.queries <= 4
    finally:
        udp.close()


def test_resolve_proxy_name(server):
    """With a proxy, resolve= finds the proxy's own name; the target goes to the proxy."""
    from test_diagnostics import ConnectProxy
    proxy = ConnectProxy()
    try:
        with Session(proxy=f"http://proxy.test:{proxy.port}", resolve={"proxy.test": "127.0.0.1"},
                     verify=False, http_version="1.1", timeout=10) as s:
            assert s.get(f"https://127.0.0.1:{server.port}/f").status_code == 200
        assert proxy.seen
    finally:
        proxy.sock.close()


def test_resolve_websocket_and_describe(native):
    from test_websocket import WsServer
    for tls in (False, True):
        srv = WsServer(tls=tls)
        try:
            with Session(resolve={"ws.test": "127.0.0.1"}, verify=False, timeout=10) as s:
                with s.ws_connect(srv.url().replace("localhost", "ws.test")) as ws:
                    ws.send("hi")
                    assert ws.recv(timeout=5) == "hi"
        finally:
            srv.close()
    # describe() connects to its own local server only, like with a proxy
    for option in ({"resolve": {"x.test": "127.0.0.1"}}, {"dns": "https://dns.test/q"}):
        with pytest.raises(SessionConfigurationError, match="local server"):
            tamamo.describe("chrome_133", **option)


def test_resolve_http3(native):
    """HTTP/3 (the QUIC side of the race) finds its address through resolve= too."""
    import warnings
    from test_http3 import H3Server
    h3 = H3Server()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Session(resolve={"quic.test": "127.0.0.1"}, verify=False, timeout=8, http_version="3") as s:
                r = s.get(f"https://quic.test:{h3.port}/")
        assert r.status_code == 200 and r.used_protocol == "HTTP/3.0"
    finally:
        h3.close()
