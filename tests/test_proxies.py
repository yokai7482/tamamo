"""Proxies: authentication (Basic, Digest, NTLM), proxy settings from the environment,
no_proxy, the certificate of an https:// proxy, SOCKS4."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

import pytest

import tamamo
from tamamo import InvalidRequestError, ProxyError, Session, SessionConfigurationError
from tamamo._proxies import NoProxy, environ_proxies, no_proxy_host, with_scheme
from test_wire import _PEM


@pytest.fixture(scope="module")
def native():
    try:
        Session(timeout=10).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")


# a CA that signed nothing here: a verify= or proxy_verify= file that trusts none of the test servers
_UNRELATED_CA = """-----BEGIN CERTIFICATE-----
MIIBZzCCAQ2gAwIBAgIUIXAVw29Ldn7yRUejvhqFsnc5vM0wCgYIKoZIzj0EAwIw
KDEmMCQGA1UEAwwddGFtYW1vIHRlc3RzOiBhbiB1bnJlbGF0ZWQgQ0EwIBcNMjYw
MTAxMDAwMDAwWhgPMjEyNTEyMDgwMDAwMDBaMCgxJjAkBgNVBAMMHXRhbWFtbyB0
ZXN0czogYW4gdW5yZWxhdGVkIENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
EdmX+42F981u7/h5NWz/BmomFkvvzpskrjRvC1VzpnRlIEw2EmFgW8G0RwhZm+Lo
7yMoFALG4Cg6iYOGAbpDvaMTMBEwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQD
AgNIADBFAiBMRQgJOqT+fbsChrf6fWLTY6w9/pc5obUm7TtcEIIQUgIhAJSlRVPL
zqIeZkZPMDUo9P1bGImXEQ307v6jyYavxiQJ
-----END CERTIFICATE-----
"""


@pytest.fixture(scope="module")
def unrelated_ca(tmp_path_factory):
    path = tmp_path_factory.mktemp("ca") / "unrelated.pem"
    path.write_text(_UNRELATED_CA)
    return str(path)


@pytest.fixture(scope="module")
def pem():
    fd, path = tempfile.mkstemp(suffix=".pem")
    os.write(fd, _PEM.encode() if isinstance(_PEM, str) else _PEM)
    os.close(fd)
    yield path
    os.unlink(path)


def _tlsContext(pem: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)
    return ctx


# ---------------------------------------------------------------------------
# targets: http:// and https:// servers that echo the request
# ---------------------------------------------------------------------------

class Echo(BaseHTTPRequestHandler):
    seen: list[str] = []  # the paths of every request, in order

    def log_message(self, *args): pass

    def do_GET(self):
        Echo.seen.append(self.path)
        # as an HTTP proxy (an absolute URL), Echo is the server of every host name
        path = "/" + self.path.split("/", 3)[3] if self.path.startswith("http://") else self.path
        if path.startswith(("/redirect?to=", "/cookie-redirect?to=", "/slow-redirect?to=", "/raw-redirect?to=", "/?to=")):
            if path.startswith("/slow-redirect"):
                time.sleep(1)
            self.send_response(302)
            if path.startswith("/cookie-redirect"):
                self.send_header("Set-Cookie", "hop=1; Path=/")
            location = path.split("=", 1)[1]
            # raw-redirect: the Location unescaped, with what a URL does not carry as it is
            self.send_header("Location", unquote(location) if path.startswith("/raw-redirect") else location)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        cookie = path.startswith("/set-cookie?c=")  # the Set-Cookie as it is, in UTF-8
        # every value of a header that comes more than once, whatever its case: a request
        # with both "Authorization" and "authorization" shows both
        headers = {k.lower(): ", ".join(self.headers.get_all(k, [])) for k in self.headers.keys()}
        body = json.dumps({"path": path, "headers": headers}).encode()
        self.send_response(200)
        if cookie:
            self.send_header("Set-Cookie", unquote(path.split("=", 1)[1]).encode().decode("latin-1"))
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _serve(ctx: ssl.SSLContext | None):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Echo)
    if ctx is not None:
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


@pytest.fixture(scope="module")
def target():
    httpd = _serve(None)
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


@pytest.fixture(scope="module")
def tls_target(pem):
    httpd = _serve(_tlsContext(pem))
    yield f"https://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


# ---------------------------------------------------------------------------
# a proxy that asks for credentials: CONNECT and absolute-form requests
# ---------------------------------------------------------------------------

NT_HASH = bytes.fromhex("a4f49c406510bdcab6824ee7c30fd852")  # MD4(UTF-16LE("Password"))
_PARAM = re.compile(r'(\w+)=(?:"((?:[^"\\]|\\.)*)"|([^\s,]+))')


def _md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


def _utf16(text: str) -> bytes:
    return text.encode("utf-16-le")


def _field(msg: bytes, i: int) -> bytes:
    length, _, offset = struct.unpack_from("<HHI", msg, 12 + 8 * i)
    return msg[offset:offset + length]


def _ntlmChallenge(server_challenge: bytes) -> bytes:
    flags = 0x1 | 0x200 | 0x80000 | 0x800000  # Unicode, NTLM, extended security, target info
    info = b"\0\0\0\0"  # MsvAvEOL
    return (b"NTLMSSP\0" + struct.pack("<I", 2) + struct.pack("<HHI", 0, 0, 48) + struct.pack("<I", flags)
            + server_challenge + b"\0" * 8 + struct.pack("<HHI", len(info), len(info), 48) + info)


def _relay(a: socket.socket, b: socket.socket) -> None:
    def pump(src, dst):
        try:
            while data := src.recv(65536):
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try: s.close()
                except OSError: pass
    threading.Thread(target=pump, args=(b, a), daemon=True).start()
    pump(a, b)


class AuthProxy:
    """scheme: "basic", "digest", "ntlm", "ntlm+basic", "negotiate" (refuses every token, which
    goes to tokens) or None (no authentication).
    log: (method, target, scheme of Proxy-Authorization, connection number).
    peers: the common name of each connection's client certificate (None for none)."""

    def __init__(self, scheme: str | None = "basic", user: str = "user", password: str = "Password",
                 ctx: ssl.SSLContext | None = None):
        self.scheme, self.user, self.password, self.ctx = scheme, user, password, ctx
        self.log: list[tuple[str, str, str, int]] = []
        self.agents: list[str | None] = []  # the User-Agent of each request
        self.peers: list[str | None] = []
        self.tokens: list[bytes] = []
        self.conns = 0
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(32)
        threading.Thread(target=self._accept, daemon=True).start()

    @property
    def address(self) -> str:
        return f"127.0.0.1:{self.listener.getsockname()[1]}"

    def url(self, user: str | None = None, password: str | None = None) -> str:
        user = self.user if user is None else user
        password = self.password if password is None else password
        scheme = "https" if self.ctx else "http"
        return f"{scheme}://{quote(user, safe='')}:{quote(password, safe='')}@{self.address}"

    def close(self) -> None:
        self.listener.close()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            self.conns += 1
            threading.Thread(target=self._serve, args=(conn, self.conns), daemon=True).start()

    def _challenge(self) -> list[str]:
        if self.scheme == "basic": return ['Basic realm="proxy"']
        if self.scheme == "digest": return ['Digest realm="proxy", qop="auth", nonce="abc123", opaque="o"']
        if self.scheme == "ntlm": return ["Negotiate", "NTLM"]
        if self.scheme == "ntlm+basic": return ["Negotiate", "NTLM", 'Basic realm="proxy"']
        if self.scheme == "negotiate": return ["Negotiate"]
        return []

    def _reply407(self, conn, challenges: list[str]) -> None:
        head = "HTTP/1.1 407 Proxy Authentication Required\r\n"
        head += "".join(f"Proxy-Authenticate: {c}\r\n" for c in challenges)
        conn.sendall((head + "Content-Length: 4\r\n\r\n").encode() + b"deny")

    def _check(self, method: str, uri: str, auth: str, server_challenge: bytes) -> bool | str:
        kind, _, value = auth.partition(" ")
        kind = kind.lower()
        if kind == "basic" and "basic" in (self.scheme or ""):
            return value == base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        if kind == "digest" and self.scheme == "digest":
            p = {m[0]: m[1] if m[1] or not m[2] else m[2] for m in _PARAM.findall(value)}
            ha1 = _md5(f"{self.user}:proxy:{self.password}")
            ha2 = _md5(f"{method}:{p.get('uri')}")
            want = _md5(f"{ha1}:{p.get('nonce')}:{p.get('nc')}:{p.get('cnonce')}:auth:{ha2}")
            return p.get("response") == want and p.get("uri") == uri and p.get("opaque") == "o"
        if kind == "negotiate" and self.scheme == "negotiate":
            self.tokens.append(base64.b64decode(value))
            return False
        if kind == "ntlm" and "ntlm" in (self.scheme or ""):
            msg = base64.b64decode(value)
            if msg[8] == 1:
                return base64.b64encode(_ntlmChallenge(server_challenge)).decode()
            if msg[8] == 3:
                nt, domain, user = _field(msg, 1), _field(msg, 2).decode("utf-16-le"), _field(msg, 3).decode("utf-16-le")
                key = hmac.new(NT_HASH, _utf16(user.upper() + domain), "md5").digest()
                proof = hmac.new(key, server_challenge + nt[16:], "md5").digest()
                return nt[:16] == proof and f"{domain}\\{user}" == self.user
        return self.scheme is None

    def _serve(self, conn: socket.socket, number: int) -> None:
        try:
            if self.ctx is not None:
                conn = self.ctx.wrap_socket(conn, server_side=True)
                peer = conn.getpeercert()
                self.peers.append(dict(item[0] for item in peer["subject"])["commonName"] if peer else None)
            reader = conn.makefile("rb")
            server_challenge = os.urandom(8)
            while True:
                line = reader.readline()
                if not line:
                    return
                method, uri, _ = line.decode().split(" ", 2)
                headers: dict[str, str] = {}
                raw: list[bytes] = []
                while (h := reader.readline()) not in (b"\r\n", b"\n", b""):
                    name, _, value = h.decode().partition(":")
                    headers[name.strip().lower()] = value.strip()
                    if not name.lower().startswith("proxy-") and name.lower() != "connection":
                        raw.append(h)
                if int(headers.get("content-length") or 0):
                    reader.read(int(headers["content-length"]))
                auth = headers.get("proxy-authorization", "")
                self.log.append((method, uri, auth.partition(" ")[0], number))
                self.agents.append(headers.get("user-agent"))
                verdict = self._check(method, uri, auth, server_challenge)
                if isinstance(verdict, str):
                    self._reply407(conn, [f"NTLM {verdict}"])
                    continue
                if not verdict:
                    self._reply407(conn, self._challenge())
                    continue
                if method == "CONNECT":
                    host, port = uri.rsplit(":", 1)
                    up = socket.create_connection((host, int(port)))
                    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    return _relay(conn, up)
                parts = urlsplit(uri)
                up = socket.create_connection((parts.hostname, parts.port or 80))
                target = parts.path + (f"?{parts.query}" if parts.query else "")
                up.sendall(f"{method} {target} HTTP/1.1\r\n".encode() + b"".join(raw) + b"Connection: close\r\n\r\n")
                while chunk := up.recv(65536):
                    conn.sendall(chunk)
                up.close()
                return
        except (OSError, ssl.SSLError, ValueError):
            pass
        finally:
            try: conn.close()
            except OSError: pass


@pytest.fixture
def proxies():
    made: list[AuthProxy] = []

    def make(*args, **kwargs) -> AuthProxy:
        made.append(AuthProxy(*args, **kwargs))
        return made[-1]
    yield make
    for p in made:
        p.close()


def _sent(log) -> list[tuple[str, str]]:
    return [(method, scheme) for method, _, scheme, _ in log]


# on Windows, auto answers a proxy that offers Negotiate with it first, through SSPI, as
# Chrome does; these proxies refuse it, and NTLM follows
_AUTO_NEGOTIATE = [("CONNECT", "Negotiate")] if sys.platform == "win32" else []


# ---------------------------------------------------------------------------
# authentication
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("scheme, auth, sent, again", [
    ("basic", "basic", [("CONNECT", "Basic")], ["Basic"]),
    ("digest", "digest", [("CONNECT", ""), ("CONNECT", "Digest")], ["Digest"]),
    ("ntlm", "ntlm", [("CONNECT", "NTLM"), ("CONNECT", "NTLM")], ["NTLM", "NTLM"]),
    ("ntlm+basic", "auto", [("CONNECT", ""), *_AUTO_NEGOTIATE, ("CONNECT", "NTLM"), ("CONNECT", "NTLM")], ["NTLM", "NTLM"]),
    ("digest", "auto", [("CONNECT", ""), ("CONNECT", "Digest")], ["Digest"]),
    ("basic", "auto", [("CONNECT", ""), ("CONNECT", "Basic")], ["Basic"]),
])
def test_https_through_an_authenticating_proxy(native, proxies, tls_target, scheme, auth, sent, again):
    p = proxies(scheme, user="CORP\\user" if "ntlm" in scheme else "user")
    with Session(proxy=p.url(), proxy_auth=auth, verify=False, timeout=10) as s:
        r = s.get(f"{tls_target}/get")
        assert r.status_code == 200 and "proxy-authorization" not in r.json()["headers"]
        assert _sent(p.log) == sent
        if scheme == "ntlm":
            assert len({n for *_, n in p.log}) == 1  # the handshake on one connection
        # the scheme found is kept: the next connection answers right away
        p.log.clear()
        assert s.get(f"{tls_target}/get").status_code == 200
        assert [scheme for _, _, scheme, _ in p.log] == again


def test_digest_reuses_the_challenge_for_new_connections(native, proxies, tls_target):
    p = proxies("digest")
    with Session(proxy=p.url(), proxy_auth="digest", verify=False, timeout=10) as s:
        for _ in range(3):
            assert s.get(f"{tls_target}/get").status_code == 200
    assert _sent(p.log)[0] == ("CONNECT", "")
    assert all(scheme == "Digest" for _, scheme in _sent(p.log)[1:])


@pytest.mark.parametrize("scheme, auth, sent", [
    ("basic", "basic", [("GET", "Basic")]),
    ("digest", "digest", [("GET", ""), ("GET", "Digest")]),
    ("digest", "auto", [("GET", ""), ("GET", "Digest")]),
    ("basic", "auto", [("GET", ""), ("GET", "Basic")]),
    # NTLM authenticates a connection: http:// requests go through a CONNECT tunnel
    ("ntlm", "ntlm", [("CONNECT", "NTLM"), ("CONNECT", "NTLM")]),
    ("ntlm+basic", "auto", [("GET", ""), ("CONNECT", ""), *_AUTO_NEGOTIATE, ("CONNECT", "NTLM"), ("CONNECT", "NTLM")]),
])
def test_http_through_an_authenticating_proxy(native, proxies, target, scheme, auth, sent):
    p = proxies(scheme, user="CORP\\user" if "ntlm" in scheme else "user")
    with Session(proxy=p.url(), proxy_auth=auth, timeout=10) as s:
        r = s.get(f"{target}/get?x=1")
        assert r.status_code == 200
        assert r.json()["path"] == "/get?x=1" and "proxy-authorization" not in r.json()["headers"]
    assert _sent(p.log) == sent
    if sent[-1][0] == "GET":
        assert p.log[-1][1] == f"{target}/get?x=1"


def test_wrong_credentials(native, proxies, target, tls_target):
    p = proxies("digest")
    with Session(proxy=p.url(password="wr0ng-s3cret"), proxy_auth="digest", verify=False, timeout=10) as s:
        with pytest.raises(ProxyError, match="407.*the proxy rejected the credentials") as info:
            s.get(f"{tls_target}/get")
        assert "wr0ng-s3cret" not in str(info.value)
        # http:// requests: the proxy's 407 is the response, as with any client
        assert s.get(f"{target}/get").status_code == 407


def test_a_scheme_the_proxy_does_not_offer(native, proxies, tls_target):
    p = proxies("digest")
    with Session(proxy=p.url(), verify=False, timeout=10) as s:  # proxy_auth="basic"
        with pytest.raises(ProxyError, match="the proxy offers Digest; proxy_auth='basic'"):
            s.get(f"{tls_target}/get")
    p = proxies(None)
    p.scheme = "none"  # a 407 without Proxy-Authenticate
    with Session(proxy=p.url(), proxy_auth="auto", verify=False, timeout=10) as s:
        with pytest.raises(ProxyError, match="the proxy offers no authentication scheme"):
            s.get(f"{tls_target}/get")


def _ntlm_or_spnego(token: bytes) -> bool:
    """A Negotiate token of SSPI: SPNEGO's (a GSS-API InitialContextToken), or off a
    domain, where NTLM is Negotiate's only mechanism, a bare NTLM NEGOTIATE_MESSAGE."""
    return token[:1] == b"\x60" and b"\x06\x06\x2b\x06\x01\x05\x05\x02" in token or token[:9] == b"NTLMSSP\0\x01"


@pytest.mark.parametrize("credentials", [False, True])
def test_negotiate_through_the_system(native, proxies, tls_target, monkeypatch, credentials):
    # the proxy refuses every token; GSSAPI finds no Kerberos ticket
    monkeypatch.setenv("KRB5CCNAME", "FILE:" + os.path.join(tempfile.gettempdir(), "tamamo-no-such-ccache"))
    p = proxies("negotiate", user="CORP\\user")
    proxy = p.url() if credentials else f"http://{p.address}"
    with Session(proxy=proxy, proxy_auth="negotiate", verify=False, timeout=10) as s:
        with pytest.raises(ProxyError, match="407") as info:
            s.get(f"{tls_target}/get")
    assert info.value.retryable is False
    if sys.platform == "win32":
        # SSPI: the logged-on user's credentials, or the URL's, with the first CONNECT
        assert "the proxy rejected the credentials" in str(info.value)
        assert _sent(p.log) == [("CONNECT", "Negotiate")] and _ntlm_or_spnego(p.tokens[0])
    else:
        # GSSAPI takes the ticket cache's credentials only, and there is no ticket here
        want = "leave them out of the proxy URL" if credentials else r"Negotiate: gss_init_sec_context: |needs a GSSAPI library"
        assert re.search(want, str(info.value)), str(info.value)
        assert _sent(p.log) == [("CONNECT", "")] and not p.tokens


def test_auto_and_a_proxy_that_offers_negotiate(native, proxies, tls_target):
    p = proxies("negotiate", user="CORP\\user")
    with Session(proxy=p.url(), proxy_auth="auto", verify=False, timeout=10) as s:
        with pytest.raises(ProxyError) as info:
            s.get(f"{tls_target}/get")
    if sys.platform == "win32":
        # Negotiate first, through SSPI with the URL's credentials
        assert "the proxy rejected the credentials" in str(info.value)
        assert _sent(p.log) == [("CONNECT", ""), ("CONNECT", "Negotiate")]
    else:
        # GSSAPI cannot take the URL's credentials: auto does not answer Negotiate
        assert "the proxy offers Negotiate; proxy_auth='auto' answers Digest, NTLM, or Basic" in str(info.value)
        assert _sent(p.log) == [("CONNECT", "")]


def test_a_refused_login_or_proxy_certificate_is_not_retried(native, proxies, target, tls_target, pem):
    # the same credentials would be refused again, and failed logins can lock the account
    for scheme, url in (("digest", None), ("basic", None), ("ntlm", None), ("basic", "bare")):
        p = proxies(scheme, user="CORP\\user" if scheme == "ntlm" else "user")
        proxy = f"http://{p.address}" if url == "bare" else p.url(password="wr0ng")
        with Session(proxy=proxy, proxy_auth="auto", retries=3, verify=False, timeout=10) as s:
            with pytest.raises(ProxyError, match="407") as info:
                s.get(f"{tls_target}/get")
            assert not info.value.retryable
        assert len({n for *_, n in p.log}) <= 2, (scheme, url, p.log)  # one attempt
    p = proxies(None, ctx=_tlsContext(pem))
    with Session(proxy=f"https://{p.address}", retries=3, timeout=10) as s:
        for to in (f"{target}/get", f"{tls_target}/get"):
            with pytest.raises(ProxyError, match="the proxy's certificate") as info:
                s.get(to)
            assert not info.value.retryable
    assert p.conns == 2
    # a proxy that is not there is retried
    with Session(proxy=f"http://{p.address}", retries=1, timeout=10) as s:
        p.close()
        with pytest.raises(ProxyError) as info:
            s.get(f"{tls_target}/get")
        assert info.value.retryable


def test_connect_carries_the_requests_user_agent(native, proxies, tls_target):
    # as a browser's does; never Go's own "Go-http-client/1.1"
    p = proxies(None)
    with Session(proxy=f"http://{p.address}", verify=False, timeout=10) as s:
        s.get(f"{tls_target}/get")
    assert p.agents[-1].startswith("Mozilla/5.0") and "Chrome/" in p.agents[-1]
    for headers, want in (({"User-Agent": "test-agent/1"}, "test-agent/1"), ({"User-Agent": None}, None)):
        p = proxies("ntlm", user="CORP\\user")  # every CONNECT of the handshake
        with Session(proxy=p.url(), proxy_auth="ntlm", headers=headers, verify=False, timeout=10) as s:
            s.get(f"{tls_target}/get")
        assert p.agents == [want, want], p.agents


def test_proxy_auth_is_checked():
    with pytest.raises(SessionConfigurationError, match="proxy_auth must be one of"):
        Session(proxy_auth="kerberos")
    assert Session(proxy_auth="NTLM")._core.proxy_auth == "ntlm"
    assert Session(proxy_auth="Negotiate")._core.proxy_auth == "negotiate"


# ---------------------------------------------------------------------------
# the certificate of an https:// proxy
# ---------------------------------------------------------------------------

def test_the_https_proxy_certificate_is_checked(native, proxies, target, tls_target, pem, unrelated_ca):
    p = proxies(None, ctx=_tlsContext(pem))
    url = f"https://{p.address}"
    with Session(proxy=url, timeout=10) as s:
        for to in (f"{target}/get", f"{tls_target}/get"):
            with pytest.raises(ProxyError, match=r"the proxy's certificate: .*proxy_verify=False skips this check"):
                s.get(to)
    with Session(proxy=url, proxy_verify=False, timeout=10) as s:
        assert s.get(f"{target}/get").status_code == 200
    with Session(proxy=url, proxy_verify=pem, timeout=10) as s:  # trusts the proxy's CA
        assert s.get(f"{target}/get").status_code == 200
    # proxy_verify follows verify unless given
    with Session(proxy=url, verify=False, timeout=10) as s:
        assert s.get(f"{tls_target}/get").status_code == 200
    with Session(proxy=url, verify=False, proxy_verify=True, timeout=10) as s:
        with pytest.raises(ProxyError, match="the proxy's certificate"):
            s.get(f"{tls_target}/get")
    with Session(proxy=url, verify=False, proxy_verify=pem, timeout=10) as s:
        assert s.get(f"{tls_target}/get").status_code == 200
    # verify='ca.pem' covers the proxy too: its CAs, not the system roots, and proxy_auth is kept
    with Session(proxy=url, verify=pem, timeout=10) as s:
        assert s.get(f"{target}/get").status_code == 200
        assert s.get(f"{tls_target}/get").status_code == 200
    with Session(proxy=url, verify=pem, proxy_verify=True, timeout=10) as s:
        with pytest.raises(ProxyError, match="the proxy's certificate"):
            s.get(f"{tls_target}/get")
    with Session(proxy=f"https://user:pw@{p.address}", proxy_auth="ntlm", verify=unrelated_ca, timeout=10) as s:
        with pytest.raises(ProxyError, match="the proxy's certificate"):
            s.get(f"{tls_target}/get")


def test_proxy_verify_is_checked(native, tmp_path):
    with pytest.raises(SessionConfigurationError, match="proxy_verify: cannot read"):
        Session(proxy_verify=str(tmp_path / "missing.pem"))
    (tmp_path / "empty.pem").write_text("not a certificate")
    with pytest.raises(SessionConfigurationError, match="holds no PEM certificate"):
        Session(proxy_verify=tmp_path / "empty.pem")


# ---------------------------------------------------------------------------
# the servers' certificates: verify='ca.pem'
# ---------------------------------------------------------------------------

CHROME_JA3 = ("771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,"
              "0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17613-65037-21,4588-29-23-24,0")


@pytest.mark.parametrize("options", [{}, {"http_version": "1.1"}, {"http_version": "1.1", "keep_alpn": True,
                                                                 "client_identifier": "okhttp4_conscrypt"},
                                     {"client_identifier": "okhttp4_conscrypt"}, {"ja3_string": CHROME_JA3}],
                         ids=["default", "http1", "keep_alpn", "okhttp", "ja3"])
def test_verify_takes_a_ca_file(native, tls_target, pem, unrelated_ca, options):
    # the server's certificate must chain to a CA of the file, instead of the system roots
    with Session(timeout=10, **options) as s:
        with pytest.raises(tamamo.TLSError):
            s.get(f"{tls_target}/get")
    with Session(verify=pem, timeout=10, **options) as s:
        assert s.get(f"{tls_target}/get").status_code == 200
    with Session(verify=Path(unrelated_ca), timeout=10, **options) as s:
        with pytest.raises(tamamo.TLSError, match="certificate"):
            s.get(f"{tls_target}/get")


def test_verify_ca_file_covers_the_hops_of_another_route(native, proxies, target, tls_target, pem, unrelated_ca):
    # a redirect from a bypassed host goes through the proxy: that route checks with the same CAs
    p = proxies(None)
    start = tls_target.replace("127.0.0.1", "localhost")
    with Session(proxy=f"http://{p.address}", no_proxy="localhost", verify=pem, timeout=10) as s:
        assert s.get(f"{start}/redirect?to={tls_target}/get").json()["path"] == "/get"
    assert [m for m, *_ in p.log] == ["CONNECT"]
    # and with a file without the server's CA, the hop fails: http:// first (no check), then
    # through the proxy to https://
    with Session(proxy=f"http://{p.address}", no_proxy="127.0.0.1", verify=unrelated_ca, timeout=10) as s:
        with pytest.raises(tamamo.TLSError):
            s.get(f"{target}/redirect?to={start}/get")


def test_verify_ca_file_is_read_once(native, tls_target, pem, unrelated_ca, tmp_path):
    # the CAs are read when the session is created: a file changed or removed later changes nothing
    ca = tmp_path / "ca.pem"
    ca.write_text(Path(pem).read_text())
    with Session(verify=ca, timeout=10) as s:
        ca.write_text(_UNRELATED_CA)
        assert s.get(f"{tls_target}/get").status_code == 200
        ca.unlink()
        s.reset_connection()
        assert s.get(f"{tls_target}/get").status_code == 200
        assert s.get(f"{tls_target}/get", proxy="").status_code == 200  # a session of its own
    # Notepad's UTF-8 BOM before the first certificate: every certificate of the file counts
    ca.write_bytes(b"\xef\xbb\xbf" + Path(pem).read_bytes() + _UNRELATED_CA.encode())
    with Session(verify=ca, timeout=10) as s:
        assert s.get(f"{tls_target}/get").status_code == 200


def test_verify_is_never_turned_off_by_a_path(native, tls_target, unrelated_ca):
    # a path object that is false must not turn the check off (verify=bool(path) did)
    class FalsePath(os.PathLike):
        def __fspath__(self): return unrelated_ca
        def __bool__(self): return False
    with Session(verify=FalsePath(), timeout=10) as s:
        with pytest.raises(tamamo.TLSError):
            s.get(f"{tls_target}/get")


def test_verify_is_checked(native, tmp_path):
    for value in (None, 0, b"ca.pem"):
        with pytest.raises(SessionConfigurationError, match="verify must be True, False or the path of a PEM CA file"):
            Session(verify=value)
    with pytest.raises(SessionConfigurationError, match="verify: cannot read"):
        Session(verify=str(tmp_path / "missing.pem"))
    (tmp_path / "empty.pem").write_text("not a certificate")
    with pytest.raises(SessionConfigurationError, match="verify: .* holds no PEM certificate"):
        Session(verify=tmp_path / "empty.pem")
    # checked by the code that reads it for the requests, not by a search for the header line
    (tmp_path / "garbage.pem").write_text("-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n")
    with pytest.raises(SessionConfigurationError, match="verify: .* holds no PEM certificate"):
        Session(verify=tmp_path / "garbage.pem")
    (tmp_path / "half.pem").write_text(_UNRELATED_CA + "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    with pytest.raises(SessionConfigurationError, match="verify: .* holds a certificate that cannot be read"):
        Session(verify=tmp_path / "half.pem")
    with pytest.raises(SessionConfigurationError, match="verify: the path is empty"):
        Session(verify="")
    with pytest.raises(SessionConfigurationError, match="is a directory"):
        Session(verify=tmp_path)


# ---------------------------------------------------------------------------
# the environment and no_proxy
# ---------------------------------------------------------------------------

def test_environ_proxies():
    env = {"HTTP_PROXY": "http://upper:1", "http_proxy": "http://lower:1", "HTTPS_PROXY": "p:3128",
           "ALL_PROXY": "socks5://s:1080", "no_proxy": "localhost", "FTP_PROXY": "http://ftp:1"}
    assert environ_proxies(env) == {"http": ("http://lower:1", "http_proxy"), "https": ("p:3128", "HTTPS_PROXY"),
                                    "all": ("socks5://s:1080", "ALL_PROXY"), "no": ("localhost", "no_proxy")}
    # an empty lowercase variable switches the uppercase one off
    assert environ_proxies({"HTTPS_PROXY": "http://p:1", "https_proxy": ""}) == {}
    # CGI: HTTP_PROXY can come from a request's Proxy: header (httpoxy)
    assert environ_proxies({"HTTP_PROXY": "http://evil:1", "REQUEST_METHOD": "GET"}) == {}
    assert environ_proxies({"http_proxy": "http://p:1", "REQUEST_METHOD": "GET"}) == {"http": ("http://p:1", "http_proxy")}
    assert with_scheme("proxy:3128") == "http://proxy:3128" and with_scheme("socks5://p:1") == "socks5://p:1"


@pytest.mark.parametrize("rules, url, bypass", [
    ("*", "https://anything/", True),
    ("example.com", "https://example.com/", True),
    ("example.com", "https://api.example.com/", True),
    (".example.com", "https://example.com/", True),
    ("*.example.com", "https://a.b.example.com/", True),
    ("example.com", "https://notexample.com/", False),
    ("example.com:8443", "https://example.com:8443/", True),
    ("example.com:8443", "https://example.com/", False),
    ("example.com:443", "https://example.com/", True),
    ("10.0.0.0/8, 192.168.1.1", "http://10.20.30.40/", True),
    ("10.0.0.0/8 192.168.1.1", "http://192.168.1.1:8080/", True),
    ("10.0.0.0/8", "http://11.0.0.1/", False),
    ("::1", "http://[::1]:8080/", True),
    ("[fe80::]/10", "http://[fe80::1%25eth0]/", True),
    ("[::1]:8080", "http://[::1]:8080/", True),
    ("[::1]:8080", "http://[::1]/", False),
    ("LOCALHOST", "http://localhost./", True),
    ("10.0.0.0/8", "http://10.example/", False),
    ("", "http://example.com/", False),
    ("localhost:", "http://localhost:8080/", True),
    ("example.com", "http://[::1/x", False),
    # an internationalized name matches in either form (native/route_test.go has the same cases)
    ("b\u00fccher.example", "http://xn--bcher-kva.example/", True),
    ("xn--bcher-kva.example", "http://B\u00dcCHER.example/", True),
    ("xn--bcher-kva.example", "http://www.bu\u0308cher.example./", True),
    ("xn--bcher-kva.example", "http://b%C3%BCcher.example/", True),
    ("b\u00fccher.example", "http://bucher.example/", False),
    # the name the transport connects to: IDNA maps the compatibility forms (UTS #46)
    ("\u0130stanbul.example", "http://\u0130STANBUL.example/", True),
    ("\u0130stanbul.example", "http://istanbul.example/", False),  # xn--istanbul-o0e is another domain
    ("example.com", "http://\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.com/", True),
    ("\u3002example.com", "http://a.example.com/", True),
    ("*\uff0eexample.com", "http://example.com/", True),
    ("10.0.0.0/8", "http://10\uff0e0\uff0e0\uff0e1/", True),
    ("[fe80::]/10", "http://[fe80::1%25eth\u00fc]/", True),
    # an address with full-width digits is that address, as in a URL
    ("\uff11\uff12\uff17.0.0.1", "http://127.0.0.1/", True),
    ("\uff11\uff12\uff17.0.0.0/\uff18", "http://127.9.9.9/", True),
    ("\uff11\uff12\uff17\uff0e0.0.1:\uff18\uff10", "http://127.0.0.1:80/", True),
])
def test_no_proxy_rules(rules, url, bypass):
    assert NoProxy(rules).matches(url) is bypass


# the same table is in native/route_test.go (TestNoProxyHost): a name that is not ASCII goes
# through the native library, so this checks that path too
@pytest.mark.parametrize("host, canonical", [
    ("B\u00fccher.Example.", "xn--bcher-kva.example"),
    ("xn--bcher-kva.example", "xn--bcher-kva.example"),
    ("XN--BCHER-KVA.example", "xn--bcher-kva.example"),
    ("STRA\u1e9eE.de", "xn--strae-oqa.de"),
    ("\u00df.de", "xn--zca.de"),
    ("\u0130stanbul.example", "xn--istanbul-o0e.example"),
    ("\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.com", "example.com"),
    ("10\uff0e0\uff0e0\uff0e1", "10.0.0.1"),
    ("b\u00fccher\u3002example", "xn--bcher-kva.example"),
    ("\u4f8b\u3048.\u30c6\u30b9\u30c8", "xn--r8jz45g.xn--zckzah"),
    ("bu\u0308cher.example", "xn--bcher-kva.example"),
    ("ascii.EXAMPLE..", "ascii.example"),
    ("a.b\u00fccher.xn--abc", "a.b\u00fccher.xn--abc"),  # IDNA rejects xn--abc: the name as it is
    ("\u00c4\u00d6\u00dc.\u00fc", "xn--4ca0bs.xn--tda"),
])
def test_no_proxy_host(host, canonical):
    assert no_proxy_host(host) == canonical


def test_no_proxy_host_reads_the_name_as_the_payload_does():
    # a lone surrogate reaches the native side as U+FFFD, in this call and in a request's URL
    assert no_proxy_host("\ud800x.example") == "\ufffdx.example"


def test_no_proxy_rules_are_checked():
    for bad in ("[::1", "example.com:http", "host:0", ":80", "10.0.0.0/33", "example.com/24"):
        with pytest.raises(ValueError, match="no_proxy entry"):
            NoProxy(bad)
    with pytest.raises(SessionConfigurationError, match="no_proxy entry"):
        Session(no_proxy="host:99999")
    assert NoProxy(["a.com", "b.com, c.com"]).matches("http://c.com/")


def test_proxies_from_the_environment(native, proxies, monkeypatch, target, tls_target):
    plain, secure = proxies(None), proxies(None)
    monkeypatch.setenv("HTTP_PROXY", f"http://{plain.address}")
    monkeypatch.setenv("HTTPS_PROXY", secure.address)  # no scheme: an HTTP proxy
    with Session(verify=False, timeout=10) as s:
        assert s.get(f"{target}/get").status_code == 200
        assert s.get(f"{tls_target}/get").status_code == 200
    assert _sent(plain.log) == [("GET", "")] and _sent(secure.log) == [("CONNECT", "")]
    plain.log.clear(); secure.log.clear()

    with Session(verify=False, trust_env=False, timeout=10) as s:  # the environment ignored
        s.get(f"{target}/get"); s.get(f"{tls_target}/get")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    with Session(verify=False, timeout=10) as s:  # bypassed
        s.get(f"{target}/get"); s.get(f"{tls_target}/get")
    assert plain.log == [] and secure.log == []

    # an explicit proxy wins over the environment, and NO_PROXY does not apply to it
    explicit = proxies(None)
    with Session(proxy=f"http://{explicit.address}", verify=False, timeout=10) as s:
        s.get(f"{tls_target}/get")
        s.get(f"{tls_target}/get", proxy="")  # direct
    assert _sent(explicit.log) == [("CONNECT", "")] and secure.log == []
    # no_proxy= applies to an explicit proxy
    with Session(proxy=f"http://{explicit.address}", no_proxy="127.0.0.1", verify=False, timeout=10) as s:
        s.get(f"{tls_target}/get")
    assert len(explicit.log) == 1


def test_all_proxy_and_lowercase_names(native, proxies, monkeypatch, tls_target):
    p = proxies(None)
    monkeypatch.setenv("all_proxy", f"http://{p.address}")
    with Session(verify=False, timeout=10) as s:
        assert s.get(f"{tls_target}/get").status_code == 200
    assert _sent(p.log) == [("CONNECT", "")]


def test_a_bad_proxy_variable_names_itself(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "ftp://user:s3cret@proxy:21")
    with pytest.raises(SessionConfigurationError, match=r"HTTPS_PROXY .*unsupported scheme 'ftp'.*trust_env=False") as info:
        Session()
    assert "s3cret" not in str(info.value)
    Session(trust_env=False).close()
    Session(proxy="").close()  # proxy="": no proxy, the environment is not read
    monkeypatch.delenv("HTTPS_PROXY")
    monkeypatch.setenv("NO_PROXY", "host:99999")
    Session().close()  # without a proxy variable, NO_PROXY cannot matter
    monkeypatch.setenv("HTTP_PROXY", "http://proxy:3128")
    with pytest.raises(SessionConfigurationError, match=r"NO_PROXY entry 'host:99999'.*trust_env=False ignores it"):
        Session()


def test_a_redirect_takes_the_route_of_its_url(native, proxies, target):
    # no_proxy is checked again for every hop, as requests, httpx and curl do
    p = proxies(None)
    port = urlsplit(target).port
    direct, proxied = f"http://localhost:{port}", f"http://127.0.0.1:{port}"
    with Session(proxy=f"http://{p.address}", no_proxy="localhost", timeout=10) as s:
        r = s.get(f"{direct}/redirect?to={proxied}/get")  # direct, then through the proxy
        assert r.status_code == 200 and r.json()["path"] == "/get" and len(r.history) == 1
        assert [(m, uri) for m, uri, *_ in p.log] == [("GET", f"{proxied}/get")]
        p.log.clear()
        r = s.get(f"{proxied}/redirect?to={direct}/redirect?to={proxied}/get")  # proxy, direct, proxy
        assert r.status_code == 200 and len(r.history) == 2
        assert [uri for _, uri, *_ in p.log] == [f"{proxied}/redirect?to={direct}/redirect?to={proxied}/get",
                                                 f"{proxied}/get"]
        p.log.clear()
        # the cookie a hop sets goes to the next one on the other route (cookies do not
        # depend on the port), and into the jar
        other = _serve(None)
        try:
            otherUrl = f"http://127.0.0.1:{other.server_address[1]}"
            with Session(proxy=f"http://{p.address}", no_proxy=f"127.0.0.1:{port}", timeout=10) as s2:
                r = s2.get(f"{proxied}/cookie-redirect?to={otherUrl}/get")
                assert r.json()["headers"].get("cookie") == "hop=1" and s2.cookies.get("hop") == "1"
            assert [uri for _, uri, *_ in p.log] == [f"{otherUrl}/get"]
        finally:
            other.shutdown()
        p.log.clear()
        # a request with its own proxy= keeps it for every hop
        s.get(f"{proxied}/redirect?to={direct}/get", proxy=f"http://{p.address}")
        assert [uri for _, uri, *_ in p.log] == [f"{proxied}/redirect?to={direct}/get", f"{direct}/get"]
        p.log.clear()
        s.get(f"{direct}/redirect?to={proxied}/get", allow_redirects=False)
        assert p.log == []
        routes = s._core._redirectRoutes()
        assert routes is not None and set(routes["routes"]) == {"", f"http://{p.address}"}
        assert all(entry["sessionId"] in s._core._nativeIds() for entry in routes["routes"].values())


@pytest.mark.parametrize("scheme", ["digest", "ntlm"])
def test_a_redirect_to_the_proxy_answers_its_challenge(native, proxies, target, scheme):
    # the first hop goes direct, so the proxy options reach the session of the second
    p = proxies(scheme)
    if scheme == "ntlm": p.user = "CORP\\user"
    port = urlsplit(target).port
    with Session(proxy=p.url(), proxy_auth=scheme, no_proxy="localhost", timeout=10) as s:
        r = s.get(f"http://localhost:{port}/redirect?to=http://127.0.0.1:{port}/get")
    assert r.status_code == 200 and r.json()["path"] == "/get"
    assert p.log and p.log[-1][2].lower() == scheme


def test_a_redirect_to_another_scheme_takes_its_proxy(native, proxies, monkeypatch, target, tls_target):
    plain, secure = proxies(None), proxies(None)
    monkeypatch.setenv("HTTP_PROXY", f"http://{plain.address}")
    monkeypatch.setenv("HTTPS_PROXY", f"http://{secure.address}")
    with Session(verify=False, timeout=10) as s:
        r = s.get(f"{target}/redirect?to={tls_target}/get")
        assert r.status_code == 200 and len(r.history) == 1
        assert _sent(plain.log) == [("GET", "")] and _sent(secure.log) == [("CONNECT", "")]
        # with HTTPS_PROXY only, http:// goes direct
        monkeypatch.delenv("HTTP_PROXY")
        plain.log.clear(); secure.log.clear()
    with Session(verify=False, timeout=10) as s:
        r = s.get(f"{tls_target}/redirect?to={target}/get")
        assert r.status_code == 200 and r.json()["path"] == "/get"
        assert _sent(secure.log) == [("CONNECT", "")] and plain.log == []


def test_a_redirect_to_a_route_that_cannot_carry_the_request(native, proxies, monkeypatch, target, tls_target):
    # HTTP/3 needs UDP, which an HTTP proxy does not tunnel: a redirect to an https:// URL
    # through one raises SessionConfigurationError, as the same request to that URL
    # does, before anything is sent
    p = proxies(None)
    port = urlsplit(target).port
    monkeypatch.setenv("HTTPS_PROXY", f"http://{p.address}")
    monkeypatch.setenv("NO_PROXY", "localhost")
    with Session(http_version="3", verify=False, timeout=10) as s:
        with pytest.raises(SessionConfigurationError, match=r"redirect to https://127\.0\.0\.1:\d+/get: HTTP/3 for an "
                           r"https:// URL through the http:// proxy.*comes from HTTPS_PROXY;"):
            s.get(f"http://localhost:{port}/redirect?to={tls_target}/get")
    assert p.log == []
    # the same URL in HTTP_PROXY: an http:// hop goes through it (HTTP/3 never carries
    # http://), and the hint names the variable that https:// URLs take
    monkeypatch.setenv("HTTP_PROXY", f"http://{p.address}")
    with Session(http_version="3", verify=False, timeout=10) as s:
        r = s.get(f"http://localhost:{port}/redirect?to=http://127.0.0.1:{port}/get")
        assert r.status_code == 200 and r.json()["path"] == "/get" and _sent(p.log) == [("GET", "")]
        p.log.clear()
        with pytest.raises(SessionConfigurationError, match=r"\(the proxy comes from HTTPS_PROXY;"):
            s.get(f"http://localhost:{port}/redirect?to={tls_target}/get")
    assert p.log == []
    # ALL_PROXY when HTTPS_PROXY is not set
    monkeypatch.delenv("HTTPS_PROXY")
    monkeypatch.setenv("ALL_PROXY", f"http://{p.address}")
    with Session(http_version="3", verify=False, timeout=10) as s:
        with pytest.raises(SessionConfigurationError, match=r"\(the proxy comes from ALL_PROXY;"):
            s.get(f"http://localhost:{port}/redirect?to={tls_target}/get")
    assert p.log == []


def test_an_http3_session_sends_http_requests_through_a_proxy_without_udp(native, proxies, target, tls_target):
    # HTTP/3 never carries http://: through an HTTP proxy, which tunnels TCP only, an
    # HTTP/3 session sends its http:// requests as it does without a proxy, over
    # HTTP/1.1; an https:// request, or a redirect to one, raises before it is sent
    p = proxies(None)
    with Session(http_version="3", proxy=f"http://{p.address}", verify=False, timeout=10) as s:
        r = s.get(f"{target}/get")
        assert r.status_code == 200 and r.used_protocol.startswith("HTTP/1.") and _sent(p.log) == [("GET", "")]
        p.log.clear()
        with pytest.raises(SessionConfigurationError, match=r"^HTTP/3 for an https:// URL through the http:// proxy: "
                                                            r"QUIC needs UDP"):
            s.get(f"{tls_target}/get")
        with pytest.raises(SessionConfigurationError, match=r"^redirect to https://127\.0\.0\.1:\d+/get: HTTP/3 "
                                                            r"for an https:// URL through the http:// proxy"):
            s.get(f"{target}/redirect?to={tls_target}/get")
        assert _sent(p.log) == [("GET", "")]  # the first hop only
        # wss:// is no URL that a session sends: the scheme is the error, not the route
        with pytest.raises(InvalidRequestError, match="unsupported URL scheme 'wss'"):
            s.get("WSS://127.0.0.1:1/")
        with pytest.raises(tamamo.RequestError) as info:
            s.get(f"{target}/redirect?to=wss://127.0.0.1:1/x")
        assert not isinstance(info.value, SessionConfigurationError)
    p.log.clear()
    # the request's proxy= carries every hop: the same
    with Session(http_version="3", verify=False, timeout=10) as s:
        assert s.get(f"{target}/get", proxy=f"http://{p.address}").status_code == 200
        with pytest.raises(SessionConfigurationError, match="QUIC needs UDP"):
            s.get(f"{tls_target}/get", proxy=f"http://{p.address}")
        with pytest.raises(SessionConfigurationError, match=r"^redirect to https://"):
            s.get(f"{target}/redirect?to={tls_target}/get", proxy=f"http://{p.address}")
        assert _sent(p.log) == [("GET", ""), ("GET", "")]
    # a SOCKS4 or an https:// proxy tunnels TCP only too; the session is created
    for scheme in ("socks4", "socks4a", "https", "HTTP"):
        with Session(http_version="3", proxy=f"{scheme}://127.0.0.1:1") as s:
            with pytest.raises(SessionConfigurationError,
                               match=f"HTTP/3 for an https:// URL through the {scheme.lower()}:// proxy"):
                s.get("https://127.0.0.1:1/")


@pytest.mark.parametrize("name", ["Proxy-Authorization", "proxy-authorization", "PROXY-AUTHORIZATION"])
def test_the_callers_proxy_authorization_reaches_only_a_forwarding_proxy(native, proxies, target, tls_target, name):
    # the header is for an HTTP proxy that forwards an http:// request on the first hop;
    # a tunnel would carry it to the server, a redirect to another host or proxy
    # (CVE-2023-32681 in requests); any spelling of the name
    secret = {name: "Bearer s3cret"}
    port, tls_port = urlsplit(target).port, urlsplit(tls_target).port
    p = proxies(None)
    with Session(proxy=f"http://{p.address}", no_proxy="localhost", headers=secret, verify=False, timeout=10) as s:
        assert s.get(f"{target}/get").status_code == 200
        assert p.log[-1][2] == "Bearer"  # forwarded: the proxy has it
        p.log.clear()
        r = s.get(f"{tls_target}/get")  # CONNECT
        assert "proxy-authorization" not in r.json()["headers"] and p.log[-1][2] == ""
        p.log.clear()
        s.get(f"{target}/redirect?to=http://127.0.0.1:{port}/get")  # the same route
        assert [scheme for _, _, scheme, _ in p.log] == ["Bearer", ""]
        p.log.clear()
        r = s.get(f"{target}/redirect?to=http://localhost:{port}/get")  # proxy, then direct
        assert r.json()["path"] == "/get" and "proxy-authorization" not in r.json()["headers"]
        assert len(p.log) == 1
        r = s.get(f"{target}/redirect?to=https://localhost:{tls_port}/get")  # proxy, then direct https
        assert r.json()["path"] == "/get" and "proxy-authorization" not in r.json()["headers"]
    with Session(headers=secret, verify=False, timeout=10) as s:  # no proxy
        for url in (f"{target}/get", f"{tls_target}/get"):
            assert "proxy-authorization" not in s.get(url).json()["headers"]
    # the proxy URL's credentials answer the proxy, NTLM through a tunnel
    p = proxies("ntlm", user="CORP\\user")
    with Session(proxy=p.url(), proxy_auth="ntlm", headers=secret, timeout=10) as s:
        r = s.get(f"{target}/get")
        assert r.status_code == 200 and "proxy-authorization" not in r.json()["headers"]
    p = proxies("basic")
    with Session(proxy=p.url(), headers=secret, timeout=10) as s:
        assert s.get(f"{target}/get").status_code == 200
        assert p.log[-1][2] == "Basic"


def test_a_redirect_session_built_after_reset_connection_is_closed(native, proxies, target, monkeypatch):
    # the first hop is slow; reset_connection() retires the redirect route's session id
    # before the redirect builds that session, so the request closes it when it ends
    p = proxies(None)
    port = urlsplit(target).port
    monkeypatch.setenv("HTTP_PROXY", f"http://{p.address}")
    monkeypatch.setenv("NO_PROXY", "localhost")
    with Session(timeout=10) as s:
        routeId = s._core._sessionIdFor(f"http://{p.address}")
        reset = threading.Timer(0.3, s.reset_connection)
        reset.start()
        r = s.get(f"http://localhost:{port}/slow-redirect?to=http://127.0.0.1:{port}/get")
        reset.join()
        assert r.status_code == 200 and len(p.log) == 1  # the redirect took the proxy
        assert routeId not in s._core._nativeIds()
        assert routeId not in tamamo._debugStats()["sessions"]


def test_redirect_route_details():
    # no_proxy="*": every URL goes direct, so no redirect needs another route
    with Session(proxy="http://127.0.0.1:9", no_proxy="*") as s:
        assert s._core._redirectRoutes() is None
    # a zone id is left out: matches() ignores it, and the native side cannot parse it
    assert NoProxy("fe80::1%eth0 example.com:8080").payload() == {
        "everything": False, "rules": [{"net": "fe80::1/128", "port": 0}, {"domain": "example.com", "port": 8080}]}
    assert NoProxy("*.B\u00dcCHER.example")._parse("b\u00fccher.example") == ("domain", "xn--bcher-kva.example", None)
    assert NoProxy("B\u00fccher.example").payload()["rules"] == [{"domain": "xn--bcher-kva.example", "port": 0}]
    with pytest.raises(SessionConfigurationError, match="invalid percent-escape") as caught:
        Session(proxy="http://user:p%zz@127.0.0.1:3128")
    assert "p%zz" not in str(caught.value)


@pytest.mark.parametrize("password, char, hint", [("S3cr/et", "'/'", "%2F"), ("S3cr3t Pw", "a space", "%20"),
                                                  ("p<ss>", "'<'", "%3C"), ("S3c{r|et", "'{'", "%7B"),
                                                  ("pw#1", "'#'", "%23")])
def test_a_proxy_password_that_a_url_cannot_carry(monkeypatch, password, char, hint):
    # refused when the session is created, not at the first request, and never shown
    for scheme in ("http", "socks5"):
        with pytest.raises(SessionConfigurationError, match=f"holds {re.escape(char)}; write it as {hint}$") as caught:
            Session(proxy=f"{scheme}://user:{password}@127.0.0.1:3128")
        assert password not in str(caught.value) and "***@127.0.0.1:3128" in str(caught.value)
    monkeypatch.setenv("HTTPS_PROXY", f"http://user:{password}@127.0.0.1:3128")
    with pytest.raises(SessionConfigurationError) as caught:
        Session()
    assert password not in str(caught.value)
    with pytest.raises(SessionConfigurationError, match=r"a backslash; write it as %5C \(DOMAIN\\user as DOMAIN%5Cuser\)"):
        Session(proxy="http://CORP\\user:pw@127.0.0.1:3128")
    Session(proxy=f"http://CORP%5Cuser:{quote(password, safe='')}@127.0.0.1:3128").close()


def test_a_proxy_user_name_with_an_at_sign(native, proxies, tls_target):
    # user@domain, as NTLM takes it: the user info ends at the last @, as in Go and urllib
    p = proxies("basic", user="user@corp", password="p@ss")
    with Session(proxy=p.url().replace("%40", "@"), verify=False, timeout=10) as s:
        assert s.get(f"{tls_target}/get").status_code == 200
    with pytest.raises(ProxyError) as caught:
        with Session(proxy="http://user@corp:p@ss@127.0.0.1:1", timeout=5) as s:
            s.get(f"{tls_target}/get")
    assert "p@ss" not in str(caught.value) and "corp" not in str(caught.value)


def test_a_malformed_url_with_an_environment_proxy(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("NO_PROXY", "example.com")
    with Session(timeout=5) as s:
        with pytest.raises(InvalidRequestError):
            s.get("http://[::1/x")


def test_auth_words_in_messages_are_not_redacted():
    from tamamo import _redact
    for text in ("the proxy sent an NTLM challenge without a Negotiate message",
                 "the proxy closed the connection during NTLM authentication",
                 "the proxy closed the connection during Negotiate authentication",
                 "the proxy sent a Negotiate token before the client's",
                 "the proxy offers Negotiate; proxy_auth='auto' answers Digest, NTLM, or Basic",
                 "the proxy offers Basic; proxy_auth='auto' answers Digest, NTLM, or Basic"):
        assert _redact(text) == text
    assert _redact("Proxy-Authorization: Basic dXNlcjpwYXNz") == "Proxy-Authorization: Basic ***"
    assert _redact("NTLM TlRMTVNTUAABAAAAB4IIog==") == "NTLM ***"
    # a token of lower-case letters only, or one that starts with a word of the list
    assert _redact("Bearer abcdefghijklmnopqrstuvwxyz") == "Bearer ***"
    assert _redact("authorization: bearer a.b.c-d") == "authorization: bearer ***"
    assert _redact("Bearer theverylongtoken") == "Bearer ***"


def test_an_environment_proxy_that_cannot_carry_the_request(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    with Session(http_version="3", timeout=5) as s:
        with pytest.raises(SessionConfigurationError, match=r"the proxy comes from HTTPS_PROXY; trust_env=False ignores it"):
            s.get("https://example.test/")


# ---------------------------------------------------------------------------
# SOCKS4
# ---------------------------------------------------------------------------

class Socks4:
    def __init__(self):
        self.log: list[tuple[str, str, int]] = []  # (user ID, host, port)
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        threading.Thread(target=self._accept, daemon=True).start()

    @property
    def address(self) -> str:
        return f"127.0.0.1:{self.listener.getsockname()[1]}"

    def _accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        reader = conn.makefile("rb")
        try:
            version, command, port = struct.unpack(">BBH", reader.read(4))
            ip = reader.read(4)
            user = b"".join(iter(lambda: reader.read(1), b"\0")).decode()
            host = socket.inet_ntoa(ip)
            if ip[:3] == b"\0\0\0" and ip[3]:
                host = b"".join(iter(lambda: reader.read(1), b"\0")).decode()
            self.log.append((user, host, port))
            up = socket.create_connection((host, port))
            conn.sendall(b"\0\x5a" + b"\0" * 6)
            _relay(conn, up)
        except OSError:
            conn.close()

    def close(self):
        self.listener.close()


def test_a_host_name_that_is_not_ascii_is_dialed_in_one_form(native, target, tls_target):
    # every transport connects to the name that IDNA (UTS #46) makes, as requests sends it:
    # ｌｏｃａｌｈｏｓｔ is localhost directly, through a proxy and on a redirect, so the
    # connection, its certificate name, cookies and no_proxy all see one name
    wide = "\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54"
    port, tlsPort = (int(url.rsplit(":", 1)[1]) for url in (target, tls_target))
    with Session(verify=False, timeout=10) as s:
        r = s.get(f"https://{wide}:{tlsPort}/get")
        assert r.status_code == 200 and r.url == f"https://localhost:{tlsPort}/get"
        assert r.json()["headers"]["host"] == f"localhost:{tlsPort}"
        r = s.get(f"{target}/redirect?to=http://{quote(wide)}:{port}/get")
        assert r.status_code == 200 and r.url == f"http://localhost:{port}/get"
    p = Socks4()
    try:
        with Session(proxy=f"socks4a://{p.address}", verify=False, timeout=10) as s:
            assert s.get(f"https://{wide}:{tlsPort}/get").status_code == 200
            assert s.get(f"http://{wide}:{port}/get").status_code == 200
        assert [host for _, host, _ in p.log] == ["localhost", "localhost"]
    finally:
        p.close()


def _authorities(srv) -> list[str]:
    """The :authority of every request that an H2Server got on its one connection."""
    import hpack
    decoder, out = hpack.Decoder(), []
    for kind, flags, _, payload in srv.frames:
        if kind == 1:  # HEADERS: without its padding (PADDED) and priority (PRIORITY)
            if flags & 0x8:
                payload = payload[1:len(payload) - payload[0]]
            if flags & 0x20:
                payload = payload[5:]
            out.append(dict(decoder.decode(payload))[":authority"])
    return out


@pytest.mark.parametrize("tls", [True, False])
def test_http2_sends_the_host_name_in_one_form(native, tls):
    # the :authority of HTTP/2 (and of h2c) is the name that the connection uses, a
    # host_override too: not the Unicode name, and not one that Go's own encoding makes
    # (xn--BCHER-2pa: without the mapping of UTS #46)
    from test_protocol import H2Server
    scheme = "https" if tls else "http"
    wide = "\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54"
    for url, options, want in ((f"{scheme}://{wide}:%d/", {}, "localhost:%d"),
                               (f"{scheme}://127.0.0.1:%d/", {"host_override": "B\u00dcCHER.example"},
                                "xn--bcher-kva.example")):
        srv = H2Server(tls=tls)
        try:
            with Session(verify=False, timeout=10, http_version="2", client_identifier="chrome_131") as s:
                assert s.get(url % srv.port, **options).status_code == 200
            assert _authorities(srv) == [want.replace("%d", str(srv.port))]
        finally:
            srv.close()


@pytest.mark.parametrize("identifier", ["chrome_131", "firefox_133", "okhttp4_android_13"])
def test_http2_sends_a_host_header_as_its_authority(native, identifier):
    # as curl and httpx: a Host header is the :authority, as it is the Host header over
    # HTTP/1.1, over a host_override too (before, browser profiles sent the host of the
    # URL or the host_override over HTTP/2); in its IDNA form
    from test_protocol import H2Server
    srv = H2Server(tls=True)
    try:
        with Session(verify=False, timeout=10, http_version="2", client_identifier=identifier) as s:
            for host in ("Other.example", "b\u00fccher.example:81"):
                assert s.get(f"https://127.0.0.1:{srv.port}/", headers={"Host": host}).status_code == 200
            assert s.get(f"https://127.0.0.1:{srv.port}/", headers={"Host": "a.example"},
                         host_override="b.example").status_code == 200
        assert _authorities(srv) == ["Other.example", "xn--bcher-kva.example:81", "a.example"]
    finally:
        srv.close()


@pytest.mark.parametrize("identifier", ["chrome_133", "okhttp4_android_13"])
def test_the_host_header_has_the_name_in_one_form(native, target, identifier):
    # HTTP/1.1, the okhttp profiles (which write Host themselves) included; an ASCII
    # name of the URL in lower case, as browsers and requests send it
    port = int(target.rsplit(":", 1)[1])
    wide = "\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54"
    with Session(client_identifier=identifier, timeout=10) as s:
        assert s.get(f"http://{wide}:{port}/get").json()["headers"]["host"] == f"localhost:{port}"
        r = s.get(f"{target}/get", host_override="B\u00dcCHER.example")
        assert r.json()["headers"]["host"] == "xn--bcher-kva.example"
        r = s.get(f"{target}/get", headers={"Host": "B\u00dcCHER.example"})
        assert r.json()["headers"]["host"] == "xn--bcher-kva.example"
        r = s.get(f"http://LocalHost:{port}/get")
        assert r.json()["headers"]["host"] == f"localhost:{port}" and r.url == f"http://localhost:{port}/get"
        assert s.get(f"{target}/get", host_override="Over.Example").json()["headers"]["host"] == "Over.Example"


ALL_PROFILES = ["chrome_133", "okhttp4_android_13", "urlconnection_android_14"]


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_a_host_that_is_not_a_host_is_an_invalid_request(native, target, identifier):
    # not sent as written ("a b"), nor cut at the "/" (the browser profiles sent "a")
    with Session(timeout=10, retries=2, client_identifier=identifier) as s:
        before = len(Echo.seen)
        for options, message in (({"headers": {"Host": "a b"}}, 'invalid Host header "a b"'),
                                 ({"headers": {"Host": "a.example/x"}}, 'invalid Host header "a.example/x"'),
                                 ({"host_override": "a/b"}, 'invalid host_override "a/b"'),
                                 ({"host_override": "a@b"}, 'invalid host_override "a@b"'),
                                 # what url.Parse takes in a Location and no URL has
                                 ({"headers": {"Host": "[foo]"}}, 'invalid Host header "[foo]"'),
                                 ({"headers": {"Host": "[::1]x"}}, 'invalid Host header "[::1]x"'),
                                 ({"host_override": ":80"}, 'invalid host_override ":80"')):
            with pytest.raises(InvalidRequestError, match=re.escape(message)):
                s.get(f"{target}/get", **options)
        assert len(Echo.seen) == before


def test_http2_refuses_a_host_that_is_not_a_host(native):
    # as over HTTP/1.1: an error, with no request stream, and the connection still works
    from test_protocol import H2Server
    srv = H2Server(tls=True)
    try:
        with Session(verify=False, timeout=10, retries=2, http_version="2", client_identifier="chrome_133") as s:
            assert s.get(f"https://127.0.0.1:{srv.port}/").status_code == 200
            for options in ({"headers": {"Host": "a b"}}, {"host_override": "a/b"}, {"host_override": "a@b"}):
                with pytest.raises(InvalidRequestError, match="invalid"):
                    s.get(f"https://127.0.0.1:{srv.port}/", **options)
            assert s.get(f"https://127.0.0.1:{srv.port}/").status_code == 200
        assert (srv.streams, srv.connections) == (2, 1)
    finally:
        srv.close()


@pytest.mark.parametrize("identifier", ALL_PROFILES)
@pytest.mark.parametrize("scheme", [None, "digest"])
def test_a_proxy_is_asked_for_the_url_not_the_host_header(native, proxies, target, identifier, scheme):
    # the absolute-form target is the URL, as curl and requests send it: a Host header or
    # a host_override is the Host header only (before, the proxy was asked for that name);
    # the uri of Digest is the same target
    p = proxies(scheme)
    with Session(proxy=p.url(), proxy_auth=scheme or "auto", timeout=10, client_identifier=identifier) as s:
        for options, host in (({"headers": {"Host": "a.example"}}, "a.example"),
                              ({"host_override": "o.example"}, "o.example")):
            r = s.get(f"{target}/get", **options)
            assert (r.status_code, r.json()["headers"]["host"]) == (200, host)
    assert {uri for method, uri, *_ in p.log} == {f"{target}/get"}


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_a_redirect_keeps_the_host_header_on_the_same_host_and_port(native, target, identifier):
    # a Host header or a host_override is for the host and port of the request (httpx:
    # the origin; curl: the host name); a redirect to another one goes to that one (before,
    # the Host header went to every host, and a host_override was dropped on an absolute
    # redirect to the same URL); a later redirect back to the host and port gets it again
    port = int(target.rsplit(":", 1)[1])
    with Session(timeout=10, client_identifier=identifier) as s:
        for options in ({"headers": {"Host": "a.example"}}, {"host_override": "a.example"}):
            for location, host, hops in (("/get", "a.example", 1), (f"{target}/get", "a.example", 1),
                                         (f"http://localhost:{port}/get", f"localhost:{port}", 1),
                                         (f"http://localhost:{port}/redirect?to={target}/get", "a.example", 2)):
                r = s.get(f"{target}/redirect?to={location}", **options)
                assert (r.json()["headers"]["host"], len(r.history)) == (host, hops), (options, location)


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_credentials_do_not_come_back_on_a_later_redirect(native, target, identifier):
    # once a redirect leaves the host of the request, its Authorization and Cookie headers
    # are gone for the rest of the chain, as in Go 1.23.5 (CVE-2024-45336) (before,
    # A -> B -> B sent them to B on the last hop); the urlconnection profile keeps the
    # Cookie header everywhere, as HttpURLConnection does
    port = int(target.rsplit(":", 1)[1])
    other = f"http://localhost:{port}"
    secret = {"Authorization": "Bearer A-secret", "Cookie": "session=A-only"}
    cookie = "session=A-only" if identifier.startswith("urlconnection") else None
    with Session(timeout=10, client_identifier=identifier) as s:
        for location in (f"{other}/redirect?to=/get", f"{other}/redirect?to={target}/get"):
            r = s.get(f"{target}/redirect?to={location}", headers=secret)
            seen = r.json()["headers"]
            assert (len(r.history), seen.get("authorization"), seen.get("cookie")) == (2, None, cookie), location
        r = s.get(f"{target}/redirect?to=/redirect?to=/get", headers=secret)  # the same host: kept
        assert (r.json()["headers"]["authorization"], r.json()["headers"]["cookie"]) == ("Bearer A-secret",
                                                                                        "session=A-only")


@pytest.mark.parametrize("identifier", ["chrome_133", "okhttp4_android_13", "urlconnection_android_14"])
def test_authorization_stays_off_once_okhttp_changes_the_connection(native, target, identifier):
    # okhttp and HttpURLConnection remove Authorization when the connection cannot be
    # reused (another host, a subdomain too, port, or scheme), for good; a browser profile
    # keeps it on a subdomain, as Go does
    kept = "Bearer S" if identifier == "chrome_133" else None
    with Session(proxy=target, timeout=10, client_identifier=identifier) as s:
        r = s.get("http://a.example/redirect?to=http://sub.a.example/redirect?to=http://a.example/get",
                  headers={"Authorization": "Bearer S"})
        assert (len(r.history), r.json()["headers"].get("authorization")) == (2, kept)


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_a_redirect_to_the_same_host_in_another_spelling_keeps_the_credentials(native, target, identifier):
    # browsers and okhttp's HttpUrl hold the host in its IDNA form in lower case, an IPv6
    # address in its short form and the port as a number, with no default port: these are
    # one host (one origin, one connection), and Authorization and the cookies stay; the
    # URL is in that form (before, the browser profiles dropped both for "[0:0::1]" and
    # ":080", and the okhttp profiles the cookies; the cookies ignore the port)
    with Session(proxy=target, timeout=10, client_identifier=identifier) as s:
        for first, then in (("http://xn--bcher-kva.example", quote("http://b\u00fccher.example", safe=":/")),
                            ("http://example.com", quote("http://\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.com", safe=":/")),
                            ("http://[::1]", "http://[0:0:0:0:0:0:0:1]"), ("http://a.example", "http://a.example:080"),
                            ("http://[::ffff:7f00:1]:8080", "http://[::FFFF:127.0.0.1]:08080")):
            r = s.get(f"{first}/cookie-redirect?to={then}/get", headers={"Authorization": "Bearer S"})
            headers = r.json()["headers"]
            if identifier == "okhttp4_android_13" and first.startswith("http://[::ffff"):
                first = "http://127.0.0.1:8080"  # as HttpUrl holds it
            assert (len(r.history), headers.get("authorization"), headers.get("cookie"), r.url) == (
                1, "Bearer S", "hop=1", f"{first}/get"), then


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_the_user_info_of_the_first_url_stays_on_the_same_host(native, target, identifier):
    # as requests sends it: its Basic goes to the first URL and, as any Authorization, to
    # a redirect to the same host (before, a redirect by an absolute URL dropped it), not
    # to another
    port = int(target.rsplit(":", 1)[1])
    with Session(timeout=10, client_identifier=identifier) as s:
        for to in ("/get", f"http://127.0.0.1:{port}/get", f"http://127.0.0.1:0{port}/get"):
            r = s.get(f"http://u:p@127.0.0.1:{port}/redirect?to={to}")
            assert (len(r.history), r.json()["headers"].get("authorization")) == (1, "Basic dTpw"), to
        r = s.get(f"http://u:p@127.0.0.1:{port}/redirect?to=http://localhost:{port}/get")
        assert (len(r.history), r.json()["headers"].get("authorization")) == (1, None)
        for name in ("Authorization", "authorization"):  # yours first, the only one
            r = s.get(f"http://u:p@127.0.0.1:{port}/redirect?to=/get", headers={name: "Bearer S"})
            assert (len(r.history), r.json()["headers"].get("authorization")) == (1, "Bearer S"), name


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_the_user_info_of_the_first_url_does_not_go_to_a_subdomain(native, target, identifier):
    # requests drops its Basic on any other host name (should_strip_auth), and for good;
    # an Authorization that you set goes to a subdomain with a browser profile, as in Go,
    # but not one made of the URL (before this was fixed, it did). A name without a
    # password, or an empty name and password, make none, as in requests
    with Session(proxy=target, timeout=10, client_identifier=identifier) as s:
        for url, hops in (("http://u:p@a.example/redirect?to=http://sub.a.example/get", 1),
                          ("http://u:p@a.example/redirect?to=http://sub.a.example/redirect?to=http://a.example/get", 2)):
            r = s.get(url)
            assert (len(r.history), r.json()["headers"].get("authorization")) == (hops, None), url
        for url, auth in (("http://@a.example/get", None), ("http://:@a.example/get", None),
                          ("http://u@a.example/get", None), ("http://u:@a.example/get", "Basic dTo="),
                          ("http://:p@a.example/get", "Basic OnA=")):
            assert s.get(url).json()["headers"].get("authorization") == auth, url


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_a_redirect_from_an_address_with_a_zone_keeps_the_zone(native, target, identifier):
    # a Location of the same address takes the zone of the URL before it (a relative one
    # too): followed (before, every redirect from such a URL failed); another address
    # with a zone is refused, as before: an error in a browser profile, and the redirect
    # is the response in the okhttp ones (HttpUrl takes no zone)
    # A Location without the zone (a server writes the address without it: a Host header
    # has none, RFC 6874) takes it too. The Host header has no zone with every profile
    with Session(proxy=target, timeout=10, client_identifier=identifier) as s:
        for to in ("/get", "http://[fe80::1%25eth0]/get", "http://[FE80:0::1%25eth0]:80/get", "http://[fe80::1]/get"):
            r = s.get(f"http://[fe80::1%25eth0]/redirect?to={to}")
            assert (r.status_code, r.json()["path"], r.url) == (200, "/get", "http://[fe80::1%25eth0]/get"), to
            assert r.json()["headers"]["host"] == "[fe80::1]", to
        for to, error in (("http://[fe80::2%25eth0]/get", "an IPv6 address with a zone cannot be in a redirect to another address"),
                          ("http://[fe80::1%25eth1]/get", "a redirect cannot give an IPv6 address another zone"),
                          ("http://[fe80::1%25Eth0]/get", "a redirect cannot give an IPv6 address another zone")):
            if identifier == "chrome_133":
                with pytest.raises(InvalidRequestError, match=error):
                    s.get(f"http://[fe80::1%25eth0]/redirect?to={to}")
            else:
                r = s.get(f"http://[fe80::1%25eth0]/redirect?to={to}")
                assert (r.status_code, r.history) == (302, []), to


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_the_host_header_of_an_ipv4_mapped_address(native, target, identifier):
    # okhttp's HttpUrl holds an IPv4-mapped address as the IPv4 address (InetAddress
    # makes an Inet4Address of it): the Host header, the URL, the cookies; browsers write
    # it in hexadecimal, and so do the urlconnection profiles (the HttpUrl of Android's
    # HttpURLConnection, okhttp 2.7.5, fails on it)
    host = "127.0.0.1:8080" if identifier == "okhttp4_android_13" else "[::ffff:7f00:1]:8080"
    with Session(proxy=target, timeout=10, client_identifier=identifier) as s:
        for url in ("http://[::ffff:127.0.0.1]:8080/get", "http://[::FFFF:7F00:1]:8080/get"):
            r = s.get(url)
            assert (r.json()["headers"]["host"], r.url) == (host, f"http://{host}/get"), url
        r = s.get("http://[::ffff:7f00:1]:8080/cookie-redirect?to=/get")
        domain = "127.0.0.1" if identifier == "okhttp4_android_13" else "::ffff:127.0.0.1"
        assert (r.json()["headers"].get("cookie"), [c.domain for c in s.cookies]) == ("hop=1", [domain])
    # a cookie of the address in the other form: okhttp's Cookie holds its domain as
    # HttpUrl does, so in the okhttp style it is one of 127.0.0.1, and one that the
    # server sets in its place replaces it in the jar
    with Session(proxy=target, timeout=10, client_identifier=identifier) as s:
        s.cookies.set("hop", "0", domain="[::ffff:7f00:1]")
        s.cookies.set("v4", "0", domain="127.0.0.1")
        r = s.get("http://127.0.0.1:8080/cookie-redirect?to=/get")
        if identifier == "okhttp4_android_13":
            assert r.json()["headers"].get("cookie") == "hop=1; v4=0"
            assert sorted((c.name, c.domain, c.value) for c in s.cookies) == [("hop", "127.0.0.1", "1"), ("v4", "127.0.0.1", "0")]
        else:
            assert r.json()["headers"].get("cookie") == "v4=0; hop=1"
            assert len(s.cookies) == 3


@pytest.mark.parametrize("identifier", ["okhttp4_android_13", "chrome_133"])
def test_a_cookie_set_in_the_okhttp_style_replaces_it_in_either_form(native, target, identifier):
    # the okhttp style sends the cookies of 127.0.0.1 and ::ffff:127.0.0.1 as one (the
    # one later in the jar), so a server that sets or deletes it replaces or deletes
    # both; before, the other one stayed in the jar and was sent on the next request.
    # The other styles: only the one of the URL's own form
    okhttp = identifier == "okhttp4_android_13"
    for forms in (["::ffff:127.0.0.1"], ["::ffff:127.0.0.1", "127.0.0.1"], ["127.0.0.1", "::ffff:127.0.0.1"]):
        for cookies in (None, {"a": "O"}):  # cookies= in place of the jar's for this request
            for response, left in (("a=; Max-Age=0", []), ("a=new", [("127.0.0.1", "new")])):
                with Session(proxy=target, timeout=10, client_identifier=identifier) as s:
                    for value, domain in enumerate(forms):
                        s.cookies.set("a", str(value), domain=domain)
                    r = s.get("http://127.0.0.1:8080/set-cookie?c=" + quote(response), cookies=cookies)
                    value = {domain: str(i) for i, domain in enumerate(forms)}
                    sent = "O" if cookies else value[forms[-1]] if okhttp else value.get("127.0.0.1")
                    assert r.json()["headers"].get("cookie") == (sent and f"a={sent}"), (forms, cookies, response)
                    kept = left if okhttp else sorted(left + [("::ffff:127.0.0.1", value["::ffff:127.0.0.1"])])
                    assert sorted((c.domain, c.value) for c in s.cookies) == kept, (forms, cookies, response)


def test_the_okhttp_style_reads_an_ipv4_mapped_host_as_httpurl(native):
    # as okhttp's HttpUrl holds the host; the user info, a zone, another address or a
    # name stay as they are
    for url, read in (("http://[::ffff:7f00:1]:81/x?q#f", "http://127.0.0.1:81/x?q#f"),
                      ("http://[::FFFF:127.0.0.1]", "http://127.0.0.1"),
                      ("https://[0:0:0:0:0:ffff:a00:1]/", "https://10.0.0.1/"),
                      ("http://u:p%40@[::ffff:7f00:1]/", "http://u:p%40@127.0.0.1/"),
                      ("http://u@x:[p@[::ffff:7f00:1]/", "http://u@x:[p@127.0.0.1/"),
                      ("http://[::ffff:7f00:1%25eth0]/", None), ("http://[::ffff:0:7f00:1]/", None),
                      ("http://[::1]/", None), ("http://[zz]/", None), ("http://127.0.0.1/", None)):
        assert tamamo._httpUrl(url) == (read or url), url


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_a_location_without_a_fragment_has_that_of_the_request(native, target, identifier):
    # RFC 9110 10.2.2, as browsers (Fetch) and requests give it; okhttp's HttpUrl.resolve
    # keeps the fragment of the Location only, and so do the okhttp and urlconnection
    # styles. Before, every profile kept only that of the Location. It is never sent
    with Session(timeout=10, client_identifier=identifier) as s:
        top = "#top" if s.header_style not in ("okhttp", "urlconnection") else ""
        r = s.get(f"{target}/redirect?to=/redirect?to=/get#top")
        assert ([h.url for h in r.history], r.url, r.json()["path"]) == (
            [f"{target}/redirect?to=/redirect?to=/get#top", f"{target}/redirect?to=/get{top}"], f"{target}/get{top}", "/get")
        r = s.get(f"{target}/raw-redirect?to=/get%23own#top")
        assert (r.url, r.json()["path"]) == (f"{target}/get#own", "/get")
        # an empty one: none, in every style (Go's ResolveReference gave "#" that of the request)
        r = s.get(f"{target}/raw-redirect?to=/redirect%3Fto%3D/get%23#top")
        assert ([h.url for h in r.history], r.url) == (
            [f"{target}/raw-redirect?to=/redirect%3Fto%3D/get%23#top", f"{target}/redirect?to=/get"], f"{target}/get")
    # nor through an HTTP proxy, in the absolute form of the request line
    with Session(proxy=target, timeout=10, client_identifier=identifier) as s:
        before = len(Echo.seen)
        r = s.get("http://a.example/redirect?to=/get#top")
        seen = [uri for uri in Echo.seen[before:] if "a.example" in uri]  # Echo.seen: of every server
        assert (seen, r.url) == (["http://a.example/redirect?to=/get", "http://a.example/get"],
                                               "http://a.example/get" + top)


@pytest.mark.parametrize("identifier", ["okhttp4_android_13", "chrome_133"])
def test_no_proxy_reads_an_ipv4_mapped_address_as_the_redirects_do(native, target, identifier):
    # the okhttp style holds [::ffff:7f00:1] as 127.0.0.1 (HttpUrl), its redirects too, so
    # the first request takes the route of 127.0.0.1 as well; before, it took that of the
    # address and its redirects that of 127.0.0.1. The other styles: the address
    port = int(target.rsplit(":", 1)[1])
    okhttp = identifier == "okhttp4_android_13"
    host = "127.0.0.1" if okhttp else "[::ffff:7f00:1]"
    for noProxy in ("127.0.0.1", "::ffff:127.0.0.1"):
        before = len(Echo.seen)
        with Session(proxy=target, no_proxy=noProxy, timeout=10, client_identifier=identifier) as s:
            r = s.get(f"http://[::ffff:7f00:1]:{port}/redirect?to=/get")
        direct = (noProxy == "127.0.0.1") == okhttp
        hops = ["/redirect?to=/get", "/get"]
        assert Echo.seen[before:] == (hops if direct else [f"http://{host}:{port}{p}" for p in hops]), noProxy
        assert r.url == f"http://{host}:{port}/get"


def test_a_backslash_in_the_authority_of_a_request_url_is_a_slash(native, target):
    # as browsers and okhttp read it, here (the proxy rules, the jar) as in the request:
    # urlsplit took the host of "http://a.example\\@b.example/" as b.example
    assert tamamo._browserUrl(" http://a.example\\@b.example/x\\y?q\\r#f\\g\t") == "http://a.example/@b.example/x/y?q\\r#f\\g"
    assert tamamo._browserUrl("ftp://a\\b") == "ftp://a\\b"
    for url, read in (("http://h/a/../b/%2E%2e/c?x/../y#z/..", "http://h/c?x/../y#z/.."), ("http://h/a/./b/.", "http://h/a/b/"),
                      ("http://h/..", "http://h/"), ("http://h/a/.%2e", "http://h/"), ("http://h/.a/..b/a.", "http://h/.a/..b/a."),
                      ("HTTP://h/a//../b", "HTTP://h/a/b"), ("http://h", "http://h/"), ("http:/h/../x", "http:/h/../x"),
                      ("http://h?q", "http://h/?q"), ("http://u@h#f", "http://u@h/#f")):
        assert tamamo._browserUrl(url) == read, url
    with Session(proxy=target, timeout=10, no_proxy="b.example") as s:
        before = len(Echo.seen)
        r = s.get("http://a.example\\@b.example/get")
        assert (r.json()["path"], r.json()["headers"]["host"], r.url) == ("/@b.example/get", "a.example", "http://a.example/@b.example/get")
        assert Echo.seen[before:] == ["http://a.example/@b.example/get"]  # through the proxy: a.example is not b.example
    # and so does the check of the protocol against the route (before, it read b.example,
    # and the request failed in the native library with another error)
    with Session(proxy=target, timeout=10, http_version="3", no_proxy="b.example") as s:
        with pytest.raises(SessionConfigurationError, match="HTTP/3 for an https:// URL through the http:// proxy"):
            s.get("https://a.example\\@b.example/")


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_a_cookie_domain_takes_the_form_browsers_give_it(native, target, identifier):
    # Chrome and okhttp take a Domain that is not ASCII in its IDNA form (a domain cookie;
    # before, the attribute was dropped and the cookie was host-only), and an IPv6 address
    # in brackets (before, the cookie was dropped)
    with Session(proxy=target, timeout=10, client_identifier=identifier) as s:
        s.get("http://xn--bcher-kva.example/set-cookie?c=" + quote("c1=1; Domain=B\u00dcCHER.example; Path=/"))
        s.get("http://a.test/set-cookie?c=" + quote("c2=1; Domain=\uff41.test; Path=/"))
        s.get("http://[::1]/set-cookie?c=" + quote("c3=1; Domain=[::1]; Path=/"))
        assert sorted((c.name, c.domain, c.host_only) for c in s.cookies) == [
            ("c1", "xn--bcher-kva.example", False), ("c2", "a.test", False), ("c3", "::1", True)]
        assert s.get("http://sub.b\u00fccher.example/get").json()["headers"].get("cookie") == "c1=1"
        assert s.get("http://sub.a.test/get").json()["headers"].get("cookie") == "c2=1"
        assert s.get("http://[0:0::1]/get").json()["headers"].get("cookie") == "c3=1"


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_a_cookie_domain_with_a_dot_at_the_end_is_ignored(native, target, identifier):
    # as okhttp ignores it (parseDomain refuses it): the cookie is host-only; Chrome and
    # Go's cookiejar drop the cookie. A dot that IDNA maps to one ("\u3002") makes okhttp
    # drop it too: IDN gives "a.example.", which does not match the host. Before, the dot
    # was dropped, and both made a cookie for the subdomains too
    with Session(proxy=target, timeout=10, client_identifier=identifier) as s:
        s.get("http://a.example/set-cookie?c=" + quote("d1=1; Domain=a.example.; Path=/"))
        for dot in ("\u3002", "\uff0e", "\uff61"):
            s.get("http://a.example/set-cookie?c=" + quote(f"d2=1; Domain=A.example{dot}; Path=/"))
        assert sorted((c.name, c.domain, c.host_only) for c in s.cookies) == [("d1", "a.example", True)]
        assert s.get("http://sub.a.example/get").json()["headers"].get("cookie") is None
        assert s.get("http://a.example/get").json()["headers"].get("cookie") == "d1=1"


def test_the_zone_of_a_cookie_domain_keeps_its_case(native, target):
    # the zone is an interface name, which is case-sensitive on Linux: a cookie of
    # "fe80::1%Eth0" is not one of "fe80::1%eth0", as a redirect between them is refused
    with Session(proxy=target, timeout=10) as s:
        s.get("http://[fe80::1%25Eth0]/set-cookie?c=z=1")
        assert [(c.domain, c.host_only) for c in s.cookies] == [("fe80::1%Eth0", True)]
        assert s.get("http://[fe80::1%25eth0]/get").json()["headers"].get("cookie") is None
        assert s.get("http://[FE80::1%25Eth0]/get").json()["headers"].get("cookie") == "z=1"
    jar = tamamo.CookieJar()
    jar.set("a", "1", domain="[FE80::1%25Eth0]")
    jar.set("b", "1", domain="fe80::1%Eth0")
    assert sorted((c.name, c.domain) for c in jar) == [("a", "fe80::1%Eth0"), ("b", "fe80::1%Eth0")]
    assert [c.name for c in jar.for_url("http://[fe80::1%25eth0]/")] == []
    assert sorted(c.name for c in jar.for_url("http://[fe80::1%25Eth0]/")) == ["a", "b"]


def test_for_url_reads_the_url_as_the_request_does():
    # as _browserUrl: the host and path that the request goes to
    jar = tamamo.CookieJar()
    jar.set("a", "1", domain="a.example")
    jar.set("c", "1", domain="a.example", path="/p")
    jar.set("b", "1", domain="b.example")
    for url, names in (("http://a.example\\@b.example/p", ["a"]), ("http://a.example\\p\\x", ["c", "a"]),
                       ("http://a.example/q/../p", ["c", "a"]), (" http://a.ex\tample/p ", ["c", "a"]),
                       ("http://b.example\\@a.example/", ["b"]), ("wss://b.example\\@a.example/", ["b"]),
                       ("ws://a.example\\p", ["c", "a"])):  # WHATWG reads ws and wss as http and https
        assert [c.name for c in jar.for_url(url)] == names, url
    with pytest.raises(TypeError, match="url must be a str"):
        jar.for_url(None)  # type: ignore[arg-type]


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_a_location_without_a_path_has_the_path_slash(native, target, identifier):
    # as a request URL has it (RequestReference), in r.url and r.history too; before, the
    # request line had "/" and r.url none
    port = int(target.rsplit(":", 1)[1])
    with Session(timeout=10, client_identifier=identifier) as s:
        for to, url in ((f"http://127.0.0.1:{port}?x=1", f"http://127.0.0.1:{port}/?x=1"),
                        (f"//127.0.0.1:{port}?x=1", f"http://127.0.0.1:{port}/?x=1"),
                        (f"http://127.0.0.1:{port}", f"http://127.0.0.1:{port}/")):
            r = s.get(f"{target}/redirect?to={to}")
            assert (r.json()["path"], r.url) == (url.split(str(port), 1)[1], url), to
        for to in (f"http://127.0.0.1:{port}?to=/get", f"//127.0.0.1:{port}?to=/get"):  # a hop in between
            r = s.get(f"{target}/redirect?to={to}")
            assert ([h.url for h in r.history], r.url) == ([f"{target}/redirect?to={to}", f"{target}/?to=/get"],
                                                          f"{target}/get"), to


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_the_user_info_of_a_location_is_not_sent(native, target, identifier):
    # browsers and okhttp send no Authorization made of it, and requests sends only that
    # of the first URL (Go sent "Basic" with the redirector's credentials)
    port = int(target.rsplit(":", 1)[1])
    with Session(timeout=10, client_identifier=identifier) as s:
        r = s.get(f"{target}/redirect?to=http://u:p@127.0.0.1:{port}/get")
        assert (len(r.history), r.json()["headers"].get("authorization")) == (1, None)
        r = s.get(f"{target}/redirect?to=http://u:p@127.0.0.1:{port}/get", headers={"Authorization": "Bearer S"})
        assert r.json()["headers"].get("authorization") == "Bearer S"  # yours, to the same host


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_a_redirect_to_the_same_host_in_other_case_keeps_the_credentials(native, target, identifier):
    # a host name in another case is the same host: Authorization stays, and the URL is
    # in lower case
    port = int(target.rsplit(":", 1)[1])
    with Session(timeout=10, client_identifier=identifier) as s:
        r = s.get(f"http://localhost:{port}/redirect?to=http://LOCALHOST:{port}/get", headers={"Authorization": "x"})
        assert (r.url, r.json()["headers"].get("authorization")) == (f"http://localhost:{port}/get", "x")


def test_a_host_name_that_idna_refuses_is_an_invalid_request(native, target):
    # requests raises InvalidURL for these: the name is not sent to a resolver or a server
    # in some other form; a redirect to one, or a host_override, fails the same way
    # nor one that DNS cannot carry: an empty label, a label longer than 63 bytes
    for name in ("a\u200db.example", "a.b\u00fccher.xn--abc", "b\u00fccher..example", "x" * 60 + "\u00fc.example"):
        with Session(timeout=10, retries=2) as s:
            with pytest.raises(InvalidRequestError, match="invalid host name"):
                s.get(f"http://{name}/")
            before = len(Echo.seen)
            with pytest.raises(InvalidRequestError, match=r"^redirect to http://.*: invalid host name"):
                s.get(f"{target}/redirect?to=http://{quote(name)}/")
            assert len(Echo.seen) == before + 1  # not retried
            with pytest.raises(InvalidRequestError, match="invalid host name"):
                s.get(f"{target}/get", host_override=name)
            with pytest.raises(InvalidRequestError, match="invalid host name"):
                s.get(f"{target}/get", headers={"Host": name})
            assert len(Echo.seen) == before + 1
    # an ASCII name of a URL too (not one of a Host header or a host_override, which goes
    # to no resolver and is sent as it is, as curl and requests send it)
    for name in ("a..example", ".example", "x" * 64 + ".example", "a.example.."):
        with Session(timeout=10, retries=2) as s:
            with pytest.raises(InvalidRequestError, match="invalid host name"):
                s.get(f"http://{name}/")
            before = len(Echo.seen)
            with pytest.raises(InvalidRequestError, match=r"^redirect to http://.*: invalid host name"):
                s.get(f"{target}/redirect?to=http://{name}/")
            assert len(Echo.seen) == before + 1
            assert s.get(f"{target}/get", headers={"Host": name}).json()["headers"]["host"] == name
    with Session(timeout=10) as s:  # a name with a dot at the end (the root) is one
        port = int(target.rsplit(":", 1)[1])
        assert s.get(f"http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54.:{port}/get").status_code == 200
        # a URL that the native library cannot parse, with a host_override: not an internal error
        with pytest.raises(InvalidRequestError, match="invalid URL escape"):
            s.get("http://exa%zzmple.test/", host_override="example.test")


@pytest.mark.parametrize("scheme", ["wss", "ws", "ftp"])
def test_a_redirect_to_another_scheme_is_an_invalid_request(native, target, scheme):
    # as the same request to that URL: not a connection error, and not retried
    with Session(timeout=10, retries=2) as s:
        before = len(Echo.seen)
        with pytest.raises(InvalidRequestError, match=f"unsupported URL scheme '{scheme}'"):
            s.get(f"{target}/redirect?to={scheme}://127.0.0.1/x")
        assert len(Echo.seen) == before + 1


@pytest.mark.parametrize("location, message", [
    ("http://", "redirect to http://: no host name in the URL"),
    ("https:", "redirect to https://: no host name in the URL"),
    ("http://:1/x", "redirect to http://:1/x: no host name in the URL"),  # not the host of the request
    ("javascript:alert(1)", 'redirect to "javascript:": unsupported URL scheme \'javascript\''),
])
def test_a_redirect_without_a_host_is_an_invalid_request(native, target, location, message):
    with Session(timeout=10, retries=2) as s:
        before = len(Echo.seen)
        with pytest.raises(InvalidRequestError) as caught:
            s.get(f"{target}/redirect?to={location}")
        assert str(caught.value).startswith(message)
        assert len(Echo.seen) == before + 1  # not retried, and the session still works
        assert s.get(f"{target}/get").status_code == 200


@pytest.mark.parametrize("identifier", ["chrome_133", "okhttp4_android_13", "urlconnection_android_14"])
def test_a_redirect_with_the_scheme_and_no_host_is_relative(native, target, identifier):
    # "http:get" from an http:// URL: as requests (urljoin), browsers and okhttp resolve it
    with Session(timeout=10, client_identifier=identifier) as s:
        for location, path in (("http:get", "/get"), ("HTTP:/get?x=1", "/get?x=1")):
            r = s.get(f"{target}/redirect?to={location}")
            assert (r.status_code, r.json()["path"], len(r.history)) == (200, path, 1)


@pytest.mark.parametrize("identifier", ["okhttp4_android_13", "urlconnection_android_14"])
@pytest.mark.parametrize("location", ["ftp://127.0.0.1/x", "wss://127.0.0.1/x", "http://", "https:",
                                      "http://:1/x", "http://a%20b/", "http://a%25b.example/", "http://[::1%251]:1/",
                                      "http://127.0.0.1:99999/", "http://127.0.0.1:0/", "http://127.0.0.1:%38%30/"])
def test_okhttp_returns_a_redirect_it_cannot_follow(native, target, identifier, location):
    # okhttp's HttpUrl takes no such URL (RetryAndFollowUpInterceptor: resolve returns
    # null): the redirect is the response; HttpURLConnection follows okhttp
    with Session(timeout=10, client_identifier=identifier) as s:
        r = s.get(f"{target}/redirect?to={location}")
        assert (r.status_code, r.headers["Location"], r.history) == (302, [location], [])


def test_a_location_that_cannot_be_parsed_without_following(native, target):
    # the redirect is the response, as requests returns it (allow_redirects=False); a
    # browser profile that follows it fails, as a request to a URL that names no host
    # (InvalidRequestError; before, a plain RequestError), and is not retried
    with Session(timeout=10, retries=2, client_identifier="chrome_133") as s:
        r = s.get(f"{target}/redirect?to=http://a%20b/", allow_redirects=False)
        assert (r.status_code, r.headers["Location"]) == (302, ["http://a%20b/"])
        for location in ("http://a%20b/", "http://127.0.0.1:x/", "http://[foo]/"):
            before = len(Echo.seen)
            with pytest.raises(InvalidRequestError, match="failed to parse Location header"):
                s.get(f"{target}/redirect?to={location}")
            assert len(Echo.seen) == before + 1, location


@pytest.mark.parametrize("identifier", ["chrome_133", "okhttp4_android_13", "urlconnection_android_14"])
def test_a_location_resolves_as_browsers_and_okhttp_resolve_it(native, target, identifier):
    # the WHATWG URL parser and okhttp's HttpUrl: two or more slashes, or backslashes,
    # make an authority after the scheme of the request or none; tabs and newlines are
    # dropped; a first segment with a colon and no scheme is a path (Go took "///h/x"
    # as a path, failed "\\\\h\\x" and "1abc:x", and refused "http:///h/x")
    authority = target.split("//", 1)[1]
    with Session(timeout=10, client_identifier=identifier) as s:
        for location, path in ((f"http:///{authority}/get?a=1", "/get?a=1"), (f"///{authority}/get", "/get"),
                               (f"\\\\{authority}\\get", "/get"), (f"/\\{authority}/get", "/get"),
                               (f"http:\\\\{authority}\\get", "/get"), ("1abc:x", "/1abc:x"),
                               ("/g%09et", "/g%09et"), ("/a/%2e%2E/get", "/get"), ("/a/./b/../get?x/../y", "/a/get?x/../y"),
                               ("/a/.%2e", "/")):
            r = s.get(f"{target}/redirect?to={location}")
            assert (r.status_code, r.json()["path"], len(r.history)) == (200, path, 1), location


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_a_location_with_a_stray_percent_is_followed(native, target, identifier):
    # browsers and okhttp follow "/100%" (Go refused it, and the okhttp profiles returned
    # the 302): its "%" goes as "%25", except in the query; an escaped letter in the
    # host name is the letter
    port = int(target.rsplit(":", 1)[1])
    with Session(timeout=10, client_identifier=identifier) as s:
        for location, path in (("/100%", "/100%25"), ("/get%zz?a=%zz", "/get%25zz?a=%zz"),
                               (f"http://local%68ost:{port}/get", "/get"), (f"http://u%zz@localhost:{port}/get", "/get")):
            r = s.get(f"{target}/redirect?to={location}")
            assert (r.status_code, r.json()["path"], len(r.history)) == (200, path, 1), location
        # what a URL does not carry as it is: escaped in the path, and in the query as
        # browsers and okhttp escape it (before, the query went raw, and servers answer 400)
        r = s.get(f"{target}/raw-redirect?to=" + quote("/p q?a b\"<>'c"))
        assert (r.status_code, r.json()["path"]) == (200, "/p%20q?a%20b%22%3C%3E%27c")
        # an escape in the path is sent as it is ("%2F" is not "/"), as okhttp escapes the rest
        for location, path in (("/x/a%2Fb%2Bc%3Bd e", "/x/a%2Fb%2Bc%3Bd%20e"), ("/x/(a)!*'b\"c", "/x/(a)!*'b%22c"),
                               ("/x/^|{}`" + "\u00fc".encode().decode("latin-1"), "/x/%5E%7C%7B%7D%60%C3%BC")):
            r = s.get(f"{target}/raw-redirect?to=" + quote(location))
            assert (r.status_code, r.json()["path"]) == (200, path), location


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_a_request_url_is_escaped_as_browsers_escape_it(native, target, identifier):
    # a space or a quote in the query went raw (servers answer 400), and a path with a
    # space lost its escapes ("a%2Fb c" went as "a/b%20c"); requests escapes these too
    with Session(timeout=10, client_identifier=identifier) as s:
        for path, sent in (("/p q?a b\"c<d>e'f\u00fc%zz", "/p%20q?a%20b%22c%3Cd%3Ee%27f%C3%BC%zz"),
                           ("/x/a%2Fb c", "/x/a%2Fb%20c"), ("/100%", "/100%25"), ("/get?a=%41", "/get?a=%41")):
            r = s.get(target + path)
            assert (r.status_code, r.json()["path"]) == (200, sent), path
        # read as a Location is read: a backslash is a slash, tabs and newlines are
        # removed, and spaces at the ends; no dot segments (before, "\\" and the dots
        # went as they were, and a tab failed)
        for url, sent in ((target + "/a\\b?c\\d", "/a/b?c\\d"), (target + "/g\tet\t", "/get"),
                          (f" {target}/get ", "/get"), (target + "/a/../b/%2e%2E/c", "/c"),
                          (target + "/a/./b/.", "/a/b/"), (target.replace("http", "HTTP") + "\\get", "/get")):
            r = s.get(url)
            assert (r.status_code, r.json()["path"], r.url) == (200, sent, target + sent), url


@pytest.mark.parametrize("location, message", [
    ("http://a%25b.example/", 'invalid host name "a%b.example": %, <, and > cannot be in a host name'),
    ("http://127.0.0.1:99999/", 'invalid port "99999": out of range 1-65535'),
    ("http://127.0.0.1:0/", 'invalid port "0": out of range 1-65535'),
    ("http://[fe80::1%25eth0]:1/", "an IPv6 address with a zone cannot be in a redirect"),
])
def test_a_redirect_to_a_host_that_no_url_has_is_an_invalid_request(native, target, location, message):
    # url.Parse takes them; browsers do not
    with Session(timeout=10, retries=2) as s:
        before = len(Echo.seen)
        with pytest.raises(InvalidRequestError, match=f"^redirect to {re.escape(location)}: {re.escape(message)}"):
            s.get(f"{target}/redirect?to={location}")
        assert len(Echo.seen) == before + 1  # not retried


@pytest.mark.parametrize("identifier", ALL_PROFILES)
def test_a_redirect_to_a_name_with_angle_brackets_is_an_invalid_request(native, target, identifier):
    # escaped or not: browsers refuse the name, okhttp follows and cannot resolve it
    message = 'invalid host name "a<b.example": %, <, and > cannot be in a host name'
    with Session(timeout=10, client_identifier=identifier) as s:
        for path in ("/raw-redirect?to=" + quote("http://a<b.example/"), "/redirect?to=http://a%3Cb.example/"):
            with pytest.raises(InvalidRequestError, match=re.escape(message)):
                s.get(target + path)


def test_a_library_older_than_the_package_says_so(monkeypatch):
    class Old:  # a native library without tamamo_host
        pass
    monkeypatch.setattr(tamamo, "_library", Old())
    with pytest.raises(tamamo.TLSClientError, match="older than this package"):
        no_proxy_host("b\u00fccher.example")
    assert no_proxy_host("ascii.example") == "ascii.example"  # ASCII names need no library


def test_socks4_sends_the_user_id(native, target):
    port = int(target.rsplit(":", 1)[1])
    p = Socks4()
    try:
        with Session(proxy=f"socks4://alice@{p.address}", timeout=10) as s:
            assert s.get(f"{target}/get").status_code == 200
        with Session(proxy=f"socks4a://bob@{p.address}", timeout=10) as s:
            assert s.get(f"http://localhost:{port}/get").status_code == 200
        with Session(proxy=f"socks4://{p.address}", timeout=10) as s:
            assert s.get(f"{target}/get").status_code == 200
        assert p.log == [("alice", "127.0.0.1", port), ("bob", "localhost", port), ("", "127.0.0.1", port)]
    finally:
        p.close()
