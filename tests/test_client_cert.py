"""cert= and proxy_cert=: a client certificate (mutual TLS) for the servers that ask for
one, and for an https:// proxy that asks for one."""
import asyncio
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import tamamo
from clientcerts import (CHAIN_ROOT, CLIENT_CA, EC_CERT, EC_CLIENT, EC_SEC1_KEY, ED25519_CHAIN, ENCRYPTED_KEY,
                         OTHER_KEY, RSA_CERT, RSA_KEY)
from tamamo import AsyncSession, Session, SessionConfigurationError
from test_proxies import AuthProxy
from socks5udp import Socks5
from test_protocol import H2Server
from test_wire import _PEM

_JA3 = ("771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,"
        "0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513,29-23-24,0")


@pytest.fixture(scope="module")
def native():
    try:
        Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")


@pytest.fixture(scope="module")
def files(tmp_path_factory):
    root = tmp_path_factory.mktemp("certs")
    made = {}
    for name, text in [("server.pem", _PEM), ("ec.pem", EC_CLIENT), ("rsa.crt", RSA_CERT), ("rsa.key", RSA_KEY),
                       ("encrypted.key", ENCRYPTED_KEY), ("other.key", OTHER_KEY), ("chain.pem", ED25519_CHAIN),
                       ("ec.crt", EC_CERT), ("ec-sec1.key", EC_SEC1_KEY)]:
        (root / name).write_text(text)
        made[name] = str(root / name)
    made["dir"] = str(root)
    return made


def _asking(files, version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    """A server context that asks for a client certificate of the test CA or of the
    chain root (whose intermediate CA it does not know)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(files["server.pem"])
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=CLIENT_CA + CHAIN_ROOT)
    if version is not None:
        ctx.minimum_version = ctx.maximum_version = version
    return ctx


class Names(BaseHTTPRequestHandler):
    """Answers with the common name of the client certificate ("none" without one);
    /go redirects to ?to=; /session adds whether the TLS session is new or resumed, and
    closes the connection."""
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path.startswith("/go?to="):
            self.send_response(302)
            self.send_header("Location", self.path.split("=", 1)[1])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        peer = self.connection.getpeercert() if isinstance(self.connection, ssl.SSLSocket) else None
        name = dict(item[0] for item in peer["subject"])["commonName"] if peer else "none"
        if self.path == "/session":
            name += " resumed" if self.connection.session_reused else " new"
            self.close_connection = True
        body = name.encode()
        self.send_response(200)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _Quiet(ThreadingHTTPServer):
    def handle_error(self, request, client_address):  # the handshakes that the tests make fail
        pass


def _serve(ctx: ssl.SSLContext | None):
    httpd = _Quiet(("127.0.0.1", 0), Names)
    if ctx is not None:
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


@pytest.fixture(scope="module", params=[ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2], ids=["tls13", "tls12"])
def asking(request, files):
    httpd = _serve(_asking(files, request.param))
    yield f"https://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


_CLIENTS = {
    "chrome": {},
    "okhttp": {"client_identifier": "okhttp4_android_13"},
    "urlconnection": {"client_identifier": "urlconnection_android_14"},
    "keep_alpn": {"client_identifier": "okhttp4_android_13", "keep_alpn": True, "http_version": "1.1"},
    "ja3": {"ja3_string": _JA3},
}


@pytest.mark.parametrize("client", list(_CLIENTS))
@pytest.mark.parametrize("kind", ["one_file", "pair"])
def test_the_server_gets_the_certificate(native, files, asking, client, kind):
    # one PEM file with the ECDSA certificate and its key, or an RSA certificate and
    # its PKCS #1 key in two files, as in requests; over TLS 1.3 and TLS 1.2, with
    # every TLS stack of the profiles
    cert = files["ec.pem"] if kind == "one_file" else (files["rsa.crt"], files["rsa.key"])
    with Session(verify=False, timeout=10, cert=cert, **_CLIENTS[client]) as s:
        r = s.get(f"{asking}/")
    assert r.status_code == 200
    assert r.text == ("tamamo-ec-client" if kind == "one_file" else "tamamo-rsa-client")


@pytest.mark.parametrize("client", ["chrome", "okhttp", "ja3"])
@pytest.mark.parametrize("kind", ["ed25519_chain", "sec1"])
def test_key_forms_and_an_intermediate_ca(native, files, asking, client, kind):
    # an Ed25519 key, with a certificate of an intermediate CA that the server does not
    # know: the intermediate after it in the file goes with it. An ECDSA key in SEC 1
    # form after its EC PARAMETERS block, as `openssl ecparam -genkey` writes it.
    cert = files["chain.pem"] if kind == "ed25519_chain" else (files["ec.crt"], files["ec-sec1.key"])
    with Session(verify=False, timeout=10, cert=cert, **_CLIENTS[client]) as s:
        assert s.get(f"{asking}/").text == ("tamamo-ed25519-client" if kind == "ed25519_chain" else "tamamo-ec-client")


def test_without_the_intermediate_the_server_refuses(native, files, asking, tmp_path):
    # the premise of the test above: the server needs the intermediate from the client
    leaf, intermediate, key = ED25519_CHAIN.split("-----END CERTIFICATE-----\n")
    path = tmp_path / "leaf.pem"
    path.write_text(leaf + "-----END CERTIFICATE-----\n" + key)
    with Session(verify=False, timeout=10, cert=str(path)) as s:
        with pytest.raises((tamamo.TLSError, tamamo.ConnectionClosed, tamamo.ConnectError)):
            s.get(f"{asking}/")


@pytest.mark.parametrize("client", ["chrome", "ja3"])
def test_without_a_certificate_the_server_refuses(native, files, asking, client):
    with Session(verify=False, timeout=10, **_CLIENTS[client]) as s:
        with pytest.raises((tamamo.TLSError, tamamo.ConnectionClosed, tamamo.ConnectError)):
            s.get(f"{asking}/")


def test_a_resumed_session_keeps_the_identity(native, files, asking):
    # each request closes its connection; the next one resumes the TLS session, and the
    # server knows the client from it
    with Session(verify=False, timeout=10, cert=files["ec.pem"]) as s:
        seen = [s.get(f"{asking}/session").text for _ in range(3)]
    assert seen[0] == "tamamo-ec-client new"
    assert "tamamo-ec-client resumed" in seen[1:] and set(seen[1:]) <= {"tamamo-ec-client new", "tamamo-ec-client resumed"}


@pytest.mark.parametrize("per_request", [False, True])
def test_through_a_socks5_proxy(native, files, asking, per_request):
    socks = Socks5()
    try:
        session = {} if per_request else {"proxy": socks.url}
        request = {"proxy": socks.url} if per_request else {}
        with Session(verify=False, timeout=10, cert=files["ec.pem"], **session) as s:
            assert s.get(f"{asking}/", **request).text == "tamamo-ec-client"
        assert [entry[0] for entry in socks.log] == ["connect"]
    finally:
        socks.close()


@pytest.mark.parametrize("profile", ["chrome_152", "okhttp4_android_13"])
def test_the_fingerprint_does_not_change(native, files, profile):
    # a server that does not ask gets the same ClientHello and HTTP/2 preface
    plain, with_cert = tamamo.describe(profile), tamamo.describe(profile, cert=files["ec.pem"])
    for key in ["ja4", "akamai_fingerprint"] + (["ja3"] if profile.startswith("okhttp") else []):
        assert with_cert[key] == plain[key], key


def test_a_server_that_does_not_ask_gets_no_certificate(native, files):
    httpd = _serve(_plainTls(files))
    try:
        with Session(verify=False, timeout=10, cert=files["ec.pem"]) as s:
            assert s.get(f"https://127.0.0.1:{httpd.server_address[1]}/").text == "none"
    finally:
        httpd.shutdown()


def _plainTls(files) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(files["server.pem"])
    return ctx


def test_http2(native, files):
    server = H2Server()
    server.ctx.verify_mode = ssl.CERT_REQUIRED
    server.ctx.load_verify_locations(cadata=CLIENT_CA)
    url = f"https://127.0.0.1:{server.port}/"
    with Session(verify=False, timeout=10, http_version="2", cert=files["ec.pem"]) as s:
        r = s.get(url)
        assert (r.status_code, r.http_version, r.text) == (200, "2", "ok")
    # the server's alert, or a reset before it is read; never a wait for the timeout
    # (HTTP/2 used to retry a new connection that the server ended, with backoff)
    for _ in range(20):
        with Session(verify=False, timeout=5, http_version="2") as s:
            with pytest.raises((tamamo.TLSError, tamamo.ConnectionClosed, tamamo.ConnectError)):
                s.get(url)


def test_redirect_hops_on_another_route_get_it(native, files, asking):
    # the first request goes through a proxy and its redirect, by no_proxy, goes
    # direct: the session of that route presents the certificate too
    proxy = AuthProxy(None)
    try:
        port = asking.rsplit(":", 1)[1]
        with Session(verify=False, timeout=10, cert=files["ec.pem"], proxy=proxy.url(), no_proxy="localhost") as s:
            r = s.get(f"{asking}/go?to=https://localhost:{port}/")
        assert r.text == "tamamo-ec-client" and r.url.startswith("https://localhost:")
        assert [entry[0] for entry in proxy.log] == ["CONNECT"]
    finally:
        proxy.close()


def test_the_files_are_read_once(native, files, asking, tmp_path):
    path = tmp_path / "client.pem"
    path.write_text(EC_CLIENT)
    with Session(verify=False, timeout=10, cert=str(path)) as s:
        path.unlink()
        assert s.get(f"{asking}/").text == "tamamo-ec-client"


def test_async_session_and_module_functions(native, files, asking):
    async def main():
        async with AsyncSession(verify=False, timeout=10, cert=files["ec.pem"]) as s:
            return (await s.get(f"{asking}/")).text

    assert asyncio.run(main()) == "tamamo-ec-client"
    assert tamamo.get(f"{asking}/", verify=False, timeout=10, cert=files["ec.pem"]).text == "tamamo-ec-client"


@pytest.fixture
def https_proxy(files):
    made = []

    def make(asks: bool = True, version: ssl.TLSVersion | None = None, optional: bool = False):
        ctx = _asking(files, version) if asks else _plainTls(files)
        if optional:
            ctx.verify_mode = ssl.CERT_OPTIONAL
        proxy = AuthProxy(None, ctx=ctx)
        made.append(proxy)
        return proxy

    yield make
    for proxy in made:
        proxy.close()


@pytest.fixture(scope="module")
def targets():
    plain = ThreadingHTTPServer(("127.0.0.1", 0), Names)
    threading.Thread(target=plain.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{plain.server_address[1]}"
    plain.shutdown()


@pytest.mark.parametrize("per_request", [False, True])
def test_proxy_cert_goes_to_an_https_proxy(native, files, https_proxy, targets, per_request):
    # through the proxy's TLS leg: http:// requests forwarded to it and https://
    # requests in a CONNECT tunnel; the server behind the tunnel gets no certificate
    proxy = https_proxy()
    tls_target = _serve(_plainTls(files))
    try:
        session = {} if per_request else {"proxy": proxy.url()}
        request = {"proxy": proxy.url()} if per_request else {}
        with Session(verify=False, timeout=10, proxy_verify=False, proxy_cert=files["ec.pem"], **session) as s:
            assert s.get(f"{targets}/", **request).text == "none"
            assert s.get(f"https://127.0.0.1:{tls_target.server_address[1]}/", **request).text == "none"
        assert [entry[0] for entry in proxy.log] == ["GET", "CONNECT"]
    finally:
        tls_target.shutdown()


@pytest.mark.parametrize("client", ["chrome", "okhttp", "ja3"])
def test_cert_does_not_go_to_the_proxy(native, files, https_proxy, targets, asking, client):
    # cert= is for the servers: a proxy that asks gets only proxy_cert=
    proxy = https_proxy(optional=True)
    with Session(verify=False, timeout=10, proxy=proxy.url(), proxy_verify=False, cert=files["ec.pem"],
                 **_CLIENTS[client]) as s:
        assert s.get(f"{targets}/").text == "none"
        assert s.get(f"{asking}/").text == "tamamo-ec-client"
    assert len(proxy.peers) >= 2 and set(proxy.peers) == {None}


@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("version, alert", [
    (ssl.TLSVersion.TLSv1_2, "handshake failure"),
    (ssl.TLSVersion.TLSv1_3, "certificate required"),
])
def test_a_proxy_that_refuses_raises_a_final_proxy_error(native, files, https_proxy, targets, version, alert, method):
    # TLS 1.2: the proxy refuses during the handshake; TLS 1.3: after it, and its
    # alert can come before, after or while the request (and its body) goes out.
    # The same for http:// and https:// targets, and not retried: the same
    # certificate, or none, again. A reset can discard the alert (Windows does, for
    # data the proxy did not read): that one is retryable, as any reset — retried
    # for a GET; a POST raises it, as the request may have gone out. Never the
    # write to the connection that the alert closed ("use of closed network connection")
    proxy = https_proxy(version=version)
    refused = attempts = 0
    with Session(verify=False, timeout=10, retries=3, proxy=proxy.url(), proxy_verify=False,
                 cert=files["ec.pem"]) as s:
        for _ in range(10):
            for url in [f"{targets}/", "https://127.0.0.1:9/"]:
                with pytest.raises(tamamo.RequestError) as info:
                    s.request(method, url, data=b"x" * 65536 if method == "POST" else None)
                error = info.value
                attempts += error.attempts
                if isinstance(error, tamamo.ProxyError):
                    assert f"proxy: remote error: tls: {alert} [{method} " in str(error)
                    assert not error.retryable
                    refused += 1
                else:
                    # the reset: a GET is sent again until the retries run out
                    assert error.retryable and "use of closed" not in str(error), repr(error)
                    assert error.attempts == (4 if method == "GET" else 1)
    # the reset is rare on an idle machine (1 in 25 to 100 POSTs), but under load it
    # can take half of them: many still get the alert. Each attempt is one
    # connection to the proxy.
    assert refused >= 5 and proxy.conns == attempts and proxy.log == []


def test_a_redirect_hop_through_the_proxy_presents_proxy_cert(native, files, https_proxy, targets):
    # the first request goes direct (no_proxy), its redirect through the https:// proxy:
    # the route of that hop presents proxy_cert to the proxy
    proxy = https_proxy()
    port = targets.rsplit(":", 1)[1]
    with Session(verify=False, timeout=10, proxy=proxy.url(), proxy_verify=False, no_proxy="127.0.0.1",
                 proxy_cert=files["ec.pem"]) as s:
        r = s.get(f"{targets}/go?to=http://localhost:{port}/")
    assert r.text == "none" and r.url == f"http://localhost:{port}/"
    assert [entry[0] for entry in proxy.log] == ["GET"] and proxy.peers == ["tamamo-ec-client"]


def test_proxy_cert_does_not_go_to_the_server(native, files, https_proxy, asking):
    # proxy_cert= is for the proxy: a server behind it that asks gets only cert=
    proxy = https_proxy(asks=False)
    with Session(verify=False, timeout=10, proxy=proxy.url(), proxy_verify=False, proxy_cert=files["ec.pem"]) as s:
        with pytest.raises((tamamo.TLSError, tamamo.ConnectionClosed, tamamo.ConnectError)):
            s.get(f"{asking}/")
    with Session(verify=False, timeout=10, proxy=proxy.url(), proxy_verify=False, cert=(files["rsa.crt"], files["rsa.key"]),
                 proxy_cert=files["ec.pem"]) as s:
        assert s.get(f"{asking}/").text == "tamamo-rsa-client"


@pytest.mark.parametrize("option", ["cert", "proxy_cert"])
@pytest.mark.parametrize("value, message", [
    (lambda f: (f["ec.pem"], f["other.key"]),
     lambda f: f"{f['other.key']!r} holds a private key that does not match the certificate"),
    (lambda f: (f["rsa.crt"], f["encrypted.key"]),
     lambda f: f"{f['encrypted.key']!r} holds an encrypted private key; give the key without a password"),
    (lambda f: f["rsa.crt"], lambda f: f"{f['rsa.crt']!r} holds no PEM private key"),
    (lambda f: (f["rsa.key"], f["rsa.key"]), lambda f: f"{f['rsa.key']!r} holds no PEM certificate"),
    (lambda f: f["dir"], lambda f: f"{f['dir']!r} is a directory, not a PEM file"),
    (lambda f: "", lambda f: "the path is empty"),
])
def test_bad_files_are_reported_when_the_session_is_created(native, files, option, value, message):
    with pytest.raises(SessionConfigurationError) as info:
        Session(**{option: value(files)})
    assert str(info.value) == f"{option}: {message(files)}"


def test_a_missing_file_is_reported(native, files):
    missing = files["ec.pem"] + ".missing"
    with pytest.raises(SessionConfigurationError, match=r"^cert: cannot read .*\.missing'?: \[Errno 2\]"):
        Session(cert=missing)


@pytest.mark.parametrize("value", [5, ("a",), ("a", "b", "c"), b"client.pem"])
def test_cert_takes_a_path_or_a_pair(value):
    with pytest.raises(SessionConfigurationError, match=r"^cert must be the path of a PEM file with the certificate "
                                                        r"and its key, or a \(certificate file, key file\) pair, got "):
        Session(cert=value)


@pytest.mark.parametrize("value, message", [
    (("a", 1), "the key file must be a path, got int"),
    ([None, "b"], "the certificate file must be a path, got NoneType"),
])
def test_a_pair_names_the_item_that_is_no_path(value, message):
    with pytest.raises(SessionConfigurationError) as info:
        Session(cert=value)
    assert str(info.value) == f"cert: {message}"


def test_an_old_library_says_so(files, monkeypatch):
    class Old:  # a library without tamamo_cert_add
        pass

    monkeypatch.setattr(tamamo, "_native", lambda: Old())
    with pytest.raises(SessionConfigurationError, match=r"^cert: the native library .+ is older than this package "
                                                        r"\(it has no tamamo_cert_add\); rebuild native/$"):
        Session(cert=files["ec.pem"])


def test_cert_is_fixed_and_not_in_the_profile(native, files):
    with Session(cert=files["ec.pem"], proxy_cert=files["ec.pem"]) as s:
        with pytest.raises(AttributeError, match="'cert' is fixed for the lifetime of a session"):
            s.cert = None
        exported = json.dumps(s.export_profile())
    assert "cert" not in exported and "ec.pem" not in exported
