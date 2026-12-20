"""The requests and httpx adapters (tamamo.adapters), against loopback servers."""
from __future__ import annotations

import asyncio
import gzip
import io
import json
import socket
import sys
import threading
import time
from urllib.parse import urlsplit

import pytest

import tamamo

from httpbin_local import Handler, _Server

PROFILE = "chrome_146"
STREAM = bytes(i % 256 for i in range(100000))  # httpbin_local's /stream-bytes/100000


class _AdapterHandler(Handler):
    """httpbin_local's endpoints, plus chunked request bodies, repeated response headers
    (/multi), a body cut off (/cut) and a body that stalls (/slow-body)."""

    def _body(self) -> bytes:
        if "chunked" not in self.headers.get("Transfer-Encoding", "").lower(): return super()._body()
        parts = []
        while size := int(self.rfile.readline().split(b";")[0], 16):
            parts.append(self.rfile.read(size))
            self.rfile.readline()
        self.rfile.readline()  # the CRLF after the last chunk (no trailers)
        return b"".join(parts)

    def do_HEAD(self):
        return self.do_GET()

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in _CODED or path == "/broken-gzip":  # codings tamamo does not decode, or decodes one of
            codings, body = _CODED.get(path, (["x-gzip"], b"not gzip at all"))
            return self._send(body=body, content_type="text/plain", headers=[("Content-Encoding", c) for c in codings])
        if path == "/multi":
            return self._send(body=b"ok", content_type="text/plain", headers=[
                ("X-Multi", "a"), ("X-Multi", "b"), ("Set-Cookie", "m1=1; Path=/"), ("Set-Cookie", "m2=2; Path=/")])
        if path in ("/cut", "/slow-body"):
            self.send_response(200)
            self.send_header("Content-Length", "100000" if path == "/cut" else "20")
            self.end_headers()
            self.wfile.write(b"x" * 10)
            self.wfile.flush()
            if path == "/slow-body":
                time.sleep(1.5)
                self.wfile.write(b"y" * 10)
            self.close_connection = True
            return None
        return super().do_GET()


_PLAIN = b"decoded once and only once\n" * 20
_CODED = {
    "/x-gzip": (["x-gzip"], gzip.compress(_PLAIN)),
    "/upper-gzip": (["GZIP"], gzip.compress(_PLAIN)),
    "/gzip-gzip": (["gzip, gzip"], gzip.compress(gzip.compress(_PLAIN))),
    "/two-gzip-headers": (["gzip", "gzip"], gzip.compress(gzip.compress(_PLAIN))),
}


class _QuietServer(_Server):
    def handle_error(self, request, client_address):
        """A stream closed early drops its connection; the reset that the idle keep-alive
        handler then reads is expected, anything else is still printed."""
        if not isinstance(sys.exc_info()[1], ConnectionError): super().handle_error(request, client_address)


@pytest.fixture(scope="module")
def server():
    try:
        tamamo.Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")
    httpd = _QuietServer(("127.0.0.1", 0), _AdapterHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def refused() -> str:
    """The URL of a loopback port that nothing listens on."""
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return f"http://127.0.0.1:{port}/"


@pytest.fixture(scope="module")
def direct(server) -> list[tuple[str, str]]:
    """The headers, in order, that tamamo itself sends with the profile."""
    with tamamo.Session(client_identifier=PROFILE) as session:
        return list(session.get(f"{server}/headers").json()["headers"].items())


# -- requests ----------------------------------------------------------------

@pytest.fixture
def requests():
    return pytest.importorskip("requests")


@pytest.fixture
def rs(requests):
    from tamamo.adapters.requests import TamamoAdapter
    session = requests.Session()
    adapter = TamamoAdapter(profile=PROFILE)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    yield session
    session.close()


def test_requests_sends_the_profile_headers_instead_of_its_defaults(rs, server, direct):
    r = rs.get(f"{server}/headers")
    assert r.status_code == 200 and r.reason == "OK"
    assert list(r.json()["headers"].items()) == direct  # same set, values and order as tamamo's own
    assert "python-requests" not in r.json()["headers"]["User-Agent"]
    assert rs.get_adapter(server).session.headers["User-Agent"] == r.json()["headers"]["User-Agent"]


def test_requests_keeps_explicit_headers(rs, server):
    rs.headers["X-Session"] = "s"
    sent = rs.get(f"{server}/headers", headers={"User-Agent": "mine/1.0", "Accept": "application/json",
                                                "X-Trace": "1"}).json()["headers"]
    assert (sent["User-Agent"], sent["Accept"], sent["X-Trace"], sent["X-Session"]) == ("mine/1.0", "application/json", "1", "s")


def test_requests_bodies(rs, server):
    r = rs.post(f"{server}/post", json={"a": [1, 2]})
    assert r.json()["json"] == {"a": [1, 2]} and r.json()["headers"]["Content-Type"] == "application/json"
    r = rs.post(f"{server}/post", data={"a": "1", "b": "x y"})
    assert r.json()["form"] == {"a": "1", "b": "x y"}
    r = rs.put(f"{server}/put", data=b"raw\x01")
    assert r.json()["data"] == "raw\x01" and r.json()["headers"]["Content-Length"] == "4"
    assert "Content-Type" not in r.json()["headers"]  # requests sends no type with bytes, nor does the adapter
    r = rs.post(f"{server}/post", data=io.BytesIO(b"file body"))
    assert r.json()["data"] == "file body"
    r = rs.post(f"{server}/post", data=(part for part in (b"chunk-1,", "chunk-2")))
    sent = r.json()["headers"]
    assert r.json()["data"] == "chunk-1,chunk-2"
    assert sent["Transfer-Encoding"] == "chunked" and "Content-Length" not in sent


def test_requests_owns_cookies_and_redirects(rs, server):
    r = rs.get(f"{server}/cookies/set?a=1&b=2")
    assert [h.status_code for h in r.history] == [302] and r.url == f"{server}/cookies"
    assert r.json() == {"cookies": {"a": "1", "b": "2"}}  # sent by requests on the redirect
    assert rs.cookies.get_dict() == {"a": "1", "b": "2"}
    assert len(rs.get_adapter(server).session.cookies) == 0  # tamamo's jar kept nothing
    rs.cookies.clear()
    assert rs.get(f"{server}/cookies").json() == {"cookies": {}}
    r = rs.get(f"{server}/redirect/3")
    assert len(r.history) == 3 and r.url == f"{server}/get"
    r = rs.get(f"{server}/redirect/1", allow_redirects=False)
    assert r.status_code == 302 and r.is_redirect and r.history == []


def test_requests_repeated_headers_and_cookies_of_one_response(rs, server):
    r = rs.get(f"{server}/multi")
    assert r.headers["X-Multi"] == "a, b"  # joined, as urllib3 joins them
    assert r.cookies.get_dict() == {"m1": "1", "m2": "2"} and rs.cookies.get_dict() == {"m1": "1", "m2": "2"}


def test_requests_stream(rs, server):
    with rs.get(f"{server}/stream-bytes/100000", stream=True) as r:
        first = r.raw.read(10)
        assert first + b"".join(r.iter_content(8192)) == STREAM
    with rs.get(f"{server}/stream-bytes/100000", stream=True) as r:
        assert b"".join(r.iter_content(None)) == STREAM
    with rs.get(f"{server}/json", stream=True) as r:
        assert json.loads(b"\n".join(r.iter_lines()))["slideshow"]["title"] == "Sample Slide Show"


def test_requests_gzip_is_decoded_once(rs, server):
    r = rs.get(f"{server}/gzip")
    assert r.headers["Content-Encoding"] == "gzip"  # the server's headers, as with urllib3
    assert r.json()["gzipped"] is True
    assert r.json()["headers"]["Accept-Encoding"] == rs.get_adapter(server).session.headers["Accept-Encoding"]
    with rs.get(f"{server}/gzip", stream=True) as r:
        assert json.loads(r.raw.read())["gzipped"] is True


@pytest.mark.parametrize("path", sorted(_CODED))
def test_requests_decodes_what_tamamo_did_not(rs, server, path):
    r = rs.get(f"{server}{path}")
    assert r.content == _PLAIN and r.headers["Content-Encoding"] == ", ".join(_CODED[path][0])
    with rs.get(f"{server}{path}", stream=True) as r:
        assert b"".join(r.iter_content(7)) == _PLAIN


def test_requests_body_that_fails_to_decode(rs, server, requests):
    with pytest.raises(requests.exceptions.ContentDecodingError):
        rs.get(f"{server}/broken-gzip")


def test_requests_timeouts(rs, server, requests):
    with pytest.raises(requests.exceptions.ReadTimeout) as info:
        rs.get(f"{server}/delay/2", timeout=0.3)
    assert isinstance(info.value.__cause__, tamamo.ReadTimeout) and info.value.request.url == f"{server}/delay/2"
    with pytest.raises(requests.exceptions.ReadTimeout):
        rs.get(f"{server}/delay/2", timeout=(2, 0.3))
    r = rs.get(f"{server}/slow-body", stream=True, timeout=(2, 0.3))
    with pytest.raises(requests.exceptions.ReadTimeout):
        r.content
    with pytest.raises(ValueError):
        rs.get(f"{server}/get", timeout=(1, 2, 3))
    import urllib3
    with pytest.raises(requests.exceptions.ReadTimeout):
        rs.get(f"{server}/delay/2", timeout=urllib3.Timeout(connect=2, read=0.3))
    with pytest.raises(requests.exceptions.Timeout):
        rs.get(f"{server}/delay/2", timeout=urllib3.Timeout(total=0.3))
    assert rs.get(f"{server}/get", timeout=urllib3.Timeout(connect=2)).status_code == 200


def test_requests_connection_errors(rs, server, refused, requests):
    with pytest.raises(requests.exceptions.ConnectionError) as info:
        rs.get(refused)
    assert not isinstance(info.value, requests.exceptions.Timeout)
    assert isinstance(info.value.__cause__, tamamo.ConnectError) and info.value.request.url == refused
    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        rs.get(f"{server}/cut")


def test_requests_proxies(rs, server):
    # the loopback server answers an absolute-form request as a forward proxy would
    r = rs.get("http://example.invalid/headers", proxies={"http": server})
    assert r.json()["headers"]["Host"] == "example.invalid"


def test_requests_verify_and_cert_take_a_session_of_their_own(rs, server):
    adapter = rs.get_adapter(server)
    assert rs.get(f"{server}/get", verify=False).status_code == 200
    assert rs.get(f"{server}/get", verify=False).status_code == 200
    assert len(adapter._variants) == 1
    adapter.close()
    assert adapter._variants == {}
    # a closed adapter opens a new session, as HTTPAdapter opens new pools
    assert rs.get(f"{server}/get").status_code == 200 and not adapter.session._core._closed


def test_requests_header_values(rs, server, requests):
    assert rs.get(f"{server}/headers", headers={"X-Text": "caf\u00e9".encode()}).json()["headers"]["X-Text"] == \
        "caf\u00e9".encode().decode("latin-1")  # UTF-8 bytes as they are
    with pytest.raises(requests.exceptions.InvalidHeader):
        rs.get(f"{server}/headers", headers={"X-Text": b"caf\xe9"})


def test_requests_environment_ca_bundle(requests, server, monkeypatch):
    from tamamo.adapters.requests import TamamoAdapter
    bundle = pytest.importorskip("certifi").where()
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", bundle)
    with tamamo.Session(client_identifier=PROFILE) as session, requests.Session() as rs:
        rs.mount("http://", TamamoAdapter(session=session))
        assert rs.get(f"{server}/get").status_code == 200  # the given session verifies as it does
    with requests.Session() as rs:
        adapter = TamamoAdapter(profile=PROFILE)
        rs.mount("http://", adapter)
        assert rs.get(f"{server}/get").status_code == 200
        assert list(adapter._variants) == [(bundle, None)]  # as requests: verify with the bundle


def test_requests_adapter_over_a_given_session(requests, server):
    from tamamo.adapters.requests import TamamoAdapter
    with tamamo.Session(client_identifier="firefox_147") as session:
        rs = requests.Session()
        rs.mount("http://", TamamoAdapter(session=session))
        assert rs.get(f"{server}/cookies/set?a=1").json() == {"cookies": {"a": "1"}}
        assert len(session.cookies) == 0
        assert "Firefox/147" in rs.get(f"{server}/headers").json()["headers"]["User-Agent"]
        with pytest.raises(tamamo.SessionConfigurationError):
            rs.get(f"{server}/get", verify=False)  # fixed by the given session
        rs.close()
        assert session.get(f"{server}/get").status_code == 200  # still open
        with pytest.raises(TypeError):
            TamamoAdapter(session=session, profile=PROFILE)
    with tamamo.Session(cookies={"sid": "1"}) as session, pytest.raises(ValueError):
        TamamoAdapter(session=session)
    with pytest.raises(TypeError):
        TamamoAdapter(cookies={"sid": "1"})


@pytest.mark.parametrize("error, expected", [
    (tamamo.ConnectTimeout, "ConnectTimeout"), (tamamo.ReadTimeout, "ReadTimeout"), (tamamo.WriteTimeout, "Timeout"),
    (tamamo.ProxyError, "ProxyError"), (tamamo.TLSError, "SSLError"), (tamamo.ConnectError, "ConnectionError"),
    (tamamo.ConnectionClosed, "ConnectionError"), (tamamo.ResponseTooLarge, "RequestException")])
def test_requests_exception_mapping(requests, error, expected):
    from tamamo.adapters.requests import _error
    request = requests.Request("GET", "http://example.invalid/").prepare()
    mapped = _error(error("boom", stage="read"), request)
    assert type(mapped) is getattr(requests.exceptions, expected) and mapped.request is request
    assert type(_error(tamamo.InvalidRequestError("invalid header 'a b'"), request)) is requests.exceptions.InvalidHeader
    assert type(_error(tamamo.InvalidRequestError("URL has no host"), request)) is requests.exceptions.InvalidURL


# -- httpx ---------------------------------------------------------------------

@pytest.fixture
def httpx():
    return pytest.importorskip("httpx")


@pytest.fixture
def hc(httpx):
    from tamamo.adapters.httpx import TamamoTransport
    with httpx.Client(transport=TamamoTransport(profile=PROFILE)) as client:
        yield client


def test_httpx_sends_the_profile_headers_instead_of_its_defaults(hc, server, direct):
    r = hc.get(f"{server}/headers")
    assert list(r.json()["headers"].items()) == direct
    assert "python-httpx" not in r.json()["headers"]["User-Agent"]
    assert r.http_version == "HTTP/1.1" and r.extensions["http_version"] == b"HTTP/1.1"
    sent = hc.get(f"{server}/headers", headers={"User-Agent": "mine/1.0", "Accept": "application/json",
                                                "X-Trace": "1"}).json()["headers"]
    assert (sent["User-Agent"], sent["Accept"], sent["X-Trace"]) == ("mine/1.0", "application/json", "1")


def test_httpx_bodies(hc, server):
    r = hc.post(f"{server}/post", json={"a": [1, 2]})
    assert r.json()["json"] == {"a": [1, 2]} and r.json()["headers"]["Content-Type"] == "application/json"
    assert hc.post(f"{server}/post", data={"a": "1"}).json()["form"] == {"a": "1"}
    r = hc.put(f"{server}/put", content=b"raw\x01")
    assert r.json()["data"] == "raw\x01" and "Content-Type" not in r.json()["headers"]
    r = hc.post(f"{server}/post", content=(part for part in (b"chunk-1,", b"chunk-2")))
    assert r.json()["data"] == "chunk-1,chunk-2" and r.json()["headers"]["Transfer-Encoding"] == "chunked"
    r = hc.post(f"{server}/post", data={"field": "v"}, files={"upload": ("a.txt", b"file body")})
    assert r.json()["form"] == {"field": "v"} and r.json()["files"] == {"upload": "file body"}


def test_httpx_owns_cookies_and_redirects(hc, server):
    r = hc.get(f"{server}/cookies/set?a=1", follow_redirects=True)
    assert [h.status_code for h in r.history] == [302] and r.json() == {"cookies": {"a": "1"}}
    assert dict(hc.cookies) == {"a": "1"} and len(hc._transport.session.cookies) == 0
    hc.cookies.clear()
    assert hc.get(f"{server}/cookies").json() == {"cookies": {}}
    assert len(hc.get(f"{server}/redirect/3", follow_redirects=True).history) == 3
    r = hc.get(f"{server}/redirect/1")
    assert r.status_code == 302 and r.has_redirect_location
    r = hc.get(f"{server}/multi")
    assert r.headers.get_list("X-Multi") == ["a", "b"] and dict(hc.cookies) == {"m1": "1", "m2": "2"}


def test_httpx_stream(hc, server):
    with hc.stream("GET", f"{server}/stream-bytes/100000") as r:
        assert b"".join(r.iter_bytes()) == STREAM
    with hc.stream("GET", f"{server}/stream-bytes/100000") as r:
        assert len(next(r.iter_raw(1024))) <= 1024
    assert r.is_closed


def test_httpx_gzip_is_decoded_once(hc, server):
    r = hc.get(f"{server}/gzip")
    assert "Content-Encoding" not in r.headers and "Content-Length" not in r.headers
    assert r.json()["gzipped"] is True
    r = hc.head(f"{server}/gzip")
    assert r.headers["Content-Encoding"] == "gzip" and "Content-Length" in r.headers


@pytest.mark.parametrize("path", sorted(_CODED))
def test_httpx_codings_tamamo_did_not_decode(hc, server, path):
    r = hc.get(f"{server}{path}")
    if path in ("/x-gzip", "/upper-gzip", "/gzip-gzip"):
        # tamamo passed the body through: httpx decodes it as over its own transport ("x-gzip" it does not know)
        assert r.headers["Content-Encoding"] == _CODED[path][0][0]
        if path != "/x-gzip": assert r.content == _PLAIN
    else:
        assert r.headers.get_list("Content-Encoding") == ["gzip"] and r.content == _PLAIN


def test_httpx_errors(hc, server, refused, httpx):
    with pytest.raises(httpx.ReadTimeout) as info:
        hc.get(f"{server}/delay/2", timeout=httpx.Timeout(2, read=0.3))
    assert isinstance(info.value.__cause__, tamamo.ReadTimeout) and str(info.value.request.url) == f"{server}/delay/2"
    with pytest.raises(httpx.ReadTimeout):
        with hc.stream("GET", f"{server}/slow-body", timeout=httpx.Timeout(2, read=0.3)) as r:
            r.read()
    with pytest.raises(httpx.ConnectError) as info:
        hc.get(refused)
    assert isinstance(info.value.__cause__, tamamo.ConnectError)
    with pytest.raises(httpx.RemoteProtocolError):
        hc.get(f"{server}/cut")


def test_httpx_transport_over_a_given_session(httpx, server):
    from tamamo.adapters.httpx import TamamoTransport
    with tamamo.Session(client_identifier="firefox_147") as session:
        with httpx.Client(transport=TamamoTransport(session=session)) as client:
            assert "Firefox/147" in client.get(f"{server}/headers").json()["headers"]["User-Agent"]
        assert session.get(f"{server}/get").status_code == 200  # the client's close left it open


@pytest.mark.parametrize("error, expected", [
    (tamamo.ConnectTimeout, "ConnectTimeout"), (tamamo.ReadTimeout, "ReadTimeout"), (tamamo.WriteTimeout, "WriteTimeout"),
    (tamamo.ProxyError, "ProxyError"), (tamamo.TLSError, "ConnectError"), (tamamo.ConnectError, "ConnectError"),
    (tamamo.ConnectionClosed, "RemoteProtocolError"), (tamamo.InvalidRequestError, "LocalProtocolError")])
def test_httpx_exception_mapping(httpx, error, expected):
    from tamamo.adapters.httpx import _error
    request = httpx.Request("GET", "http://example.invalid/")
    mapped = _error(error("boom", stage="connect"), request)
    assert type(mapped) is getattr(httpx, expected) and mapped.request is request
    assert type(_error(tamamo.ConnectError("reset", stage="body"), request)) is httpx.ReadError


@pytest.mark.asyncio
async def test_httpx_async_transport(httpx, server, direct):
    from tamamo.adapters.httpx import AsyncTamamoTransport

    async def parts():
        yield b"async-1,"
        await asyncio.sleep(0)
        yield b"async-2"

    async with httpx.AsyncClient(transport=AsyncTamamoTransport(profile=PROFILE)) as client:
        r = await client.get(f"{server}/headers")
        assert list(r.json()["headers"].items()) == direct and r.extensions["http_version"] == b"HTTP/1.1"
        assert (await client.post(f"{server}/post", json={"a": 1})).json()["json"] == {"a": 1}
        assert (await client.post(f"{server}/post", content=parts())).json()["data"] == "async-1,async-2"
        r = await client.get(f"{server}/cookies/set?a=1", follow_redirects=True)
        assert r.json() == {"cookies": {"a": "1"}} and dict(client.cookies) == {"a": "1"}
        async with client.stream("GET", f"{server}/stream-bytes/100000") as r:
            assert b"".join([chunk async for chunk in r.aiter_bytes()]) == STREAM
        assert (await client.get(f"{server}/gzip")).json()["gzipped"] is True
        with pytest.raises(httpx.ReadTimeout):
            await client.get(f"{server}/delay/2", timeout=httpx.Timeout(2, read=0.3))
