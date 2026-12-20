"""Offline-capable test suite: local HTTP server for wire-accurate checks,
native DLL smoke tests when the shared library is present."""
from __future__ import annotations

import asyncio
import http.cookiejar
import inspect
import io
import json
import re
import threading
import types
import typing
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import tamamo
from tamamo import (ALL_IDENTIFIERS, AsyncSession, CookieJar, InvalidRequestError, Profiles, Response,
                        Session, SessionConfigurationError, encode_multipart, find)
from tamamo.profiles import ALL_CLIENT_OS, default_headers, validate_os


# ---------------------------------------------------------------------------
# local test server
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "TamamoTest/1.0"

    def log_message(self, *args): pass

    def _send(self, code: int = 200, body: bytes = b"{}", content_type: str = "application/json", headers: list[tuple[str, str]] | None = None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or []): self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)

    def _echo(self, data: bytes = b""):
        body = json.dumps({"method": self.command, "path": self.path,
                           "headers": {k.lower(): v for k, v in self.headers.items()},
                           "cookies": self._cookies(), "body": data.decode("latin-1")}).encode()
        self._send(body=body)

    def _cookies(self) -> dict[str, str]:
        out: dict[str, str] = {}
        raw = self.headers.get("Cookie", "")
        for pair in raw.split(";"):
            name, sep, value = pair.strip().partition("=")
            if sep: out[name] = value
        return out

    def do_GET(self):
        if self.path == "/echo": return self._echo()
        if self.path == "/set-cookie":
            return self._send(headers=[("Set-Cookie", "sid=test123; Path=/"), ("Set-Cookie", "tracker=abc; Path=/; Secure")])
        if self.path == "/redirect-cookie":
            return self._send(302, headers=[("Location", "/final-cookie"), ("Set-Cookie", "hop=y; Path=/")])
        if self.path == "/final-cookie":
            return self._send(headers=[("Set-Cookie", "final=1; Path=/")])
        if self.path == "/chain":
            return self._send(302, headers=[("Location", "/chain2"), ("Set-Cookie", "c1=1; Path=/")])
        if self.path == "/chain2":
            return self._send(302, headers=[("Location", "/echo"), ("Set-Cookie", "c2=2; Path=/")])
        if self.path == "/gzip":
            import gzip as _gzip
            return self._send(body=_gzip.compress(b'{"packed": true}'), headers=[("Content-Encoding", "gzip")])
        if self.path == "/loop":
            return self._send(302, headers=[("Location", "/loop")])
        if self.path.startswith("/chain/"):  # /chain/<n>: n redirects, then 200
            n = int(self.path.rsplit("/", 1)[1])
            return self._send(302, headers=[("Location", f"/chain/{n - 1}")]) if n else self._send(200, b"end")
        if self.path.startswith("/set/"):
            return self._send(headers=[("Set-Cookie", f"{self.path[5:]}=1; Path=/")])
        return self._echo()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length) if length else b""
        if self.path.startswith("/r/"):  # /r/<code>: redirect to /echo
            return self._send(int(self.path[3:]), headers=[("Location", "/echo")])
        return self._echo(data)
    def do_HEAD(self): return self._send()
    def do_DELETE(self): return self._echo()
    def do_OPTIONS(self): return self._send()


@pytest.fixture(scope="module")
def server():
    class Server(ThreadingHTTPServer):
        request_queue_size = 128  # parallel tests open many connections at once
    httpd = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


@pytest.fixture(scope="module")
def native():
    try:
        session = Session(timeout=10)
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")
    session.close()
    return True


# ---------------------------------------------------------------------------
# profiles / defaults (pure python)
# ---------------------------------------------------------------------------

def test_profiles_are_upstream_v116_profiles():
    # 83 upstream v1.16.0 profiles + 48 extras implemented in the native adapter
    assert len(ALL_IDENTIFIERS) == 131
    assert Profiles.CHROME_152 == "chrome_152"
    assert find("firefox_1")[-1] == Profiles.LATEST_FIREFOX
    assert find("chrome_15") == ["chrome_150", "chrome_150_PSK", "chrome_152", "chrome_152_PSK"]
    assert find("edge")[:4] == ["edge_99", "edge_101", "edge_131", "edge_latest"]
    with pytest.raises(SessionConfigurationError, match="chrome_152"):
        Session(client_identifier="chrome152")


def test_extra_profiles_headers(native):
    edge = default_headers("edge_131")
    assert '"Microsoft Edge";v="131"' in edge["sec-ch-ua"]
    assert edge["user-agent"].endswith("Edg/131.0.0.0")
    tor = default_headers("tor_145")
    assert "rv:128.0" in tor["user-agent"]
    safari = default_headers("safari_macos_18_0")
    assert "Version/18.0" in safari["user-agent"]
    assert default_headers("safari_macos_18_0", None)["user-agent"] == default_headers("safari_macos_18_0")["user-agent"]


def test_ios_device_profiles_headers(native):
    # captured from an iPhone (iOS 26.7.3 and 27.2.1): Safari freezes the OS in its UA,
    # Chrome (CriOS) does not; apps (CFNetwork) send their own minimal set
    for ident, version in (("safari_ios_26_7", "Version/26.6.3"), ("safari_ios_27_2", "Version/27.2")):
        h = default_headers(ident)
        assert "iPhone OS 18_7 like Mac OS X" in h["user-agent"] and version in h["user-agent"]
        assert list(h)[:3] == ["Sec-Fetch-Dest", "User-Agent", "Accept"]  # HTTP/1.1 spelling
        assert h["accept-encoding"] == "gzip, deflate, br, zstd"
    assert "iPhone OS 27_2_1" in default_headers("chrome_ios_27_2")["user-agent"]
    assert "CriOS/" in default_headers("chrome_ios_26_7")["user-agent"]
    app = default_headers("cfnetwork_ios_27_2")
    assert list(app) == ["Accept", "User-Agent", "Accept-Language", "Accept-Encoding"]
    assert app["accept"] == "*/*" and "CFNetwork/3896.200.61 Darwin/27.2.0" in app["user-agent"]
    for ident in ("safari_ios_27_2", "chrome_ios_26_7", "cfnetwork_ios_26_7"):
        assert validate_os(None, ident) == "ios"
    # iPhone 8 (iOS 16.7.16): before iOS 26 Safari's UA has the real OS version
    old = default_headers("safari_ios_16_7")
    assert "iPhone OS 16_7_16 like Mac OS X" in old["user-agent"] and "Version/16.6.2 " in old["user-agent"]
    assert old["accept-encoding"] == "gzip, deflate, br" and old["sec-fetch-site"] == "none"


def test_macos_safari_profiles_headers(native):
    # GitHub's macOS runners (2026-12-10): Safari's UA keeps "Intel Mac OS X 10_15_7";
    # zstd from Safari 26.4 on (macOS 26.6.1 with 26.6: yes; Safari 26.0: no), but not on
    # macOS 15 (Safari 26.6 on macOS 15.7.9: no)
    for ident, version, zstd in (("safari_macos_18_0", "18.0", False), ("safari_macos_26_0", "26.0", False),
                                 ("safari_macos_26_6", "26.6", True), ("safari_macos_27_2", "27.2", True),
                                 ("safari_macos_26_6_on_15", "26.6", False)):
        h = default_headers(ident)
        assert h["user-agent"] == ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
                                   f"(KHTML, like Gecko) Version/{version} Safari/605.1.15")
        assert h["accept-encoding"] == "gzip, deflate, br" + (", zstd" if zstd else "")
        assert h["priority"] == "u=0, i" and h["sec-fetch-mode"] == "navigate"
        assert list(h)[-1] == "Connection" and validate_os(None, ident) == "macos"
    # Safari 26.0 (the iOS 26.0.1 Simulator) goes without zstd too
    assert default_headers("safari_ios_26_0")["accept-encoding"] == "gzip, deflate, br"
    assert "CFNetwork/1410.1 Darwin/22.6.0" in default_headers("cfnetwork_ios_16_7")["user-agent"]


def test_client_os_validation():
    assert validate_os(None, "chrome_152") == "windows"
    assert validate_os(None, "safari_ios_18_0") == "ios"
    assert validate_os(None, "okhttp4_android_13") == "android"
    assert validate_os(None, "safari_16_0") == "macos"
    assert validate_os("ANDROID", "chrome_152") == "android"
    with pytest.raises(ValueError, match="client_os"):
        validate_os("beos", "chrome_152")


def test_default_headers_per_profile_and_os():
    for identifier in ("chrome_152", "firefox_148", "safari_ios_26_0", "opera_91", "brave_146"):
        headers = default_headers(identifier)
        assert "user-agent" in headers and "accept" in headers and "accept-encoding" in headers
        assert "go-http-client" not in headers["user-agent"].lower()
    # okhttp profiles: no application defaults (the okhttp bridge adds UA/Accept-Encoding
    # on the wire); header_style="raw" sends them as application defaults instead
    assert default_headers("okhttp4_android_13") == {}
    raw = default_headers("okhttp4_android_13", header_style="raw")
    assert raw == {"user-agent": "okhttp/4.12.0", "accept": "*/*", "accept-encoding": "gzip"}
    chrome_win = default_headers("chrome_152", "windows")
    chrome_android = default_headers("chrome_152", "android")
    assert chrome_win["sec-ch-ua-mobile"] == "?0" and chrome_android["sec-ch-ua-mobile"] == "?1"
    assert chrome_win["sec-ch-ua-platform"] == '"Windows"' and chrome_android["sec-ch-ua-platform"] == '"Android"'
    assert "iphone" in default_headers("chrome_152", "ios")["user-agent"].lower()


def test_session_starts_with_default_headers_not_empty(native):
    session = Session()
    assert session.headers["user-agent"].startswith("Mozilla/5.0")
    assert len(session.headers) >= 8
    # override merges over defaults
    custom = Session(headers={"Accept": "application/json"})
    assert custom.headers["accept"] == "application/json"
    assert "user-agent" in custom.headers


def test_header_order_follows_dict_insertion():
    session = Session(headers={"X-Custom": "1"})
    # insertion order of defaults + override is what hits the wire
    assert list(session.headers) == list(dict.fromkeys(list(default_headers(session.client_identifier)) + ["X-Custom"]))


# ---------------------------------------------------------------------------
# response conveniences
# ---------------------------------------------------------------------------

def test_response_conveniences():
    response = Response(200, {"content-type": ["application/json"]}, {}, b'{"ok":true}', "https://example.test", "HTTP/2.0")
    assert response.ok and response.json() == {"ok": True}
    assert response.http_version == "2"
    assert response["Content-Type"] == "application/json"
    assert "Response [200]" in repr(response)


def test_multipart_order_and_wire_format():
    body, content_type = encode_multipart([("key", "uploads/42"), ("policy", "abc")], [("file", ("blob", b"%PDF", "application/pdf"))], "----WebKitFormBoundary0123456789abcdef")
    assert content_type.endswith("0123456789abcdef")
    assert body.index(b'name="key"') < body.index(b'name="policy"') < body.index(b'name="file"')
    assert b"%PDF\r\n" in body and body.endswith(b"--\r\n")


def test_multipart_requests_compat():
    import io
    # tuple arities 2..4, bare file object, mimetype guessing, CR/LF/quote escaping
    body, _ = encode_multipart(
        [("k", "v"), ("multi", ["1", "2"])],
        [("f1", ("doc.pdf", b"%PDF")),                       # len 2 -> guessed type
         ("f2", ("r.txt", "text content")),                  # str content
         ("f3", ("w\"n.txt", b"x", None, {"X-Extra": "1"})),  # len 4 + escaping
         ("f4", io.BytesIO(b"stream"))],                     # bare readable
        "----WebKitFormBoundary0123456789abcdef")
    assert b'filename="doc.pdf"\r\nContent-Type: application/pdf' in body
    assert b'filename="r.txt"\r\nContent-Type: text/plain' in body
    assert b'name="multi"\r\n\r\n1' in body and b'name="multi"\r\n\r\n2' in body
    assert b'filename="w%22n.txt"' in body
    assert b"X-Extra: 1" in body
    assert b"Content-Type: application/octet-stream" in body  # BytesIO no-ext -> default
    with pytest.raises(ValueError, match="file spec"):
        encode_multipart(None, [("bad", ("a", b"b", "c", "d", "e"))])


def test_multipart_names_and_contents_as_requests_takes_them():
    import array
    from tamamo import _encodeBody
    # names and filenames as bytes (UTF-8, as requests decodes them) or numbers (their
    # text; requests fails on them); any byte buffer as content, as urllib3 sends it
    body, _ = encode_multipart({b"b": "1", 2: "x"}, [(b"f", (b"n\xc3\xbc.bin", array.array("B", b"AB"))),
                                                      ("g", ("m", memoryview(b"abcdef")[::2]))], "B")
    assert body == (b'--B\r\nContent-Disposition: form-data; name="b"\r\n\r\n1\r\n'
                    b'--B\r\nContent-Disposition: form-data; name="2"\r\n\r\nx\r\n'
                    b'--B\r\nContent-Disposition: form-data; name="f"; filename="n\xc3\xbc.bin"\r\n'
                    b'Content-Type: application/octet-stream\r\n\r\nAB\r\n'
                    b'--B\r\nContent-Disposition: form-data; name="g"; filename="m"\r\n'
                    b'Content-Type: application/octet-stream\r\n\r\nace\r\n--B--\r\n')
    # an error in a field of data= says so, not files=; one in a file says files=
    with pytest.raises(InvalidRequestError, match=r"^data= with files=: the field b'\\xff'"):
        _encodeBody(data={b"\xff": "1"}, jsonBody=None, files={"f": b"x"}, headers={})
    with pytest.raises(InvalidRequestError, match=r"^data= with files=: the field <object.*must be a str"):
        _encodeBody(data={object(): "1"}, jsonBody=None, files={"f": b"x"}, headers={})
    with pytest.raises(InvalidRequestError, match=r"^files=: the file 'f': the content .*got float"):
        _encodeBody(data=None, jsonBody=None, files={"f": ("a", 5.0)}, headers={})
    # a name that cannot be the filename is an error of the name; each error names its file
    with pytest.raises(InvalidRequestError, match=r"^files=: the file b'\\xff': the name is not UTF-8"):
        _encodeBody(data=None, jsonBody=None, files={b"\xff": b"x"}, headers={})
    with pytest.raises(InvalidRequestError, match=r"^files=: the file <object.*: the name must be a str"):
        _encodeBody(data=None, jsonBody=None, files={object(): b"x"}, headers={})
    with pytest.raises(InvalidRequestError, match=r"^files=: the file 'f': the filename b'\\xff.txt' is not UTF-8"):
        _encodeBody(data=None, jsonBody=None, files={"f": (b"\xff.txt", b"x")}, headers={})
    # text that UTF-8 cannot encode (a lone surrogate)
    with pytest.raises(InvalidRequestError, match=r"^data= with files=: the field 'a': 'utf-8' codec can't encode"):
        _encodeBody(data={"a": "\ud800"}, jsonBody=None, files={"f": b"x"}, headers={})
    with pytest.raises(InvalidRequestError, match=r"^files=: the file 'f': 'utf-8' codec can't encode"):
        _encodeBody(data=None, jsonBody=None, files={"f": "\ud800"}, headers={})


def test_a_file_object_names_its_file_as_in_requests():
    # the basename of its name, str or bytes (requests: guess_filename); not a name that
    # starts with "<" or ends with ">" (before, only one that did both was left out)
    import io
    for name, filename in (("/tmp/a.txt", b'filename="a.txt"'), (b"/tmp/d\xc3\xbc.bin", b'filename="d\xc3\xbc.bin"'),
                           ("<stdin>", b'filename="f"'), ("<x", b'filename="f"'), ("x>", b'filename="f"')):
        handle = io.BytesIO(b"x")
        handle.name = name
        body, _ = encode_multipart(None, {"f": handle}, "B")
        assert filename in body, name


def test_invalid_http3_proxy_rejected_before_native_call():
    from tamamo import _validateTransport
    with pytest.raises(SessionConfigurationError, match="socks5"):
        _validateTransport(http_version="3", force_http1=False, disable_http3=False, proxy="http://localhost:8080", client_identifier="chrome_152")


# ---------------------------------------------------------------------------
# cookie jar (pure python)
# ---------------------------------------------------------------------------

def test_cookie_identity_and_domain_selection():
    jar = CookieJar()
    jar.set("token", "parent", domain=".example.com")
    jar.set("token", "host", domain="www.example.com")
    assert len(jar) == 2
    assert jar.to_dict(domain="www.example.com")["token"] == "host"
    assert jar.to_dict(domain="api.example.com")["token"] == "parent"
    jar.update({"token": "updated"}, domain=".example.com")
    assert len(jar) == 2
    assert jar.get("token") == "host"


# ---------------------------------------------------------------------------
# sync session over local server (native)
# ---------------------------------------------------------------------------

def test_sync_session_default_headers_on_wire(server, native):
    with Session() as session:
        r = session.get(f"{server}/echo")
        assert r.status_code == 200
        sent = r.json()["headers"]
        assert sent["user-agent"].startswith("Mozilla/5.0")
        assert "sec-ch-ua" in sent
        # defaults in Chrome's HTTP/1.1 order and spelling: Connection, then the client hints
        assert list(session.headers)[:2] == ["Connection", "sec-ch-ua"]


def test_sync_session_headers_update_and_replacement(server, native):
    with Session() as session:
        session.headers.update({"Accept": "application/json"})
        r = session.get(f"{server}/echo")
        assert r.json()["headers"]["accept"] == "application/json"
        session.headers = {"X-Only": "one"}
        r2 = session.get(f"{server}/echo")
        assert r2.json()["headers"].get("x-only") == "one"
        # profile defaults are gone; Go still injects its base UA (like requests does)
        assert "mozilla" not in r2.json()["headers"].get("user-agent", "").lower()


def test_cookie_roundtrip_and_updates(server, native):
    with Session() as session:
        session.get(f"{server}/set-cookie")
        jar = session.cookies.to_dict()
        assert jar["sid"] == "test123"
        assert jar["tracker"] == "abc"
        r = session.get(f"{server}/echo")
        assert r.json()["cookies"]["sid"] == "test123"
        # jar mutation propagates
        session.cookies.set("sid", "overwritten")
        r2 = session.get(f"{server}/echo")
        assert r2.json()["cookies"]["sid"] == "overwritten"


def test_cookie_update_on_redirect_hops(server, native):
    with Session() as session:
        r = session.get(f"{server}/redirect-cookie")
        assert r.status_code == 200
        jar = session.cookies.to_dict()
        # hop cookie (302 response) and final cookie both survive
        assert jar.get("hop") == "y"
        assert jar.get("final") == "1"
        r2 = session.get(f"{server}/echo")
        cookies = r2.json()["cookies"]
        assert cookies.get("hop") == "y" and cookies.get("final") == "1"


def test_cookie_chain_three_hops(server, native):
    with Session() as session:
        session.get(f"{server}/chain")
        jar = session.cookies.to_dict()
        assert jar.get("c1") == "1" and jar.get("c2") == "2"


def test_per_request_cookies_do_not_pollute_jar(server, native):
    with Session() as session:
        session.get(f"{server}/echo", cookies={"one_shot": "1"})
        assert "one_shot" not in session.cookies.to_dict()


def test_methods_and_shapes(server, native):
    with Session() as session:
        assert session.post(f"{server}/echo", json={"a": 1}).json()["headers"]["content-type"] == "application/json"
        assert session.post(f"{server}/echo", data={"f": "1"}).json()["headers"]["content-type"] == "application/x-www-form-urlencoded"
        assert session.head(f"{server}/echo").status_code == 200
        assert session.delete(f"{server}/echo").json()["method"] == "DELETE"
        assert session.options(f"{server}/echo").status_code == 200


def test_query_strings_and_bodies_take_the_forms_requests_takes(server, native):
    with Session() as session:
        def path(params):
            return session.get(f"{server}/echo", params=params).json()["path"]
        assert path("a=1&b=%20") == "/echo?a=1&b=%20"
        assert path(b"a=1") == "/echo?a=1"
        assert path([("a", 1), ("a", 2)]) == path({"a": [1, 2]}) == "/echo?a=1&a=2"
        assert path(types.MappingProxyType({"a": "x y"})) == "/echo?a=x+y"
        assert path([["a", 1], ["b", 2]]) == "/echo?a=1&b=2"  # pairs as lists, as requests takes them

        class Items:  # not a Mapping, but with items(), which urlencode takes
            def items(self):
                return [("a", "1")]
        assert path(Items()) == "/echo?a=1"
        # as in requests: None values are left out; any iterable of pairs is taken
        assert path({"a": None, "b": "1", "c": [1, None]}) == "/echo?b=1&c=1"
        assert path(pair for pair in [("a", "1")]) == path({"a": "1"}.items()) == "/echo?a=1"
        # before the fragment of the URL, as requests puts them: before, after it, and they
        # were not sent; after an empty query without "&"
        assert session.get(f"{server}/echo?q=1#frag", params={"k": "v w"}).json()["path"] == "/echo?q=1&k=v+w"
        assert session.get(f"{server}/echo#frag", params={"k": "v"}).json()["path"] == "/echo?k=v"
        assert session.get(f"{server}/echo?", params={"k": "v"}).json()["path"] == "/echo?k=v"
        assert session.get(f"{server}/echo?a?", params={"k": "v"}).json()["path"] == "/echo?a?&k=v"  # the query "a?"

        def sent(data, **kwargs):
            echo = session.post(f"{server}/echo", data=data, **kwargs).json()
            return echo["body"], echo["headers"].get("content-type")
        form = "application/x-www-form-urlencoded"
        assert sent(types.MappingProxyType({"f": "1"})) == sent([("f", "1")]) == sent((("f", "1"),)) == ("f=1", form)
        assert sent(Items()) == ("a=1", form)
        assert sent(bytearray(b"\x00\xff")) == sent(memoryview(b"\x00\xff")) == ("\x00\xff", "application/octet-stream")
        assert sent(memoryview(b"\x00a\xffb")[::2])[0] == "\x00\xff"  # not contiguous
        assert sent(b"raw", files={}) == ("raw", "application/octet-stream")  # empty files: none, as in requests
        assert sent({"a": None, "b": "2"}) == ("b=2", form) and sent({"a": None}) == ("", form)
        # an empty body is none, as in requests: no Content-Type
        assert sent({}) == sent([]) == sent(b"") == sent("") == sent(io.BytesIO()) == ("", None)
        assert sent(io.BytesIO(b"raw")) == ("raw", "application/octet-stream")
        assert sent(io.StringIO("text"))[0] == sent("text")[0] == "text"
        # a file is read once, so a retry sends the same body
        assert sent(io.BytesIO(b"again"), retries=tamamo.Retry(total=1, statuses={200}))[0] == "again"


@pytest.mark.parametrize("options, message", [
    ({"params": 5}, r"^params must be a dict, a list of \(name, value\) pairs, or a str; got int$"),
    ({"params": [1, 2]}, r"^params must be a dict or a list of \(name, value\) pairs$"),
    ({"params": b"\xff"}, r"^params as bytes must be ASCII"),
    ({"data": 5}, r"^data must be a dict or a list of \(name, value\) pairs \(a form\), bytes, a str, or a file object; got int$"),
    ({"data": ["x"]}, r"^data must be a dict or a list of \(name, value\) pairs$"),
    ({"data": b"x", "files": {"f": b"1"}}, r"^data= with files= must be a dict or a list of \(name, value\) pairs, .*; got bytes$"),
    ({"data": 5, "headers": {"Content-Length": "x"}}, r"^data must be a dict"),
    (lambda: {"data": iter([b"a"]), "headers": {"Content-Length": "x"}}, r"^Content-Length must be an integer, got 'x'$"),
    ({"cookies": "a=1"}, r"^cookies must be a dict, a cookie jar, or a list of cookies; got str \(a Cookie header goes "
                         r"into headers=\)$"),
    ({"cookies": [5]}, r"^cookies must be a dict, a cookie jar, or a list of cookies: cannot read a cookie from int$"),
    (lambda: {"data": io.TextIOWrapper(io.BytesIO(b"\xff"), encoding="utf-8")},
     r"^data: the file cannot be read as text \(.*\); open it in binary mode"),
    (lambda: {"files": {"f": io.TextIOWrapper(io.BytesIO(b"\xff"), encoding="utf-8")}},
     r"^files=: the file 'f' cannot be read as text \(.*\); open it in binary mode"),
    ({"files": {"f": ("a.txt",)}}, r"^files=: the file 'f': file spec must be \(filename, content"),
    ({"files": [("f",)]}, r"^files must be a dict or a list of \(name, file\) pairs"),
    ({"files": {"f": 1.5}}, r"^files=: the file 'f': the content of a file must be bytes, a str, or a file object; got float$"),
    (lambda: {"files": {"f": _closedFile()}}, r"^files=: the file 'f': I/O operation on closed file"),
    (lambda: {"files": [("g", ("g.bin", _closedFile()))]}, r"^files=: the file 'g': I/O operation on closed file"),
])
def test_bodies_and_query_strings_of_another_type_fail_before_sending(native, options, message):
    # each error of a file names it, as encode_multipart's errors do
    for retries in (0, 2):  # a session with retries reads the files first: the same error
        with Session(retries=retries) as session:
            with pytest.raises(tamamo.InvalidRequestError, match=message):
                session.post("http://127.0.0.1:9/", **(options() if callable(options) else options))


def _closedFile():
    handle = io.BytesIO(b"x")
    handle.close()
    return handle


def test_a_field_error_can_be_pickled_and_copied():
    import copy
    import pickle
    from tamamo.multipart import FieldError
    error = FieldError("the field 'a': bad", "data")
    error.add_note("a note")
    for clone in (pickle.loads(pickle.dumps(error)), copy.copy(error), copy.deepcopy(error)):
        assert (type(clone), str(clone), clone.argument, clone.__notes__) == (FieldError, "the field 'a': bad", "data",
                                                                                ["a note"])


def test_a_number_as_the_content_of_a_file_is_its_text():
    # as urllib3, which requests uses: files={"f": 5} sends "5"; before, five zero bytes
    from tamamo.multipart import encode_multipart
    body, _ = encode_multipart(None, {"f": 5}, boundary="b")
    assert body == b'--b\r\nContent-Disposition: form-data; name="f"; filename="f"\r\nContent-Type: application/octet-stream\r\n\r\n5\r\n--b--\r\n'


def test_request_cookies_from_a_stdlib_jar_or_cookie_objects(server, native):
    def cookie(name, domain):
        return http.cookiejar.Cookie(0, name, "v", None, False, domain, False, False, "/", True, False, None, True,
                                     None, None, {})
    stdlib = http.cookiejar.CookieJar()
    stdlib.set_cookie(cookie("here", "127.0.0.1"))
    stdlib.set_cookie(cookie("elsewhere", "example.com"))
    with Session() as session:
        assert session.get(f"{server}/echo", cookies=stdlib).json()["cookies"] == {"here": "v"}
        assert session.get(f"{server}/echo", cookies=list(stdlib)).json()["cookies"] == {"here": "v"}
        assert session.get(f"{server}/echo", cookies=[{"name": "a", "value": "1"}]).json()["cookies"] == {"a": "1"}
        assert not session.cookies


def _foreignJar(library):
    """A jar of requests, httpx or curl_cffi with a cookie for the test server, one for
    another host, and one of the same name for a third host."""
    if library == "requests":
        jar = pytest.importorskip("requests").cookies.RequestsCookieJar()
    elif library == "httpx":
        jar = pytest.importorskip("httpx").Cookies()
    else:
        jar = pytest.importorskip("curl_cffi.requests").Cookies()
    jar.set("here", "v", domain="127.0.0.1", path="/")
    jar.set("elsewhere", "v", domain="example.com", path="/")
    jar.set("here", "other", domain="example.org", path="/")
    return jar


@pytest.mark.parametrize("library", ["requests", "httpx", "curl_cffi"])
def test_cookies_from_the_jar_of_another_library_keep_their_domains(server, native, library):
    # these jars are mappings too, but name -> value would send every cookie to every host
    # (and httpx raises CookieConflict for the two "here"): the cookies for the URL only
    with Session() as session:
        assert session.get(f"{server}/echo", cookies=_foreignJar(library)).json()["cookies"] == {"here": "v"}
        assert not session.cookies
    with Session(cookies=_foreignJar(library)) as session:
        assert session.get(f"{server}/echo").json()["cookies"] == {"here": "v"}
        assert sorted(c["domain"] for c in session.cookies.export()) == ["127.0.0.1", "example.com", "example.org"]
    jar = CookieJar()
    jar.update(_foreignJar(library))
    assert jar.to_dict(url="https://example.org/") == {"here": "other"}


def test_top_level_sync_api(server, native):
    r = tamamo.get(f"{server}/echo", headers={"X-One": "1"})
    assert r.status_code == 200 and r.json()["headers"]["x-one"] == "1"


# ---------------------------------------------------------------------------
# async session (native)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_async_session_basic_and_cookies(server, native):
    async with AsyncSession() as session:
        r = await session.get(f"{server}/set-cookie")
        assert r.status_code == 200
        assert session.cookies.to_dict()["sid"] == "test123"
        r2 = await session.get(f"{server}/echo")
        assert r2.json()["cookies"]["sid"] == "test123"
        # parallel requests share the session safely
        rs = await asyncio.gather(*(session.get(f"{server}/echo") for _ in range(4)))
        assert all(x.status_code == 200 for x in rs)


@pytest.mark.asyncio
async def test_async_session_redirect_cookies(server, native):
    async with AsyncSession() as session:
        await session.get(f"{server}/chain")
        jar = session.cookies.to_dict()
        assert jar.get("c1") == "1" and jar.get("c2") == "2"


@pytest.mark.asyncio
async def test_closed_session_rejects_request(server, native):
    session = Session()
    session.close()
    with pytest.raises(SessionConfigurationError):
        session.get(f"{server}/echo")
    async_session = AsyncSession()
    await async_session.close()
    with pytest.raises(SessionConfigurationError):
        await async_session.get(f"{server}/echo")


@pytest.mark.asyncio
async def test_async_top_level_api(server, native):
    r = await tamamo.aget(f"{server}/echo", headers={"X-Async": "1"})
    assert r.json()["headers"]["x-async"] == "1"


def test_sync_async_api_parity():
    for method in ("request", "get", "post", "put", "patch", "delete", "options", "close", "reset_connection"):
        assert callable(getattr(Session, method))
        assert inspect.iscoroutinefunction(getattr(AsyncSession, method))


def test_executor_api_exists():
    assert callable(AsyncSession.configure_executor)


# ---------------------------------------------------------------------------
# live smoke (network) — skipped by default, run with --run-online
# ---------------------------------------------------------------------------

def pytest_addoption(parser):
    parser.addoption("--run-online", action="store_true", default=False, help="run tests that hit httpbin.org")


@pytest.fixture(scope="module")
def online(request):
    if not request.config.getoption("--run-online"):
        pytest.skip("online test; pass --run-online")
    return True


def test_live_httpbin_default_headers(online):
    with Session(timeout=30) as session:
        r = session.get("https://httpbin.org/get")
        assert r.status_code == 200
        sent = r.json()["headers"]
        assert sent["User-Agent"].startswith("Mozilla/5.0")
        assert sent["Sec-Ch-Ua-Platform"] == '"Windows"'


def test_live_httpbin_cookie_flow(online):
    with Session(timeout=30) as session:
        session.get("https://httpbin.org/cookies/set/live/1")
        r = session.get("https://httpbin.org/cookies")
        assert r.json()["cookies"]["live"] == "1"


def test_cookie_jar_keeps_concurrent_updates():
    # parallel requests (threads, AsyncSession workers) merge cookies at the same time;
    # set() without a lock would rebuild the list and drop other threads' cookies
    import sys
    jar = tamamo.CookieJar()
    interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-5)
    try:
        def work(t):
            for i in range(300): jar.set(f"c{t}_{i}", "v", domain="example.com")
        threads = [threading.Thread(target=work, args=(t,)) for t in range(8)]
        for t in threads: t.start()
        for t in threads: t.join()
    finally:
        sys.setswitchinterval(interval)
    assert len(jar) == 2400 and len({(c.name, c.domain, c.path) for c in jar}) == 2400


@pytest.mark.asyncio
async def test_async_gather_keeps_every_cookie(server, native):
    import sys
    interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-5)
    try:
        async with AsyncSession(timeout=10) as s:
            await asyncio.gather(*(s.get(f"{server}/set/k{i}") for i in range(64)))
            assert sorted(c.name for c in s.cookies) == sorted(f"k{i}" for i in range(64))
    finally:
        sys.setswitchinterval(interval)


@pytest.mark.parametrize("code, method", [(301, "GET"), (302, "GET"), (303, "GET"), (307, "POST"), (308, "POST")])
def test_redirect_request_headers_like_browsers(server, native, code, method):
    # a redirect that turns POST into GET drops the body headers and Origin (Chromium,
    # requests); no Referer is invented on redirect hops (Go set the redirecting URL)
    headers = {"Content-Type": "text/plain", "Content-Language": "en", "Origin": "https://a.example"}
    with Session(timeout=10) as s:
        r = s.post(f"{server}/r/{code}", data=b"payload", headers=headers)
        got = r.json()
        assert got["method"] == method and [h.status_code for h in r.history] == [code]
        kept = {k for k in ("content-type", "content-language", "origin") if k in got["headers"]}
        assert kept == (set() if method == "GET" else {"content-type", "content-language", "origin"})
        assert "referer" not in got["headers"]
        r = s.get(f"{server}/redirect-cookie", headers={"Referer": "https://ref.example/page"})
        assert s.get(f"{server}/chain").json()["headers"].get("referer") is None
        r = s.get(f"{server}/chain", headers={"Referer": "https://ref.example/page"})
        assert r.json()["headers"]["referer"] == "https://ref.example/page"


@pytest.mark.parametrize("code, method, sent, body", [
    (301, "POST", "GET", ""), (302, "POST", "GET", ""), (303, "POST", "GET", ""),
    (301, "PUT", "PUT", "payload"), (302, "PATCH", "PATCH", "payload"), (303, "PUT", "GET", ""),
    (307, "PUT", "PUT", "payload"), (308, "POST", "POST", "payload"),
])
def test_redirect_method_like_browsers(server, native, code, method, sent, body):
    # the Fetch standard: 301/302 change only POST to GET, 303 everything but GET/HEAD;
    # Go's client changes every method on 301/302 to GET and drops the body
    class Redirect(Handler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            data = self.rfile.read(length) if length else b""
            if self.path == "/go":
                return self._send(code, headers=[("Location", "/to")])
            return self._send(body=json.dumps({"method": self.command, "body": data.decode()}).encode())
        do_PUT = do_PATCH = do_POST

        def do_GET(self):
            return self._send(body=json.dumps({"method": "GET", "body": ""}).encode())

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        with Session(timeout=10) as s:
            r = s.request(method, f"http://127.0.0.1:{httpd.server_address[1]}/go", data=b"payload")
        assert r.json() == {"method": sent, "body": body} and [h.status_code for h in r.history] == [code]
    finally:
        httpd.shutdown()


_ALL_SENT = {"content-type", "content-encoding", "content-language", "content-location", "origin"}
_KEPT = _ALL_SENT - {"content-type"}


@pytest.mark.parametrize("style, method, data, codes, sent, body, kept", [
    ("raw", "POST", True, "303,307", "GET", "", set()),
    ("raw", "PUT", True, "302,303,302", "GET", "", set()),
    ("raw", "PROPFIND", True, "301,308", "PROPFIND", "payload", _ALL_SENT),
    ("raw", "GET", False, "302", "GET", "", _ALL_SENT),
    ("raw", "GET", True, "302", "GET", "", set()),
    ("okhttp", "PUT", True, "301", "GET", "", _KEPT),
    ("okhttp", "POST", True, "303,307", "GET", "", _KEPT),
    ("okhttp", "POST", True, "302,307,302", "GET", "", _KEPT),
    ("okhttp", "PUT", True, "307,302", "GET", "", _KEPT),
    ("okhttp", "PROPFIND", True, "303,302", "PROPFIND", "payload", _ALL_SENT),
    ("okhttp", "GET", False, "302", "GET", "", _ALL_SENT),
    ("okhttp", "DELETE", False, "307", "DELETE", "", _ALL_SENT),
    ("okhttp", "GET", True, "302,302", "GET", "", _KEPT),
    ("okhttp", "GET", True, "307", "GET", "payload", _ALL_SENT),
    ("okhttp", "POST", True, "300", "GET", "", _KEPT),
    ("okhttp", "PROPFIND", True, "300,307", "PROPFIND", "payload", _ALL_SENT),
    ("urlconnection", "DELETE", True, "302,302", "GET", "", _KEPT),
    ("urlconnection", "PROPFIND", True, "303", "PROPFIND", "payload", _ALL_SENT),
    ("urlconnection", "TRACE", True, "302,303", "TRACE", "payload", _ALL_SENT),
    ("urlconnection", "GET", False, "302", "GET", "", _ALL_SENT),
    ("urlconnection", "GET", True, "303", "GET", "", _KEPT),
    ("urlconnection", "TRACE", False, "303", "TRACE", "", _ALL_SENT),
    ("urlconnection", "PUT", True, "300", "GET", "", _KEPT),
    ("urlconnection", "TRACE", True, "300", "TRACE", "payload", _ALL_SENT),
])
def test_redirect_method_and_headers_of_each_style(native, style, method, data, codes, sent, body, kept):
    # browsers: a method changed to GET loses its body, the body headers, and Origin,
    # also on the redirects after it, and a 307 after it sends no body; okhttp and
    # HttpURLConnection turn every method that permits a body but PROPFIND into GET on
    # 301, 302, and 303 and drop only Content-Type with the body; HttpURLConnection keeps
    # TRACE on 303 too, and a request without a body keeps its headers; a GET with a
    # body, which neither browsers nor okhttp send, loses it on 301, 302, and 303, with
    # the headers dropped with a body
    class Redirect(Handler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            data = self.rfile.read(length) if length else b""
            if self.path.startswith("/go/"):
                rest = self.path[4:].split(",", 1)
                to = "/go/" + rest[1] if len(rest) > 1 else "/to"
                return self._send(int(rest[0]), headers=[("Location", to)])
            headers = {k.lower() for k in self.headers.keys()} & _ALL_SENT
            return self._send(body=json.dumps({"method": self.command, "body": data.decode(),
                                               "kept": sorted(headers)}).encode())
        do_GET = do_PUT = do_DELETE = do_PROPFIND = do_TRACE = do_POST

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        with Session(timeout=10, header_style=style) as s:
            r = s.request(method, f"http://127.0.0.1:{httpd.server_address[1]}/go/{codes}",
                          data=b"payload" if data else None,
                          headers={"content-type": "text/plain", "Content-Encoding": "identity", "Content-Language": "en",
                                   "CONTENT-LOCATION": "/c", "Origin": "https://a.example"})
        assert r.json() == {"method": sent, "body": body, "kept": sorted(kept)}
        assert [h.status_code for h in r.history] == [int(c) for c in codes.split(",")]
    finally:
        httpd.shutdown()


@pytest.mark.parametrize("method, data, code, length, hops", [
    ("DELETE", None, 307, "0", [("DELETE", ["0"]), ("DELETE", ["0"])]),
    ("GET", None, 302, "0", [("GET", ["0"]), ("GET", ["0"])]),
    ("POST", b"payload", 302, "7", [("POST", ["7"]), ("GET", [])]),
    ("PUT", b"payload", 307, "7", [("PUT", ["7"]), ("PUT", ["7"])]),
])
def test_okhttp_style_keeps_your_content_length_on_a_redirect_that_keeps_the_method(native, method, data, code,
                                                                                   length, hops):
    # okhttp's buildRedirectRequest keeps the headers on 307 and 308 (maintainBody) and
    # on a GET, BridgeInterceptor leaves Content-Length alone for a request without a
    # body, and a redirect to GET drops it; one Content-Length goes out on every hop
    seen = []

    class Redirect(Handler):
        def do_GET(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n:
                self.rfile.read(n)
            seen.append((self.command, self.headers.get_all("Content-Length") or []))
            if self.path == "/go":
                return self._send(code, headers=[("Location", "/to")])
            return self._send(body=b"ok")
        do_DELETE = do_POST = do_PUT = do_GET

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        with Session(timeout=10, header_style="okhttp") as s:
            r = s.request(method, f"http://127.0.0.1:{httpd.server_address[1]}/go", data=data,
                          headers={"Content-Length": length})
        assert r.content == b"ok" and [h.status_code for h in r.history] == [code]
        assert seen == hops
    finally:
        httpd.shutdown()


@pytest.mark.parametrize("style", ["raw", "okhttp", "urlconnection"])
@pytest.mark.parametrize("order", [None, ["X-A"]])
def test_your_referer_goes_to_every_redirect(native, style, order):
    # no Referer is added on a redirect, and one that you set stays in its place, on
    # another host too, as in requests, okhttp, and HttpURLConnection; before, okhttp
    # and urlconnection style dropped it when header_order did not list it
    seen, names = [], []

    class Redirect(Handler):
        def do_GET(self):
            seen.append(self.headers.get_all("Referer") or [])
            names.append([k for k in self.headers.keys() if k.lower() in ("x-a", "referer", "zz")])
            if self.path.startswith("/go/"):
                rest = self.path[4:].split(",", 1)
                to = "/go/" + rest[1] if len(rest) > 1 else f"http://localhost:{self.server.server_address[1]}/to"
                return self._send(int(rest[0]), headers=[("Location", to)])
            return self._send(body=b"ok")

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/go/302,307"
        with Session(timeout=10, header_style=style, header_order=order) as s:
            r = s.get(url, headers={"X-A": "1", "Referer": "https://r.example/", "Zz": "2"})
            assert r.content == b"ok" and r.url.startswith("http://localhost:")
            assert seen == [["https://r.example/"]] * 3 and names == [names[0]] * 3
            seen.clear()
            r = s.get(url, headers={"X-A": "1"})
            assert r.content == b"ok" and seen == [[]] * 3
    finally:
        httpd.shutdown()


@pytest.mark.parametrize("style", ["raw", "okhttp"])
def test_your_referer_goes_from_https_to_http(native, style):
    # a Referer that you set goes as is from https:// to http://, as in requests and
    # okhttp (HttpURLConnection does not follow that redirect)
    import os
    import ssl
    import tempfile
    from test_wire import _PEM

    seen = []

    class Plain(Handler):
        def do_GET(self):
            seen.append(("http", self.headers.get_all("Referer") or []))
            return self._send(body=b"plain")

    plain = ThreadingHTTPServer(("127.0.0.1", 0), Plain)

    class Secure(Handler):
        def do_GET(self):
            seen.append(("https", self.headers.get_all("Referer") or []))
            return self._send(302, headers=[("Location", f"http://127.0.0.1:{plain.server_address[1]}/to")])

    fd, pem = tempfile.mkstemp(suffix=".pem")
    os.write(fd, _PEM.encode() if isinstance(_PEM, str) else _PEM)
    os.close(fd)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)
    secure = ThreadingHTTPServer(("127.0.0.1", 0), Secure)
    secure.socket = ctx.wrap_socket(secure.socket, server_side=True)
    for srv in (plain, secure):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with Session(timeout=10, header_style=style, verify=False) as s:
            r = s.get(f"https://127.0.0.1:{secure.server_address[1]}/go",
                      headers={"Referer": "https://r.example/page"})
        assert r.content == b"plain" and [h.status_code for h in r.history] == [302]
        assert seen == [("https", ["https://r.example/page"]), ("http", ["https://r.example/page"])]
    finally:
        plain.shutdown()
        secure.shutdown()
        os.unlink(pem)


@pytest.mark.parametrize("style", ["raw", "okhttp", "urlconnection"])
def test_too_many_redirects(server, native, style):
    # 20 redirects are followed, the 21st is an error (Fetch, Chromium, okhttp's
    # MAX_FOLLOW_UPS, HttpURLConnection); Go stopped at the 10th
    with Session(timeout=10, header_style=style) as s:
        r = s.get(f"{server}/chain/20")
        assert r.content == b"end" and len(r.history) == 20
        with pytest.raises(tamamo.TooManyRedirects) as info:
            s.get(f"{server}/chain/21")
        with pytest.raises(tamamo.TooManyRedirects):
            s.get(f"{server}/loop")
    assert info.value.kind == "too_many_redirects" and not info.value.retryable


_JA3 = ("771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,"
        "0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513,29-23-24,0")


@pytest.mark.parametrize("style, kwargs", [("raw", {}), ("okhttp", {}), ("urlconnection", {}),
                                           ("raw", {"ja3_string": _JA3})])
def test_allow_redirects_is_per_request_on_a_shared_session(native, style, kwargs):
    # requests of one session share its client: the redirects of a request follow its
    # own allow_redirects, not that of a request sent while it waited for the response
    arrived, release = threading.Event(), threading.Event()

    class Redirect(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/slow":
                arrived.set()
                release.wait(10)
                body, code = b"r" * 100_000, 302
            elif self.path == "/go":
                body, code = b"g", 302
            else:
                body, code = b"ok", 200
            self.send_response(code)
            if code == 302:
                self.send_header("Location", "/final")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        with Session(timeout=10, header_style=style, **kwargs) as s:
            for follow in (True, False):
                arrived.clear()
                release.clear()
                out: dict[str, Response] = {}
                t = threading.Thread(target=lambda: out.update(a=s.get(base + "/slow", allow_redirects=follow)))
                t.start()
                assert arrived.wait(10)
                other = s.get(base + "/go", allow_redirects=not follow)
                release.set()
                t.join(10)
                slow = out["a"]
                if follow:
                    assert (slow.status_code, slow.content, [h.status_code for h in slow.history]) == (200, b"ok", [302])
                    assert (other.status_code, other.content, other.history) == (302, b"g", [])
                else:
                    assert (slow.status_code, slow.content, slow.history) == (302, b"r" * 100_000, [])
                    assert (other.status_code, other.content, [h.status_code for h in other.history]) == (200, b"ok", [302])
    finally:
        release.set()
        httpd.shutdown()


def test_response_headers_stay_as_sent(server, native):
    # the body is decoded, the headers are the server's (like requests and our HTTP/2),
    # Content-Length and Content-Encoding included, on HTTP/1.1 too
    with Session(timeout=10) as s:
        r = s.get(f"{server}/echo")
        assert int(r["Content-Length"]) == len(r.content)
        r = s.get(f"{server}/gzip")
        assert r.json() == {"packed": True}
        assert r["Content-Encoding"] == "gzip" and int(r["Content-Length"]) > len(r.content) - 20


@pytest.mark.parametrize("proxy, message", [
    ("127.0.0.1:8080", "has no scheme"),
    ("ftp://127.0.0.1:21", "unsupported scheme 'ftp'"),
    ("socks5://127.0.0.1", "needs a port"),
    ("http://:8080", "no host"),
    ("http://127.0.0.1:99999", "invalid port"),
    ("http://user:secret@:8080", "no host"),
])
def test_bad_proxy_urls_fail_before_any_request(proxy, message):
    # rejected when the session is created, not at the first request
    with pytest.raises(tamamo.SessionConfigurationError, match=message) as info:
        tamamo.Session(proxy=proxy)
    assert "secret" not in str(info.value)
    with tamamo.Session() as s, pytest.raises(tamamo.SessionConfigurationError, match=message):
        s.get("http://127.0.0.1:1/", proxy=proxy)
    with pytest.raises(tamamo.SessionConfigurationError, match=message.replace("proxy", "udp_proxy")):
        tamamo.Session(udp_proxy=proxy.replace("ftp", "socks5").replace("http", "socks5")
                           if message != "unsupported scheme 'ftp'" else proxy)


def test_per_request_proxy_override_and_direct(server):
    from socks5udp import Socks5

    session_proxy, other = Socks5(), Socks5()
    try:
        with tamamo.Session(proxy=session_proxy.url) as s:
            assert s.get(f"{server}/get").status_code == 200
            assert s.get(f"{server}/get", proxy=None).status_code == 200  # None: the session's proxy
            assert s.get(f"{server}/get", proxy=other.url).status_code == 200
            assert s.get(f"{server}/get", proxy="").status_code == 200  # "": direct
        # the test server closes every connection: one CONNECT per request
        assert len([e for e in session_proxy.log if e[0] == "connect"]) == 2
        assert len([e for e in other.log if e[0] == "connect"]) == 1
    finally:
        session_proxy.close(); other.close()


def test_plain_http_through_an_https_proxy_with_a_self_signed_certificate(server):
    """proxy_verify=False covers http:// requests too: a self-signed proxy certificate
    works for them as it does for https:// requests (absolute-form, over TLS)."""
    import os
    import socket
    import ssl
    import tempfile
    from test_wire import _PEM

    fd, pem = tempfile.mkstemp(suffix=".pem")
    os.write(fd, _PEM.encode() if isinstance(_PEM, str) else _PEM)
    os.close(fd)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    seen = []

    def serve():
        conn, _ = listener.accept()
        with ctx.wrap_socket(conn, server_side=True) as tls:
            head = b""
            while b"\r\n\r\n" not in head:
                head += tls.recv(4096)
            seen.append(head.split(b"\r\n", 1)[0].decode())
            host, port = server.removeprefix("http://").split(":")
            with socket.create_connection((host, int(port))) as up:
                up.sendall(head)
                while chunk := up.recv(65536):
                    tls.sendall(chunk)

    threading.Thread(target=serve, daemon=True).start()
    try:
        r = tamamo.get(f"{server}/get", proxy=f"https://127.0.0.1:{listener.getsockname()[1]}",
                       proxy_verify=False, timeout=5)
        assert r.status_code == 200
        assert seen == [f"GET {server}/get HTTP/1.1"]
    finally:
        listener.close()
        os.unlink(pem)


@pytest.mark.parametrize("scheme,target", [("http", "https"), ("http", "http"), ("https", "https"),
                                           ("https", "http"), ("socks5", "https"), (None, "http")])
def test_local_address_binds_the_connection_to_every_proxy_kind(native, scheme, target):
    """local_address binds the connection to the proxy, https:// targets through an
    https:// proxy included."""
    import os
    import socket
    import ssl
    import tempfile
    from test_wire import _PEM

    try:
        with socket.socket() as probe:
            probe.bind(("127.0.0.2", 0))
    except OSError:
        pytest.skip("127.0.0.2 is not a local address here (macOS)")
    ctx = None
    if scheme == "https":
        fd, pem = tempfile.mkstemp(suffix=".pem")
        os.write(fd, _PEM.encode() if isinstance(_PEM, str) else _PEM)
        os.close(fd)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(pem)
        os.unlink(pem)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    peers = []

    def serve():
        conn, addr = listener.accept()
        peers.append(addr[0])
        try:
            if ctx is not None:
                conn = ctx.wrap_socket(conn, server_side=True)
            conn.recv(4096)
            # SOCKS5: no acceptable method; HTTP: a refusal
            conn.sendall(b"\x05\xff" if scheme == "socks5" else b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    port = listener.getsockname()[1]
    kwargs = {"proxy": f"{scheme}://127.0.0.1:{port}"} if scheme else {}
    url = f"{target}://example.test/" if scheme else f"http://127.0.0.1:{port}/"
    try:
        with Session(local_address="127.0.0.2:0", timeout=5, **kwargs) as s:
            try:
                s.get(url)
            except tamamo.RequestError:
                pass
        assert peers == ["127.0.0.2"]
    finally:
        listener.close()


@pytest.mark.parametrize("url", ["ftp://example.com/x", "http:///x", "not a url", "//example.com/x",
                                 "http://example.com:99999/", "https://[::1/", "http://exa\nmple.com/"])
def test_invalid_urls_fail_before_sending(native, url):
    # rejected in Python: not sent to the native layer, not a retryable ConnectError
    with Session(timeout=5) as s:
        with pytest.raises(tamamo.InvalidRequestError) as info:
            s.get(url)
    assert info.value.kind == "invalid_request" and info.value.stage == "request" and not info.value.retryable


@pytest.mark.parametrize("identifier", ["chrome_152", "safari_ios_18_5", "mesh_android", "okhttp4_android_13"])
def test_default_headers_are_always_headers(identifier):
    headers = tamamo.default_headers(identifier)
    assert isinstance(headers, tamamo.Headers)
    if headers:
        assert headers.get("USER-AGENT") == headers.get("user-agent") is not None


def test_typed_options_match_the_signatures():
    core = set(inspect.signature(tamamo._Core.__init__).parameters) - {"self"}
    assert set(tamamo.SessionOptions.__optional_keys__) == core
    request = set(inspect.signature(tamamo._Core._requestSteps).parameters) - {"self", "method", "url"}
    request = {name for name in request if not name.startswith("_")} | {"retries"}  # retries: _retryFor
    assert set(tamamo.RequestOptions.__optional_keys__) == request
    for options in (tamamo.SessionOptions, tamamo.RequestOptions, tamamo._OneShotOptions):
        typing.get_type_hints(options)  # every annotation resolves
    # and they are the types that the signatures take
    hints = typing.get_type_hints(tamamo._Core.__init__)
    assert {name: hints[name] for name in core} == typing.get_type_hints(tamamo.SessionOptions)
    hints = typing.get_type_hints(tamamo._Core._requestSteps)
    options = typing.get_type_hints(tamamo.RequestOptions)
    assert {name: hints[name] for name in request - {"retries"}} == {name: options[name] for name in request - {"retries"}}
    # help() and editors without a type checker see the named options
    for cls in (Session, AsyncSession):
        parameters = inspect.signature(cls).parameters
        assert list(parameters)[:2] == ["client_identifier", "client_os"] and parameters["timeout"].default == 30
    assert typing.get_args(tamamo.ClientIdentifier) == ALL_IDENTIFIERS
    # a Literal drops a repeated value silently: the source lists each identifier once
    source = (Path(tamamo.__file__).parent / "profiles.py").read_text(encoding="utf-8")
    listed = re.findall(r'"([^"]+)"', source.split("ClientIdentifier: TypeAlias = Literal[", 1)[1].split("]", 1)[0])
    assert len(listed) == len(set(listed)) == len(ALL_IDENTIFIERS)


@pytest.mark.parametrize("call, message", [
    (lambda: Session(proxies={"https": "http://p:1"}),
     r"^Session\(\) got an unexpected keyword argument 'proxies': tamamo takes one proxy URL for every scheme"),
    (lambda: AsyncSession(proxi="http://p:1"), r"^AsyncSession\(\) got an unexpected keyword argument 'proxi': did you mean 'proxy'\?$"),
    (lambda: Session(allow_redirects=False), r"'allow_redirects': allow_redirects is a request option: pass it to request\(\)"),
    (lambda: Session(bogus=1), r"^Session\(\) got an unexpected keyword argument 'bogus'$"),
    (lambda: tamamo.get("http://127.0.0.1:9/", auth=("u", "p")), r"^tamamo.request\(\) got .* 'auth': set the Authorization header"),
    (lambda: Session().get("http://127.0.0.1:9/", cert="client.pem"),
     r"'cert': cert is a session option, fixed for the lifetime of a session: pass it to Session\(\)$"),
    # curl_cffi and httpx names
    (lambda: Session(impersonate="chrome"), r"'impersonate': choose the client with client_identifier=, for example"),
    (lambda: Session(http2=True), r"'http2': choose the protocol with http_version='2'"),
    (lambda: tamamo.get("http://127.0.0.1:9/", follow_redirects=False), r"'follow_redirects': pass allow_redirects=$"),
    # a typo of an option that belongs to the other call
    (lambda: Session(alow_redirects=False),
     r"'alow_redirects': did you mean 'allow_redirects'\? allow_redirects is a request option: pass it to request\(\)"),
    # the closest name, not the first close one of the call's own
    (lambda: Session(proxy_aut="digest"), r"'proxy_aut': did you mean 'proxy_auth'\?$"),
])
def test_unknown_options_raise_type_error_with_a_hint(call, message):
    with pytest.raises(TypeError, match=message):
        call()


def test_unknown_request_options_raise_before_the_request():
    with Session() as s:
        with pytest.raises(TypeError, match=r"^Session.request\(\) got an unexpected keyword argument 'verify': verify is a "
                                            r"session option, fixed for the lifetime of a session: pass it to Session\(\)$"):
            s.get("http://127.0.0.1:9/", verify=False)
        with pytest.raises(TypeError, match=r"'alow_redirects': did you mean 'allow_redirects'\?$"):
            s.request("GET", "http://127.0.0.1:9/", alow_redirects=False)
        with pytest.raises(TypeError, match=r"'verfy': did you mean 'verify'\? verify is a session option, .*Session\(\)$"):
            s.get("http://127.0.0.1:9/", verfy=False)

    class Client(Session): pass
    with Client() as client:  # the message names the class the caller has
        with pytest.raises(TypeError, match=r"^Client.request\(\) got .* 'verify': .* pass it to Client\(\)$"):
            client.get("http://127.0.0.1:9/", verify=False)

    async def main() -> None:
        async with AsyncSession() as s:
            with pytest.raises(TypeError, match=r"^AsyncSession.request\(\) got .* 'verify': .* pass it to AsyncSession\(\)$"):
                await s.get("http://127.0.0.1:9/", verify=False)
            with pytest.raises(TypeError, match=r"'proxies': tamamo takes one proxy URL"):
                await s.get("http://127.0.0.1:9/", proxies={})
    asyncio.run(main())


def test_requests_session_attributes_are_refused():
    with Session() as s:
        for name, hint in (("proxies", "pass proxy='http://host:port' to the session or to a request"),
                           ("auth", r"session.headers\['Authorization'\]"), ("params", "pass params= to each request"),
                           ("stream", "pass stream=True to each request")):
            with pytest.raises(AttributeError, match=f"^Session has no '{name}' setting: .*{hint}"):
                setattr(s, name, None)
            with pytest.raises(AttributeError, match=f"^Session has no '{name}' setting: .*{hint}"):
                getattr(s, name)  # s.proxies.update(...) as with requests
            assert not hasattr(s, name) and name not in dir(s)
        with pytest.raises(AttributeError, match=r"^'Session' object has no attribute 'nothing'$"):
            s.nothing  # noqa: B018
    assert "not supported" in repr(Session.proxies)  # help(Session) shows the hint
    import inspect
    assert inspect.getdoc(Session.proxies) == ("tamamo takes one proxy URL: pass proxy='http://host:port' to the "
                                               "session or to a request")
    for cls in (Session, AsyncSession):  # every name that dir() lists can be read from the class
        for name in dir(cls):
            getattr(cls, name)

    class Client(Session):  # a subclass may use the names for itself
        def __init__(self) -> None:
            super().__init__()
            self.auth = ("user", "secret")
    with Client() as client:
        assert client.auth == ("user", "secret") and "auth" in dir(client)

    class Other(Session):
        params = {"key": "1"}  # a class attribute of its own

        @property
        def status(self) -> str:  # an AttributeError inside a property keeps its own message
            return self.missing_part
    with Other() as other:
        assert other.params == {"key": "1"} and "params" in dir(other)
        with pytest.raises(AttributeError, match="'missing_part'"):
            other.status  # noqa: B018

