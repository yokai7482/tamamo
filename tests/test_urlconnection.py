"""Android HttpURLConnection (urlconnection_android_*, header_style="urlconnection"), offline.

TLS: the hellos of HttpURLConnection on the Android 7.0 to 16 emulators (API 24 to 36,
tamamo-notes/android-captures-analysis.md). HTTP layer: the platform's okhttp 2.7.5
fork (HttpURLConnectionImpl, HttpEngine); GET and POST match the emulator captures:

    GET:  User-Agent: Dalvik/2.1.0 (...), Host, Connection: Keep-Alive, Accept-Encoding: gzip
    POST: Content-Type, User-Agent, Host, Connection, Accept-Encoding, Content-Length
"""
from __future__ import annotations

import pytest

import tamamo
from tamamo import Session, SessionConfigurationError
from tamamo.profiles import dalvik_user_agent, default_headers, resolve_header_style, resumes_by_default

from test_okhttp import CRLF, H1Server, _req
from test_wire import Sniffer, parse_hello

VERSIONS = range(7, 17)
# fresh JA4 of the emulator captures
CAPTURED_JA4 = {
    7: "t12d1808h1_98a373aa5100_31a7e1922da8",
    8: "t12d1409h1_c866b44c5a26_e08eabe7240f",
    9: "t12d1409h1_c866b44c5a26_b39be8c56a14",
    **{v: "t13d1713h1_5b57614c22b0_eca864cca44a" for v in range(10, 17)},
}
CAPTURED_JA4_RESUMED = {
    7: "t12d1809h1_98a373aa5100_17c8ccb8ce8c",
    9: "t12d1410h1_c866b44c5a26_f88f2b2eb673",
    **{v: "t13d1713h1_5b57614c22b0_352634941f3a" for v in range(10, 17)},
}


@pytest.fixture(scope="module")
def native():
    try:
        Session(timeout=5).close()
    except tamamo.TLSClientError as exc:
        pytest.skip(f"native library unavailable: {exc}")
    return True


@pytest.fixture()
def h1(native):
    s = H1Server()
    yield s
    s.close()


@pytest.fixture(scope="module")
def sniffer(native):
    s = Sniffer()
    yield s
    s.close()


def _huc(version: int = 13, **kw) -> Session:
    return Session(client_identifier=f"urlconnection_android_{version}", verify=False, timeout=10, **kw)


# ---------------------------------------------------------------------------
# configuration (pure python)
# ---------------------------------------------------------------------------

def test_header_style_and_defaults():
    for v in VERSIONS:
        ident = f"urlconnection_android_{v}"
        assert ident in tamamo.ALL_IDENTIFIERS
        assert resolve_header_style(ident) == "urlconnection"
        assert default_headers(ident) == {}  # the layer adds User-Agent, Host, Connection, Accept-Encoding
        assert default_headers(ident, header_style="raw")["User-Agent"] == dalvik_user_agent(ident)
        assert resumes_by_default(ident) is (v != 8)  # Android 8.0 never resumed
    assert dalvik_user_agent("urlconnection_android_7") == "Dalvik/2.1.0 (Linux; U; Android 7.0; Nexus 5X Build/NRD90M)"
    assert dalvik_user_agent("urlconnection_android_16").startswith("Dalvik/2.1.0 (Linux; U; Android 16; ")
    # another profile with the urlconnection layer: its Android release, else the newest
    assert "Android 9;" in dalvik_user_agent("okhttp4_android_9")
    assert "Android 16;" in dalvik_user_agent("okhttp4_conscrypt")
    assert resolve_header_style("okhttp4_android_13", "urlconnection") == "urlconnection"
    assert Session(client_identifier="urlconnection_android_13").header_style == "urlconnection"


def test_mesh_android_2_is_httpurlconnection_on_android_9():
    # upstream's mesh_android_2 has the ClientHello of HttpURLConnection on Android 9
    assert resolve_header_style("mesh_android_2") == "urlconnection"
    assert dalvik_user_agent("mesh_android_2") == dalvik_user_agent("urlconnection_android_9")
    assert default_headers("mesh_android_2") == {}


def test_http1_only():
    for ident in ("urlconnection_android_13", "mesh_android_2"):
        for version in ("2", "3"):
            with pytest.raises(SessionConfigurationError, match="HttpURLConnection"):
                Session(client_identifier=ident, http_version=version)
    Session(client_identifier="urlconnection_android_13", http_version="1.1").close()


# ---------------------------------------------------------------------------
# TLS
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("version", VERSIONS)
def test_hello_matches_the_emulator(sniffer, version):
    s = _huc(version)
    try:
        start = len(sniffer.hellos)
        fps = [s.get(f"https://localhost:{sniffer.port}/close{i}").fingerprint for i in range(2)]
        fresh, second = (parse_hello(h) for h in sniffer.hellos[start:start + 2])
    finally:
        s.close()
    assert fresh["ja4"] == CAPTURED_JA4[version] and fps[0]["ja4"] == fresh["ja4"]
    assert fresh["alpn_list"] == ["http/1.1"]  # never h2, on every release
    if version >= 10:
        # TLS 1.1 and 1.0 still listed up to Android 14
        expected = [0x0304, 0x0303, 0x0302, 0x0301] if version <= 14 else [0x0304, 0x0303]
        assert fresh["versions"] == expected
        assert fresh["hs_len"] == 508  # BoringSSL padding, as on the phone
    if version == 8:
        assert second["ja4"] == fresh["ja4"] and fresh["sid_len"] == 0
    elif version <= 9:
        assert second["ja4"] == CAPTURED_JA4_RESUMED[version]
    else:
        assert second["ja4"] == CAPTURED_JA4_RESUMED[version] and second["order"][-1] == 41


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

def test_request_bytes(h1):
    host = f"localhost:{h1.port}"
    u = f"https://{host}"
    ua = "User-Agent: " + dalvik_user_agent("urlconnection_android_13")
    s = _huc()
    try:
        s.get(u + "/a?x=1")
        s.post(u + "/b", data=b'{"k":"v"}', headers={"x-app": "1", "User-Agent": "MyApp/2.0",
                                                     "Content-Type": "application/json"})
        s.post(u + "/r302", data=b"z=1")
        s.delete(u + "/d")
        s.put(u + "/e", data=b"")
        s.get(u + "/f", headers={"Range": "bytes=0-1", "Accept-Encoding": "identity"})
    finally:
        s.close()
    ck = "Cookie: sid=abc"
    common = (f"Host: {host}", "Connection: Keep-Alive")
    assert h1.requests == [
        _req("GET /a?x=1 HTTP/1.1", ua, *common, "Accept-Encoding: gzip"),
        # application headers first, in their order; the app's User-Agent stays in its slot
        _req("POST /b HTTP/1.1", "x-app: 1", "User-Agent: MyApp/2.0", "Content-Type: application/json",
             *common, "Accept-Encoding: gzip", ck, "Content-Length: 9", body=b'{"k":"v"}'),
        # no Content-Type given: HttpURLConnection's form type; Content-Length last (buffered body)
        _req("POST /r302 HTTP/1.1", "Content-Type: application/x-www-form-urlencoded", ua, *common,
             "Accept-Encoding: gzip", ck, "Content-Length: 3", body=b"z=1"),
        # the 302 follow-up is a GET without the body headers
        _req("GET /after HTTP/1.1", ua, *common, "Accept-Encoding: gzip", ck),
        # DELETE permits a body: form Content-Type and Content-Length: 0
        _req("DELETE /d HTTP/1.1", "Content-Type: application/x-www-form-urlencoded", ua, *common,
             "Accept-Encoding: gzip", ck, "Content-Length: 0"),
        _req("PUT /e HTTP/1.1", "Content-Type: application/x-www-form-urlencoded", ua, *common,
             "Accept-Encoding: gzip", ck, "Content-Length: 0"),
        # an application Accept-Encoding stays where the application put it
        _req("GET /f HTTP/1.1", "Range: bytes=0-1", "Accept-Encoding: identity", ua, *common, ck),
    ]
    assert h1.connections == ["http/1.1"]  # keep-alive: one connection


def test_redirects(h1):
    u = f"https://localhost:{h1.port}"
    s = _huc()
    try:
        # 307 / 308: followed after GET and HEAD only
        assert s.post(u + "/r307", data=b"z=1").status_code == 307
        assert s.get(u + "/r307").status_code == 200
        # never between https:// and http:// (setFollowSslRedirects(false))
        assert s.get(u + "/rscheme").status_code == 302
    finally:
        s.close()
    lines = [r.split(CRLF, 1)[0] for r in h1.requests]
    assert lines == [b"POST /r307 HTTP/1.1", b"GET /r307 HTTP/1.1", b"GET /after HTTP/1.1", b"GET /rscheme HTTP/1.1"]


def test_redirect_not_followed_keeps_its_body(h1):
    # the redirect HttpURLConnection refuses is the final response, body included
    u = f"https://localhost:{h1.port}"
    s = _huc()
    try:
        r = s.post(u + "/r307big", data=b"z=1")
    finally:
        s.close()
    assert r.status_code == 307 and len(r.content) == 100000 and not r.history


def test_redirect_follow_ups(h1):
    host = f"localhost:{h1.port}"
    u = f"https://{host}"
    ua = "User-Agent: " + dalvik_user_agent("urlconnection_android_13")
    common = (f"Host: {host}", "Connection: Keep-Alive", "Accept-Encoding: gzip")
    form = "Content-Type: application/x-www-form-urlencoded"
    ck = "Cookie: sid=abc"
    s = _huc()
    try:
        # 301 to 303 turn a method that permits a body into GET, without the body
        assert s.put(u + "/r302", data=b"z=1").status_code == 200
        # PROPFIND keeps its method and sends its body again, with the form type
        s.request("PROPFIND", u + "/r303", data=b"<p/>", headers={"Content-Type": "text/xml"})
        # Authorization: kept on the same host, port and scheme, dropped on another host
        s.get(u + "/r302", headers={"Authorization": "Bearer t"})
        s.get(u + "/r302host", headers={"Authorization": "Bearer t"})
    finally:
        s.close()
    port = h1.port
    assert h1.requests == [
        _req("PUT /r302 HTTP/1.1", form, ua, *common, "Content-Length: 3", body=b"z=1"),
        _req("GET /after HTTP/1.1", ua, *common),
        _req("PROPFIND /r303 HTTP/1.1", "Content-Type: text/xml", ua, *common, ck, "Content-Length: 4",
             body=b"<p/>"),
        _req("PROPFIND /after HTTP/1.1", form, ua, *common, ck, "Content-Length: 4", body=b"<p/>"),
        _req("GET /r302 HTTP/1.1", "Authorization: Bearer t", ua, *common, ck),
        _req("GET /after HTTP/1.1", "Authorization: Bearer t", ua, *common, ck),
        _req("GET /r302host HTTP/1.1", "Authorization: Bearer t", ua, *common, ck),
        _req("GET /after HTTP/1.1", ua, f"Host: 127.0.0.1:{port}", *common[1:]),
    ]


def test_get_with_a_body_has_no_form_type(h1):
    u = f"https://localhost:{h1.port}"
    s = _huc()
    try:
        s.request("GET", u + "/g", data=b"q")
    finally:
        s.close()
    assert b"Content-Type" not in h1.requests[0] and h1.requests[0].endswith(b"Content-Length: 1\r\n\r\nq")


def test_layer_forces_http1_on_an_h2_profile(native):
    h2 = H1Server(alpn=("h2", "http/1.1"))
    try:
        with pytest.raises(SessionConfigurationError, match="HttpURLConnection"):
            Session(client_identifier="okhttp4_android_9", header_style="urlconnection", http_version="2")
        t = Session(client_identifier="okhttp4_android_9", header_style="urlconnection", verify=False, timeout=10)
        try:
            assert t.get(f"https://localhost:{h2.port}/a").status_code == 200
        finally:
            t.close()
    finally:
        h2.close()
    assert h2.connections == ["http/1.1"]


def test_user_agent_none_and_another_profile(h1):
    u = f"https://localhost:{h1.port}"
    s = _huc()
    try:
        s.get(u + "/a", headers={"User-Agent": None})
    finally:
        s.close()
    t = Session(client_identifier="okhttp4_android_9", header_style="urlconnection", verify=False, timeout=10)
    try:
        t.get(u + "/b")
    finally:
        t.close()
    assert b"User-Agent" not in h1.requests[0]
    assert ("User-Agent: " + dalvik_user_agent("okhttp4_android_9")).encode() in h1.requests[1]
