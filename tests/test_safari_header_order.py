"""Safari, Chrome on iOS and URLSession profiles send their headers in the order an
iPhone sends them over HTTP/2.

Expected orders: Safari 26.6.1, 26.6.3 and 27.2, Chrome on iOS 159 and Shortcuts
(URLSession) on an iPhone 13 Pro with iOS 26.6.1, 26.7.3 and 27.2.1, and Safari 16.6 and
Shortcuts on an iPhone 8 with iOS 16.7.8 and 16.7.16, recorded with scripts/device_capture.py: page
and subresource loads, a fetch() POST with a JSON body and a "Get Contents of URL" action. Safari on macOS (26.6 on macOS 15.7.9 and 26.6.1,
27.2 on macOS 26.7.2) and over HTTP/1.1 (the same and the iOS Simulator, Safari 18.5 to
26.5): scripts/apple_capture.sh on GitHub's macOS runners.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tamamo import Session

SAFARI_GET = [":method", ":scheme", ":authority", ":path", "sec-fetch-dest", "user-agent", "accept", "referer",
              "sec-fetch-site", "sec-fetch-mode", "accept-language", "priority", "accept-encoding"]
SAFARI_FETCH_POST = [":method", ":scheme", ":authority", ":path", "accept", "content-type", "sec-fetch-site",
                     "origin", "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest", "content-length",
                     "accept-language", "priority", "accept-encoding"]
URLSESSION_GET = [":method", ":scheme", ":path", ":authority", "accept", "user-agent", "priority",
                  "accept-language", "accept-encoding"]

SAFARI_MACOS_FETCH_POST = [":method", ":scheme", ":authority", ":path", "accept", "content-type", "origin",
                           "sec-fetch-site", "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest",
                           "content-length", "accept-language", "priority", "accept-encoding"]
# HTTP/1.1: Canonical-Case, Host first, "priority" too, Connection last
SAFARI_H1_GET = ["Host", "Sec-Fetch-Dest", "User-Agent", "Accept", "Referer", "Sec-Fetch-Site", "Sec-Fetch-Mode",
                 "Accept-Language", "Priority", "Accept-Encoding", "Cookie", "Connection"]
SAFARI_H1_FETCH_POST = ["Host", "Accept", "Content-Type", "Sec-Fetch-Site", "Origin", "Sec-Fetch-Mode", "User-Agent",
                        "Referer", "Sec-Fetch-Dest", "Content-Length", "Accept-Language", "Priority",
                        "Accept-Encoding", "Cookie", "Connection"]
SAFARI_MACOS_H1_FETCH_POST = ["Host", "Accept", "Content-Type", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode",
                              "User-Agent", "Referer", "Sec-Fetch-Dest", "Content-Length", "Accept-Language",
                              "Priority", "Accept-Encoding", "Cookie", "Connection"]

APPLE = ["safari_ios_26_7", "safari_ios_27_2", "chrome_ios_26_7", "chrome_ios_27_2"]
MACOS = ["safari_macos_18_0", "safari_macos_26_0", "safari_macos_26_6", "safari_macos_27_2", "safari_macos_26_6_on_15"]


def _wire(identifier, method="GET", **kwargs):
    with Session(client_identifier=identifier, verify=False, http_version="2") as s:
        r = s._core._request(method, "https://localhost/", _describe=True, **kwargs)
    return r.fingerprint["request_headers"]


@pytest.mark.parametrize("identifier", APPLE + MACOS)
def test_navigation(identifier):
    wire = _wire(identifier, headers={"Referer": "https://localhost/2"})
    assert [name for name, _ in wire] == SAFARI_GET
    assert dict(wire)["priority"] == "u=0, i"


@pytest.mark.parametrize("identifier", APPLE)
def test_fetch_post(identifier):
    headers = {"Origin": "https://localhost", "Referer": "https://localhost/", "Accept": "*/*",
               "Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin"}
    wire = _wire(identifier, "POST", json={"a": 1}, headers=headers)
    assert [name for name, _ in wire] == SAFARI_FETCH_POST


@pytest.mark.parametrize("identifier", MACOS)
def test_macos_fetch_post(identifier):
    # Safari on macOS: Origin before Sec-Fetch-Site; client_os="ios" is iOS Safari
    headers = {"Origin": "https://localhost", "Referer": "https://localhost/", "Accept": "*/*",
               "Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin"}
    assert [name for name, _ in _wire(identifier, "POST", json={"a": 1}, headers=headers)] == SAFARI_MACOS_FETCH_POST
    with Session(client_identifier=identifier, client_os="ios", verify=False, http_version="2") as s:
        r = s._core._request("POST", "https://localhost/", _describe=True, json={"a": 1}, headers=headers)
    assert [name for name, _ in r.fingerprint["request_headers"]] == SAFARI_FETCH_POST


@pytest.mark.parametrize("identifier", ["cfnetwork_ios_26_7", "cfnetwork_ios_27_2"])
def test_urlsession(identifier):
    wire = _wire(identifier)
    assert [name for name, _ in wire] == URLSESSION_GET
    assert dict(wire)["priority"] == "u=3"


# Safari 16.6: the order depends on the set of headers (a hash table)
SAFARI_16_NAVIGATION = [":method", ":scheme", ":path", ":authority", "accept", "sec-fetch-site", "accept-encoding",
                        "sec-fetch-mode", "user-agent", "accept-language", "sec-fetch-dest"]
SAFARI_16_GET_WITH_REFERER = [":method", ":scheme", ":path", ":authority", "accept", "sec-fetch-site",
                              "sec-fetch-dest", "accept-language", "sec-fetch-mode", "user-agent", "referer",
                              "accept-encoding"]
SAFARI_16_FETCH_POST = [":method", ":scheme", ":path", ":authority", "content-type", "accept", "sec-fetch-site",
                        "accept-language", "accept-encoding", "sec-fetch-mode", "origin", "user-agent", "referer",
                        "content-length", "sec-fetch-dest"]
URLSESSION_16_GET = [":method", ":scheme", ":path", ":authority", "user-agent", "accept", "accept-language",
                     "accept-encoding"]


def test_safari_16_orders_by_the_set_of_headers():
    wire = _wire("safari_ios_16_7")
    assert [name for name, _ in wire] == SAFARI_16_NAVIGATION
    assert dict(wire)["user-agent"] == ("Mozilla/5.0 (iPhone; CPU iPhone OS 16_7_16 like Mac OS X) AppleWebKit/605.1.15 "
                                        "(KHTML, like Gecko) Version/16.6.2 Mobile/15E148 Safari/604.1")
    assert [name for name, _ in _wire("safari_ios_16_7", headers={"Referer": "https://localhost/2"})] \
        == SAFARI_16_GET_WITH_REFERER
    headers = {"Origin": "https://localhost", "Referer": "https://localhost/", "Accept": "*/*",
               "Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin"}
    assert [name for name, _ in _wire("safari_ios_16_7", "POST", json={"a": 1}, headers=headers)] \
        == SAFARI_16_FETCH_POST


def test_urlsession_16():
    assert [name for name, _ in _wire("cfnetwork_ios_16_7")] == URLSESSION_16_GET


@pytest.mark.parametrize("identifier", ["safari_ios_16_7", "safari_ios_16_0", "safari_ios_17_0", "cfnetwork_ios_16_7"])
def test_ios_16_and_17_send_no_priority_header_over_http2(identifier):
    # (the HEADERS frame priority: test_custom_ja3.py)
    with Session(client_identifier=identifier, verify=False, http_version="2") as s:
        r = s._core._request("GET", "https://localhost/", _describe=True)
        assert "priority" not in dict(r.fingerprint["request_headers"])
        r = s._core._request("GET", "https://localhost/", _describe=True, headers={"Sec-Fetch-Dest": "image"})
        assert "priority" not in dict(r.fingerprint["request_headers"])


def test_an_explicit_order_wins():
    wire = _wire("safari_ios_27_2", "POST", data=b"x", header_order=["user-agent", "accept"])
    assert [name for name, _ in wire][4:6] == ["user-agent", "accept"]


def test_chrome_on_ios_takes_webkit_order():
    # client_os="ios" on a desktop Chrome profile: Chrome's TLS and HTTP/2, WebKit's headers
    with Session(client_identifier="chrome_152", client_os="ios", verify=False, http_version="2") as s:
        r = s._core._request("GET", "https://localhost/", _describe=True, headers={"Referer": "https://localhost/2"})
    names = [name for name, _ in r.fingerprint["request_headers"] if not name.startswith(":")]
    assert names == [name for name in SAFARI_GET if not name.startswith(":")]


class _Recorder(BaseHTTPRequestHandler):
    seen: list[tuple[str, list[str]]] = []
    set_cookie: str | None = None  # sent with the 303

    def log_message(self, *args) -> None:
        pass

    def _reply(self, status: int, location: str | None = None) -> None:
        self.seen.append((self.command, list(self.headers.keys())))
        self.send_response(status)
        if location:
            self.send_header("Location", location)
            if self.set_cookie:
                self.send_header("Set-Cookie", self.set_cookie)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        self._reply(200)

    def do_POST(self) -> None:  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._reply(303, "/final")


@pytest.fixture()
def recorder():
    _Recorder.seen = []
    _Recorder.set_cookie = None
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


@pytest.mark.parametrize("identifier", ["safari_ios_27_2", "chrome_ios_27_2"])
def test_a_redirect_to_get_takes_the_get_order(recorder, identifier):
    # a POST answered with 303: the POST goes in fetch() order, the GET after it in
    # the navigation order (HTTP/1.1 here)
    with Session(client_identifier=identifier, timeout=5) as s:
        r = s.post(recorder + "/form", data=b"x=1", headers={"Origin": "http://127.0.0.1"})
    assert r.status_code == 200 and [h.status_code for h in r.history] == [303]
    (post_method, post), (get_method, get) = _Recorder.seen
    assert (post_method, get_method) == ("POST", "GET")
    assert post == [name for name in SAFARI_H1_FETCH_POST if name in post]
    assert "Origin" not in get and "Content-Length" not in get
    assert get == [name for name in SAFARI_H1_GET if name in get]


@pytest.mark.parametrize("identifier", ["safari_ios_18_5", "safari_ios_27_2", "chrome_ios_27_2", *MACOS])
def test_http1_spelling_and_order(recorder, identifier):
    # Safari over HTTP/1.1 (the iOS Simulator and macOS): Canonical-Case names,
    # "Priority" as over HTTP/2, "Connection: keep-alive" last, after the cookies
    with Session(client_identifier=identifier, timeout=5) as s:
        s.cookies.set("a", "1", domain="127.0.0.1")
        s.get(recorder + "/", headers={"Referer": recorder + "/2"})
        s.post(recorder + "/form", json={"a": 1}, headers={"Origin": recorder, "Sec-Fetch-Mode": "cors"},
               allow_redirects=False)
    (_, get), (_, post) = _Recorder.seen
    assert get == SAFARI_H1_GET
    post_order = SAFARI_MACOS_H1_FETCH_POST if identifier.startswith("safari_macos_") else SAFARI_H1_FETCH_POST
    assert post == [name for name in post_order if name in post] and len(post) == len(post_order) - 1  # no Referer


def test_chrome_with_ios_sends_webkit_priority_and_connection(recorder):
    # client_os="ios" on any chrome_* profile: WebKit's Priority, over HTTP/1.1 and HTTP/2,
    # and Connection last over HTTP/1.1, as chrome_ios_*
    for identifier in ("chrome_120", "chrome_152"):
        with Session(client_identifier=identifier, client_os="ios", verify=False, http_version="2") as s:
            r = s._core._request("GET", "https://localhost/", _describe=True)
        assert [v for k, v in r.fingerprint["request_headers"] if k == "priority"] == ["u=0, i"], identifier
    with Session(client_identifier="chrome_120", client_os="ios", timeout=5) as s:
        s.get(recorder + "/", headers={"Referer": recorder + "/2"})
    (_, get), = _Recorder.seen
    assert get == [name for name in SAFARI_H1_GET if name != "Cookie"]


def test_custom_headers_go_before_connection(recorder):
    with Session(client_identifier="safari_macos_27_2", timeout=5) as s:
        s.get(recorder + "/", headers={"X-Custom": "1"})
    (_, get), = _Recorder.seen
    assert get[-2:] == ["X-Custom", "Connection"]


@pytest.mark.parametrize("identifier, client_os, order", [
    ("safari_ios_27_2", "macos", SAFARI_MACOS_FETCH_POST),
    ("safari_macos_27_2", "ios", SAFARI_FETCH_POST),
])
def test_post_order_follows_the_platform(identifier, client_os, order):
    headers = {"Origin": "https://localhost", "Referer": "https://localhost/", "Accept": "*/*",
               "Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin"}
    with Session(client_identifier=identifier, client_os=client_os, verify=False, http_version="2") as s:
        r = s._core._request("POST", "https://localhost/", _describe=True, json={"a": 1}, headers=headers)
    assert [name for name, _ in r.fingerprint["request_headers"]] == order


def test_safari_26_on_ios_freezes_the_os_version():
    from tamamo import default_headers
    for identifier, token in (("safari_macos_26_0", "18_6"), ("safari_macos_26_6", "18_7"),
                              ("safari_macos_27_2", "18_7"), ("safari_macos_18_0", "18_0"),
                              ("safari_macos_26_6_on_15", "18_7")):
        ua = default_headers(identifier, "ios")["User-Agent"]
        assert f"iPhone OS {token} like Mac OS X" in ua, (identifier, ua)


@pytest.mark.parametrize("identifier", ["safari_ios_18_5", "safari_ios_27_2", "safari_macos_26_6", "chrome_ios_27_2"])
def test_priority_follows_the_destination(identifier):
    # Safari 18+ (and WebKit in Chrome on iOS): u=1 for styles and scripts, u=3 for
    # fetch() and XHR, u=5 for images; a priority the request sets wins
    for dest, want in (("document", "u=0, i"), ("style", "u=1, i"), ("script", "u=1, i"), ("empty", "u=3, i"),
                       ("image", "u=5, i"), ("font", "u=0, i")):
        assert dict(_wire(identifier, headers={"Sec-Fetch-Dest": dest}))["priority"] == want, dest
    assert dict(_wire(identifier, headers={"Sec-Fetch-Dest": "image", "Priority": "u=3, i"}))["priority"] == "u=3, i"
    with Session(client_identifier=identifier, verify=False, http_version="2") as s:
        s.headers["Priority"] = "u=2"
        r = s._core._request("GET", "https://localhost/", _describe=True, headers={"Sec-Fetch-Dest": "image"})
    assert dict(r.fingerprint["request_headers"])["priority"] == "u=2"


@pytest.mark.parametrize("identifier", ["safari_ios_27_2", "chrome_ios_27_2"])
def test_a_session_priority_wins_even_the_default_value(identifier):
    # the session's Priority is the caller's even when it is the profile's u=0, i;
    # a copy of session.headers keeps the profile's own, which follows the destination
    image = {"Sec-Fetch-Dest": "image"}
    for options, set_after, want in (({"headers": {"Priority": "u=0, i"}}, None, "u=0, i"),
                                     ({}, "u=0, i", "u=0, i"), ({}, "copy", "u=5, i")):
        with Session(client_identifier=identifier, verify=False, http_version="2", **options) as s:
            if set_after == "copy":
                s.headers = dict(s.headers)
            elif set_after:
                s.headers["priority"] = set_after
            r = s._core._request("GET", "https://localhost/", _describe=True, headers=image)
        assert dict(r.fingerprint["request_headers"])["priority"] == want, (options, set_after)


@pytest.mark.parametrize("identifier", ["safari_ios_27_2", "chrome_ios_27_2", "safari_macos_26_6"])
def test_a_priority_removed_from_the_session_is_not_sent(identifier, recorder):
    # like Priority: None, on every protocol (HTTP/3: test_h3_fingerprints.py)
    with Session(client_identifier=identifier, verify=False, http_version="2") as s:
        del s.headers["Priority"]
        r = s._core._request("GET", "https://localhost/", _describe=True, headers={"Sec-Fetch-Dest": "image"})
        assert "priority" not in dict(r.fingerprint["request_headers"])
    with Session(client_identifier=identifier, timeout=5) as s:
        del s.headers["Priority"]
        s.get(recorder + "/", headers={"Sec-Fetch-Dest": "image"})
    assert "Priority" not in _Recorder.seen[0][1]


@pytest.mark.parametrize("identifier", ["safari_ios_17_0", "safari_ios_27_2"])
def test_connection_none_is_not_sent_over_http1(identifier, recorder):
    # the HTTP/1.1 order names Connection; the request without it sends none
    with Session(client_identifier=identifier, timeout=5) as s:
        s.get(recorder + "/", headers={"Connection": None})
    assert "Connection" not in _Recorder.seen[0][1] and "Host" in _Recorder.seen[0][1]


def test_priority_by_destination_for_chrome_with_ios():
    with Session(client_identifier="chrome_152", client_os="ios", verify=False, http_version="2") as s:
        r = s._core._request("GET", "https://localhost/", _describe=True, headers={"Sec-Fetch-Dest": "script"})
    assert dict(r.fingerprint["request_headers"])["priority"] == "u=1, i"


@pytest.mark.parametrize("identifier, first", [("safari_ios_27_2", "accept"), ("safari_ios_18_0", "sec-fetch-site"),
                                                ("safari_macos_27_2", "sec-fetch-site")])
def test_a_reload_takes_the_reload_order(identifier, first):
    # only a page: an image or a fetch() with Cache-Control keeps the usual order
    for dest in ("image", "empty"):
        names = [name for name, _ in _wire(identifier, headers={"Cache-Control": "no-cache", "Sec-Fetch-Dest": dest})]
        assert names.index("sec-fetch-dest") == 4 and names[-1] == "cache-control", (dest, names)
    wire = _wire(identifier, headers={"Referer": "https://localhost/2", "Cache-Control": "max-age=0"})
    names = [name for name, _ in wire if not name.startswith(":")]
    second = "sec-fetch-site" if first == "accept" else "accept"
    assert names == [first, second, "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest", "cache-control",
                     "accept-language", "priority", "accept-encoding"]


SAFARI_17_H1_GET = ["Host", "Sec-Fetch-Site", "Accept-Encoding", "Cookie", "Connection", "Sec-Fetch-Mode", "Accept",
                    "User-Agent", "Referer", "Sec-Fetch-Dest", "Accept-Language"]
SAFARI_17_H1_POST = ["Host", "Accept", "Sec-Fetch-Site", "Accept-Language", "Accept-Encoding", "Sec-Fetch-Mode",
                     "Content-Type", "Origin", "User-Agent", "Referer", "Content-Length", "Connection",
                     "Sec-Fetch-Dest", "Cookie"]


@pytest.mark.parametrize("identifier", ["safari_ios_17_0", "safari_ios_16_7"])
def test_safari_17_orders_http1_by_its_own_set(recorder, identifier):
    # over HTTP/1.1 Host and Connection join the hash table: other orders than over HTTP/2
    # (Safari 17.0 in the iOS 17.0 Simulator); a POST answered with 303 goes on as a GET
    # in the GET order of HTTP/1.1
    with Session(client_identifier=identifier, timeout=5) as s:
        s.cookies.set("a", "1", domain="127.0.0.1")
        s.get(recorder + "/", headers={"Referer": recorder + "/2"})
        r = s.post(recorder + "/form", data=b"x=1", headers={"Origin": recorder, "Referer": recorder + "/",
                                                             "Content-Type": "application/x-www-form-urlencoded"})
    assert [h.status_code for h in r.history] == [303]
    (_, get), (_, post), (_, after) = _Recorder.seen
    assert get == SAFARI_17_H1_GET
    assert post == SAFARI_17_H1_POST
    assert after == SAFARI_17_H1_GET


@pytest.mark.parametrize("identifier", ["safari_ios_17_0", "safari_ios_16_7"])
def test_safari_17_orders_a_hop_by_its_own_cookies(recorder, identifier):
    # a POST without cookies answered with 303 and Set-Cookie: the GET after it
    # carries the cookie, so it takes the order of a set with Cookie
    _Recorder.set_cookie = "a=1; Path=/"
    with Session(client_identifier=identifier, timeout=5) as s:
        r = s.post(recorder + "/form", data=b"x=1", headers={"Origin": recorder, "Referer": recorder + "/",
                                                             "Content-Type": "application/x-www-form-urlencoded"})
    assert [h.status_code for h in r.history] == [303]
    (_, post), (_, after) = _Recorder.seen
    assert "Cookie" not in post and after == SAFARI_17_H1_GET


def test_safari_17_http2_order_is_unchanged_by_the_http1_one():
    names = [name for name, _ in _wire("safari_ios_17_0", headers={"Referer": "https://localhost/2"})]
    assert names[4:] == ["accept", "sec-fetch-site", "sec-fetch-dest", "accept-language", "sec-fetch-mode",
                         "user-agent", "referer", "accept-encoding"]
