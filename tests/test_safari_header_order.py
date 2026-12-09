"""Safari, Chrome on iOS and URLSession profiles send their headers in the order an
iPhone sends them over HTTP/2.

Expected orders: Safari 26.6.1, 26.6.3 and 27.2, Chrome on iOS 159 and Shortcuts
(URLSession) on an iPhone 13 Pro with iOS 26.6.1, 26.7.3 and 27.2.1, and Safari 16.6 and
Shortcuts on an iPhone 8 with iOS 16.7.8 and 16.7.16, recorded with scripts/device_capture.py: page
and subresource loads, a fetch() POST with a JSON body and a "Get Contents of URL" action.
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

APPLE = ["safari_ios_26_7", "safari_ios_27_2", "chrome_ios_26_7", "chrome_ios_27_2"]


def _wire(identifier, method="GET", **kwargs):
    with Session(client_identifier=identifier, verify=False, http_version="2") as s:
        r = s._core._request(method, "https://localhost/", _describe=True, **kwargs)
    return r.fingerprint["request_headers"]


@pytest.mark.parametrize("identifier", APPLE)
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


@pytest.mark.parametrize("identifier", ["safari_ios_16_7", "safari_ios_16_0", "cfnetwork_ios_16_7"])
def test_ios_16_sends_no_priority_header_over_http2(identifier):
    # (the HEADERS frame priority: test_custom_ja3.py)
    with Session(client_identifier=identifier, verify=False, http_version="2") as s:
        r = s._core._request("GET", "https://localhost/", _describe=True)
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

    def log_message(self, *args) -> None:
        pass

    def _reply(self, status: int, location: str | None = None) -> None:
        self.seen.append((self.command, [k.lower() for k in self.headers.keys()]))
        self.send_response(status)
        if location:
            self.send_header("Location", location)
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
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


@pytest.mark.parametrize("identifier", ["safari_ios_27_2", "chrome_ios_27_2"])
def test_a_redirect_to_get_takes_the_get_order(recorder, identifier):
    # a POST answered with 303: the POST goes in fetch() order, the GET after it in
    # the navigation order (HTTP/1.1 here: no "priority", see APPLE_H2_PRIORITY)
    with Session(client_identifier=identifier, timeout=5) as s:
        r = s.post(recorder + "/form", data=b"x=1", headers={"Origin": "http://127.0.0.1"})
    assert r.status_code == 200 and [h.status_code for h in r.history] == [303]
    (post_method, post), (get_method, get) = _Recorder.seen
    assert (post_method, get_method) == ("POST", "GET")
    sent = [name for name in post if name != "host"]
    assert sent == [name for name in SAFARI_FETCH_POST if name in sent]
    assert get[0] == "host" and "origin" not in get and "content-length" not in get
    assert get[1:] == [name for name in SAFARI_GET if name in get]
