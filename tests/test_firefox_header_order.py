"""Firefox-family profiles put the headers a request adds where Firefox puts them.

Expected orders: stock Firefox 159 (the same for 102-161) loading a page that sets
two cookies and an Alt-Svc mapping, then following a link and submitting a form.
"""
from __future__ import annotations

import pytest

from tamamo import Session

H1_POST = ["Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Content-Type", "Content-Length",
           "Origin", "Alt-Used", "Connection", "Referer", "Cookie", "Upgrade-Insecure-Requests", "Sec-Fetch-Dest",
           "Sec-Fetch-Mode", "Sec-Fetch-Site", "Sec-Fetch-User", "Priority"]
H2_GET = [":method", ":path", ":authority", ":scheme", "user-agent", "accept", "accept-language", "accept-encoding",
          "alt-used", "referer", "cookie", "cookie", "upgrade-insecure-requests", "sec-fetch-dest", "sec-fetch-mode",
          "sec-fetch-site", "sec-fetch-user", "priority", "te"]


def _wire(method="GET", http_version="2", identifier="firefox_159", session_order=None, **kwargs):
    with Session(client_identifier=identifier, verify=False, http_version=http_version,
                 header_order=session_order) as s:
        s.cookies.set("a", "1", domain="localhost")
        s.cookies.set("b", "2", domain="localhost")
        r = s._core._request(method, "https://localhost/", _describe=True, **kwargs)
    return [name for name, _ in r.fingerprint["request_headers"]]


PAGE = {"Referer": "https://localhost/2", "Origin": "https://localhost", "Alt-Used": "localhost"}


def test_http1_form_post():
    assert _wire("POST", "1.1", data={"x": "1"}, headers=PAGE) == H1_POST


def test_http2_navigation():
    headers = {k: v for k, v in PAGE.items() if k != "Origin"}
    assert _wire(headers=headers) == H2_GET


def test_other_headers_follow_in_the_order_they_were_set():
    names = _wire("GET", "1.1", headers={"X-B": "1", "Referer": "https://localhost/", "X-A": "1"})
    assert names[-2:] == ["X-B", "X-A"]
    assert names.index("Referer") == names.index("Connection") + 1


@pytest.mark.parametrize("identifier", ["firefox_102", "firefox_148", "tor_145"])
def test_every_firefox_family_profile(identifier):
    names = _wire("GET", "1.1", identifier=identifier, headers={"Referer": "https://localhost/"})
    assert names.index("Connection") < names.index("Referer") < names.index("Cookie") < names.index("Upgrade-Insecure-Requests")


def test_an_explicit_order_wins():
    order = ["host", "cookie", "referer", "user-agent"]
    names = _wire("GET", "1.1", headers={"Referer": "https://localhost/"}, header_order=order)
    assert names[:4] == ["Host", "Cookie", "Referer", "User-Agent"]
    names = _wire("GET", "1.1", session_order=order, headers={"Referer": "https://localhost/"})
    assert names[:4] == ["Host", "Cookie", "Referer", "User-Agent"]


def test_chromium_has_its_own_slots():
    # Chromium: Referer before Accept-Encoding, cookies last before priority (tests/test_chrome_android.py)
    names = _wire("GET", "2", identifier="chrome_150", headers={"Referer": "https://localhost/"})
    assert names.index("sec-fetch-dest") < names.index("referer") < names.index("accept-encoding")
    assert names[-3:] == ["cookie", "cookie", "priority"]


def test_other_clients_keep_the_order_headers_were_set():
    names = _wire("GET", "2", identifier="zalando_android_mobile", headers={"Referer": "https://localhost/"})
    assert names.index("referer") > names.index("accept-encoding")
