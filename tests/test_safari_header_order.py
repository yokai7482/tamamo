"""Safari, Chrome on iOS and URLSession profiles send their headers in the order an
iPhone sends them over HTTP/2.

Expected orders: Safari 26.6.1, 26.6.3 and 27.2, Chrome on iOS 159 and Shortcuts
(URLSession) on an iPhone 13 Pro with iOS 26.6.1, 26.7.3 and 27.2.1, recorded with
scripts/device_capture.py: page and subresource loads, a fetch() POST with a JSON body
and a "Get Contents of URL" action.
"""
from __future__ import annotations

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


def test_an_explicit_order_wins():
    wire = _wire("safari_ios_27_2", "POST", data=b"x", header_order=["user-agent", "accept"])
    assert [name for name, _ in wire][4:6] == ["user-agent", "accept"]
