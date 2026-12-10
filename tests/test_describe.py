"""tamamo.describe(): a profile's fingerprint from a connection to a local server."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

import tamamo
from tamamo import AsyncSession, Session, SessionConfigurationError
from tamamo.profiles import ALL_IDENTIFIERS

FIXTURES = json.loads((Path(__file__).parent / "fixtures" / "profiles.json").read_text("utf-8"))["profiles"]


@pytest.mark.parametrize("name", ["firefox_159", "firefox_148", "chrome_150", "safari_ios_18_0", "okhttp4_android_13"])
def test_matches_the_recorded_fingerprint(name):
    d = tamamo.describe(name)
    want = FIXTURES[name]
    assert d["client_identifier"] == name
    assert d["http_version"] == "2"
    assert d["ja4"] == want["ja4"]
    assert d["akamai_fingerprint"] == want["akamai_fingerprint"]
    assert d["alpn_offered"] == want["alpn_offered"]
    ua = {k.lower(): v for k, v in tamamo.default_headers(name).items()}.get("user-agent")
    assert d["user_agent"] == ua if ua else d["user_agent"].startswith("okhttp/")


@pytest.mark.parametrize("name, akamai", [
    ("safari_ios_17_0", "2:0;4:2097152;3:100|10485760|0|m,s,p,a"),
    ("safari_ios_18_0", "2:0;3:100;4:2097152;8:1;9:1|10420225|0|m,s,a,p"),
])
def test_safari_17_0_and_18_0_as_captured(name, akamai):
    # Safari 17.0 and 18.0 in the iOS 17.0 and 18.0 Simulators: ecdsa_sha1 (0x0203) is
    # still offered (Safari 18.5 dropped it), and 18.0 sends SETTINGS 8:1
    d = tamamo.describe(name)
    assert d["ja4"] == "t13d2014h2_a09f3c656075_14788d8d241b"
    assert "0203" in d["ja4_r"].split("_")[-1].split(",")
    assert d["akamai_fingerprint"] == akamai
    assert name in tamamo.profiles.HTTP3_FINGERPRINTS


def test_firefox_159():
    d = tamamo.describe("firefox_159")
    assert d["ja4"] == "t13d1517h2_8daaf6152771_3cbfd9057e0d"
    assert d["akamai_fingerprint"] == "1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s"
    assert d["user_agent"].endswith("Firefox/159.0")
    assert [name for name, _ in d["request_headers"][:4]] == [":method", ":path", ":authority", ":scheme"]
    assert dict(d["request_headers"])[":authority"] == "localhost"
    assert d["request_headers"][-1] == ["te", "trailers"]


def test_every_profile_can_be_described():
    for name in ALL_IDENTIFIERS:
        d = tamamo.describe(name)
        assert d["ja4"].startswith(("t13", "t12")), name
        assert d["user_agent"], name


def test_http_1_1():
    d = tamamo.describe("firefox_159", http_version="1.1")
    assert d["http_version"] == "1.1"
    assert d["ja4"] == "t13d1517h1_8daaf6152771_3cbfd9057e0d"  # ALPN offers http/1.1 only
    assert d["alpn_offered"] == ["http/1.1"]
    assert d["akamai_fingerprint"] is None
    headers = dict(d["request_headers"])
    assert headers["Host"] == "localhost"
    assert headers["Connection"] == "keep-alive"
    assert "te" not in {name.lower() for name in headers}


def test_session_options_and_sessions():
    d = tamamo.describe("chrome_150", headers={"X-Test": "1"}, client_os="macos")
    assert "x-test" in d["header_order"]
    assert "Macintosh" in d["user_agent"]
    # a session: its profile, options and headers; never its proxy
    with Session(client_identifier="firefox_147", headers={"X-Requested-With": "app"},
                 proxy="http://127.0.0.1:9") as s:
        d = tamamo.describe(s)
    assert d["client_identifier"] == "firefox_147"
    assert d["header_order"][-2:] == ["x-requested-with", "te"]  # te: trailers goes last over HTTP/2

    async def from_async():
        async with AsyncSession(client_identifier="chrome_131") as s:
            return tamamo.describe(s)
    assert asyncio.run(from_async())["ja4"] == FIXTURES["chrome_131"]["ja4"]
    assert tamamo.describe(Session(client_identifier="chrome_131").export_profile())["ja4"] == FIXTURES["chrome_131"]["ja4"]


def test_comparable_with_fingerprint_diff():
    assert tamamo.fingerprint_diff(tamamo.describe("firefox_159"), tamamo.describe("firefox_161")) == []
    diff = tamamo.fingerprint_diff(tamamo.describe("firefox_148"), tamamo.describe("firefox_159"))
    assert {d["field"] for d in diff} >= {"ja4", "ja3.ciphers"}


@pytest.mark.parametrize("options, message", [
    ({"proxy": "http://127.0.0.1:8080"}, "remove proxy="),
    ({"udp_proxy": "socks5://127.0.0.1:1080"}, "remove udp_proxy="),
    ({"http_version": "3"}, "HTTP/3"),
    ({"client_identifier": "chrome_150"}, "pass the profile once"),
])
def test_refused(options, message):
    with pytest.raises(SessionConfigurationError, match=message):
        tamamo.describe("firefox_159", **options)
