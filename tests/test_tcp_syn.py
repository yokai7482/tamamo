"""tcp_syn=: the option and its refusals, the payload, the redirect table, the
tcp_fingerprint report with it, the documented SYNs (docs/tcp-syn.md) against
_tcpfp.TCP_SIGNATURES, and the error without the driver.

The driver itself (native/tcpsyn_windows.go) is tested in Go (native/tcpsyn_windows_test.go)
and, here, by test_live_request: both need TAMAMO_WINDIVERT and an elevated process, and
skip otherwise."""
from __future__ import annotations

import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import tamamo
from tamamo import _tcpfp
from tamamo._tcpfp import SYN_TARGETS, TCP_SIGNATURES, _checks, format_report, syn_expected, tcp_fingerprint

ROOT = Path(__file__).resolve().parent.parent
windows = pytest.mark.skipif(sys.platform != "win32", reason="tcp_syn is Windows only")
WINDOWS_HOST = {"timestamps": False, "ecn": False, "autotuning": "normal", "default_ttl": 128, "source": []}


def fake_windows_host(monkeypatch) -> None:
    monkeypatch.setattr(_tcpfp, "_hostFamily", lambda: "windows")
    monkeypatch.setattr(_tcpfp, "_windowsSettings", lambda: dict(WINDOWS_HOST))


# ---------------------------------------------------------------------------
# the option
# ---------------------------------------------------------------------------

def test_values_and_os(monkeypatch):
    """_tcpSyn on its own, on any OS: Windows is the only one that takes it."""
    monkeypatch.setattr(sys, "platform", "win32")
    assert tamamo._tcpSyn(None, identifier="chrome_160", client_os="windows") is None
    assert tamamo._tcpSyn(" Profile ", identifier="safari_ios_26_0", client_os="ios") == "ios"
    for name in ("windows", "macos", "ios", "linux", "android"):
        assert tamamo._tcpSyn(name.upper(), identifier=None, client_os="windows") == name
    for bad in ("bsd", "", 1, True, ["linux"]):
        with pytest.raises(tamamo.SessionConfigurationError, match="tcp_syn must be 'profile', one of"):
            tamamo._tcpSyn(bad, identifier="chrome_160", client_os="windows")
    with pytest.raises(tamamo.SessionConfigurationError, match="needs a client_identifier"):
        tamamo._tcpSyn("profile", identifier=None, client_os="windows")
    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(tamamo.SessionConfigurationError, match="Windows only"):
        tamamo._tcpSyn("windows", identifier="chrome_160", client_os="windows")
    assert tamamo._tcpSyn(None, identifier="chrome_160", client_os="windows") is None


def test_values_as_go_and_node_read_them(monkeypatch):
    """Only space, tab, CR and LF are trimmed and only A-Z lowered, as Go's WithTCPSyn and
    Node.js tcpSyn do: one input is taken or refused alike by the three."""
    monkeypatch.setattr(sys, "platform", "win32")
    assert tamamo._tcpSyn("\tMacOS\r\n", identifier=None, client_os="windows") == "macos"
    for bad in ("W\u0130NDOWS", "\ufeffprofile", "\x1cprofile", "\xa0linux", "linux\x85"):
        with pytest.raises(tamamo.SessionConfigurationError, match="tcp_syn must be 'profile', one of"):
            tamamo._tcpSyn(bad, identifier="chrome_160", client_os="windows")


def test_cli_refuses_an_empty_value(capsys):
    """--tcp-syn "" is a value, refused as tcp_syn="" is: not left out, which would send
    this host's SYN."""
    from tamamo.__main__ import main
    try:
        code = main(["--tcp-syn", "", "-m", "5", "http://127.0.0.1:9/"])
    except tamamo.TLSClientError as exc:  # pragma: no cover - no native library
        pytest.skip(f"native library unavailable: {exc}")
    err = capsys.readouterr().err
    assert code == 2, err
    assert "tcp_syn must be 'profile', one of" in err


@pytest.mark.skipif(sys.platform == "win32", reason="the refusal off Windows")
def test_refused_off_windows():
    with pytest.raises(tamamo.SessionConfigurationError, match="Windows only"):
        tamamo.Session(tcp_syn="windows")


@windows
def test_session_option_and_payload():
    for kwargs, want in ((dict(client_identifier="chrome_160", tcp_syn="profile"), "windows"),
                         (dict(client_identifier="safari_ios_26_0", tcp_syn="profile"), "ios"),
                         (dict(client_identifier="okhttp4_android_13", tcp_syn="profile"), "android"),
                         (dict(client_identifier="chrome_160", tcp_syn="linux"), "linux"),
                         (dict(ja3_string="771,4865,0,29,0", tcp_syn="macos"), "macos"),
                         (dict(client_identifier="chrome_160"), None)):
        for cls in (tamamo.Session, tamamo.AsyncSession):
            s = cls(**kwargs)
            assert s.tcp_syn == want
            payload: dict = {}
            s._core._withConnectOptions(payload)
            assert payload.get("tcpSyn") == want
    # the native session cache keeps sessions with another SYN apart
    a = tamamo.Session(client_identifier="chrome_160", tcp_syn="linux")._core._transportMark()
    b = tamamo.Session(client_identifier="chrome_160", tcp_syn="macos")._core._transportMark()
    assert a != b
    with pytest.raises(AttributeError):
        tamamo.Session(tcp_syn="linux").tcp_syn = "macos"  # type: ignore[misc]


@windows
def test_proxies_are_refused(monkeypatch):
    with pytest.raises(tamamo.SessionConfigurationError, match="needs a direct connection"):
        tamamo.Session(tcp_syn="windows", proxy="socks5://127.0.0.1:1080")
    assert tamamo.Session(tcp_syn="windows", proxy="").tcp_syn == "windows"  # proxy="": direct
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("NO_PROXY", "direct.test")
    s = tamamo.Session(tcp_syn="windows")
    with pytest.raises(tamamo.SessionConfigurationError, match="the proxy comes from HTTPS_PROXY"):
        s.get("https://tamamo.test/")
    # the redirect table: the hops the environment proxy carries are refused, direct ones are not
    routes = s._core._redirectRoutes(None)["routes"]
    assert "needs a direct connection" in routes["http://127.0.0.1:9"]["error"]
    assert "error" not in routes[""]
    assert tamamo.Session(tcp_syn="windows", trust_env=False)._core._redirectRoutes(None) is None


@windows
def test_without_the_driver(monkeypatch):
    """No TAMAMO_WINDIVERT: the session cannot be built, before any connection; the error
    is a configuration one (not retried) that says what to set."""
    if os.environ.get("TAMAMO_WINDIVERT"):
        pytest.skip("TAMAMO_WINDIVERT is set: the driver may already be loaded in this process")
    monkeypatch.delenv("TAMAMO_WINDIVERT", raising=False)
    with tamamo.Session(tcp_syn="windows", retries=3, timeout=5) as s:
        with pytest.raises(tamamo.InvalidRequestError, match="set TAMAMO_WINDIVERT") as caught:
            s.get("http://127.0.0.1:9/")
    assert "docs/tcp-syn.md" in str(caught.value)


# ---------------------------------------------------------------------------
# the SYNs it sends
# ---------------------------------------------------------------------------

# a host whose kernel sends no ECN setup (the default of every OS but macOS's heuristics)
KERNEL = {"expected": {"window": 64240, "ecn_setup": "none"}}


def test_targets_match_their_signatures():
    """Each target's SYN, as the report expects it, fits the OS's table entry."""
    assert set(SYN_TARGETS) == {"windows", "macos", "ios", "linux", "android"}
    for family in SYN_TARGETS:
        expected = syn_expected(family, KERNEL)
        assert [c for c in _checks(expected, family) if c["verdict"] != "match"] == []
        published = {v["ja4t"] for v in TCP_SIGNATURES[family]["variants"]}
        if family == "android":
            # Android 13 scales by 9; the rewrite can only lower the kernel's scale (8 on
            # Windows), so it sends 8, inside the range Android sends (7-12)
            assert expected["wscale"] == 8 and 8 in TCP_SIGNATURES["android"]["wscale"]
            assert expected["ja4t"] not in published
        else:
            assert expected["ja4t"] in published


def test_docs_list_the_signed_values():
    """docs/tcp-syn.md's table of JA4T values is the one SYN_TARGETS produces."""
    text = (ROOT / "docs" / "tcp-syn.md").read_text(encoding="utf-8")
    rows = dict(re.findall(r"^\| `(\w+)` +\| `([0-9_-]+)` ", text, re.M))
    assert rows == {family: syn_expected(family, KERNEL)["ja4t"] for family in SYN_TARGETS}


@windows
def test_report_with_tcp_syn(monkeypatch):
    fake_windows_host(monkeypatch)
    # an iOS profile on this Windows host: without tcp_syn it differs, with it it fits
    assert tcp_fingerprint("safari_ios_26_0", trust_env=False)["verdict"] == "differs"
    report = tcp_fingerprint("safari_ios_26_0", trust_env=False, tcp_syn="profile")
    assert report["tcp_syn"] == "ios" and report["basis"] == "expected, not observed"
    assert report["verdict"] == "match", report["checks"]
    assert "the SYN of iOS" in format_report(report)
    # another OS than the profile's: the advice says so
    other = tcp_fingerprint("safari_ios_26_0", trust_env=False, tcp_syn="linux")
    assert other["verdict"] == "differs" and any("tcp_syn='linux'" in item for item in other["advice"])
    # a session with it
    with tamamo.Session(client_identifier="okhttp4_android_13", tcp_syn="profile", trust_env=False) as s:
        assert tcp_fingerprint(s)["verdict"] == "match"
    # through a proxy the target would see the proxy's SYN: refused, as the session refuses it
    with pytest.raises(tamamo.SessionConfigurationError, match="needs a direct connection"):
        tcp_fingerprint("chrome_160", tcp_syn="profile", proxy="socks5://127.0.0.1:1080")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    with pytest.raises(tamamo.SessionConfigurationError, match="comes from HTTPS_PROXY"):
        tcp_fingerprint("chrome_160", tcp_syn="profile")


def test_report_advice_names_the_option(monkeypatch):
    """Without tcp_syn, a profile of another OS than this host's is told about it."""
    fake_windows_host(monkeypatch)
    report = tcp_fingerprint("safari_ios_26_0", trust_env=False)
    assert any("tcp_syn='profile'" in item for item in report["advice"])


# ---------------------------------------------------------------------------
# through the driver (elevated, TAMAMO_WINDIVERT set)
# ---------------------------------------------------------------------------

class _Ok(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None: pass


@windows
def test_live_request():
    if not os.environ.get("TAMAMO_WINDIVERT"):
        pytest.skip("set TAMAMO_WINDIVERT to run a request through the driver")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Ok)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        for target in ("linux", "macos"):
            with tamamo.Session(client_identifier="chrome_160", tcp_syn=target, trust_env=False, timeout=10) as s:
                try:
                    response = s.get(f"http://127.0.0.1:{server.server_address[1]}/")
                except tamamo.InvalidRequestError as exc:
                    if "access denied" in str(exc): pytest.skip("the driver needs an elevated process")
                    raise
                assert response.status_code == 200 and response.text == "ok"
    finally:
        server.shutdown()
        server.server_close()
