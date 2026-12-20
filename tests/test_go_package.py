"""The Go package (the repo root, package tamamo) takes its profile tables from the
Python data and must send the payloads the Python package sends: the generated
profiles_gen.go and the payload fixtures its tests compare against must be current.

    python scripts/go_profiles_gen.py       # rewrite profiles_gen.go
    python scripts/go_payload_fixtures.py   # rewrite tests/fixtures/go_payloads.json.gz

With a Go toolchain on PATH the Go parity test runs too.
"""
from __future__ import annotations

import gzip
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

import tamamo

ROOT = Path(__file__).resolve().parent.parent


def _script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def test_profiles_gen_is_current() -> None:
    gen = _script("go_profiles_gen")
    assert gen.OUTPUT.read_text(encoding="utf-8").replace("\r\n", "\n") == gen.generate(), \
        "profiles_gen.go is not current: run python scripts/go_profiles_gen.py"


def test_payload_fixtures_are_current() -> None:
    gen = _script("go_payload_fixtures")
    current = json.loads(gzip.decompress(gen.OUTPUT.read_bytes()))
    fresh = json.loads(gzip.decompress(gen.generate()))
    assert len(current["cases"]) == len(fresh["cases"])
    stale = [new["name"] for old, new in zip(current["cases"], fresh["cases"]) if old != new]
    assert not stale, (f"{len(stale)} payload fixtures are not current (first: {stale[:5]}): "
                       "run python scripts/go_payload_fixtures.py")


def test_fixtures_cover_every_profile() -> None:
    from tamamo.profiles import ALL_HEADER_STYLES, ALL_IDENTIFIERS
    cases = json.loads(gzip.decompress(_script("go_payload_fixtures").OUTPUT.read_bytes()))["cases"]
    profiles = {case["session"].get("profile") for case in cases if "payload" in case}
    assert set(ALL_IDENTIFIERS) <= profiles
    for style in ALL_HEADER_STYLES:
        assert any(case["session"].get("headerStyle") == style and "payload" in case for case in cases)
    assert any("redirectRoutes" in case.get("payload", {}) for case in cases)
    assert any(case.get("payload", {}).get("jar") for case in cases)


@pytest.mark.skipif(shutil.which("go") is None, reason="no Go toolchain")
def test_go_payload_parity() -> None:
    result = subprocess.run(["go", "test", "-count=1", "-run", "TestPayloadParity", "."], cwd=ROOT,
                            capture_output=True, text=True, timeout=600)
    assert result.returncode == 0, result.stdout + result.stderr


_COOKIE_INPUTS = {
    "editor.in.json": '[{"name":"e","value":"1","domain":".Example.com","expirationDate":"1893456000000",'
                      '"sameSite":"no_restriction","includeSubdomains":false,"HttpOnly":"true"},'
                      '{"name":"s","value":"v","domain":"b\u00fccher.example","session":true,"expirationDate":5}]',
    "playwright.in.json": '{"cookies":[{"name":"p","value":"2","domain":"example.com","path":"/x","expires":-1,'
                          '"httpOnly":false,"secure":true,"sameSite":"Strict"},'
                          '{"name":"q","value":"3","domain":"[fe80::1%25eth0]:443","expires":1893456000.25}]}',
    "selenium.in.json": '[{"name":"x","value":"1","domain":"example.org","expiry":1893456000,"http_only":true,'
                        '"same_site":"lax","host_only":true}]',
    "object.in.json": '{"z":"1","b":2}',
    "curl.in.txt": "# comment\n\n#HttpOnly_.example.com TRUE / FALSE 0 sp ace d\r\n"
                   "example.com\tFALSE\t/\tFALSE\t1893456000\tsix\n\ufeff127.0.0.1\tTRUE\t/p\tTRUE\t-1\tip\tv\n",
}


@pytest.mark.skipif(shutil.which("go") is None, reason="no Go toolchain")
def test_go_cookie_files(tmp_path: Path) -> None:
    """Cookie files round-trip between the packages: Go loads what Python writes (and
    the export formats of other tools) to the same cookies, and Python reads back what
    Go saves; the Netscape files the two write are the same bytes."""
    from tamamo.cookies import CookieJar
    jar = CookieJar()
    jar.set("a", "1", domain="example.com", expires=1893456000.5, secure=True, same_site="Lax")
    jar.set("h", "x y", domain="www.example.com", host_only=True, http_only=True)
    jar.set("ip", "3", domain="[::1]:8080", path="/api")
    jar.set("idn", "4", domain="B\u00dcCHER.example")
    jar.set("nodomain", "5")
    jar.set("expired", "6", domain="example.com", expires=100)
    jar.save(tmp_path / "savedjson.in.json")
    jar.save(tmp_path / "savedtxt.in.txt")
    for name, text in _COOKIE_INPUTS.items():
        (tmp_path / name).write_text(text, encoding="utf-8", newline="")
    bases = []
    for source in sorted(tmp_path.glob("*.in.*")):
        base = source.name.split(".in.")[0]
        bases.append(base)
        loaded = CookieJar.from_file(source)
        (tmp_path / f"{base}.want.json").write_text(json.dumps(loaded.export(expired=False)), encoding="utf-8")
        loaded.save(tmp_path / f"{base}.py.txt")
    result = subprocess.run(["go", "test", "-count=1", "-run", "TestCookieFilesFromPython", "-v", "."], cwd=ROOT,
                            capture_output=True, text=True, timeout=600,
                            env={**__import__("os").environ, "TAMAMO_COOKIE_DIR": str(tmp_path)})
    assert result.returncode == 0 and "--- PASS: TestCookieFilesFromPython" in result.stdout, \
        result.stdout + result.stderr
    for base in bases:
        want = json.loads((tmp_path / f"{base}.want.json").read_text(encoding="utf-8"))
        assert CookieJar.from_file(tmp_path / f"{base}.go.json").export(expired=False) == want, base
        assert (tmp_path / f"{base}.go.txt").read_bytes() == (tmp_path / f"{base}.py.txt").read_bytes(), base


def test_go_websocket_headers(tmp_path: Path) -> None:
    """The Go package's WebSocket handshake heads (Session.DialWebSocket) are the
    Python package's (ws_connect), header for header and in order."""
    from tamamo import websocket as ws
    profiles = [("chrome_160", None, None), ("chrome_160", "android", None), ("firefox_147", None, None),
                ("safari_ios_18_5", None, None), ("safari_macos_26_6", None, None),
                ("okhttp4_android_13", None, "okhttp"), ("chrome_160", None, "urlconnection")]
    variants: list[dict[str, Any]] = [
        {"url": "ws://example.com/chat?x=1"},
        {"url": "wss://example.com:8443/"},
        {"url": "https://Example.com/a", "compression": False, "subprotocols": ["chat", "v2"]},
        {"url": "ws://127.0.0.1:9000/", "origin": "https://example.com"},
        {"url": "wss://sub.example.com/", "origin": "https://other.example.org"},
        {"url": "wss://example.com/", "origin": None},
        {"url": "wss://example.com/", "headers": {"User-Agent": "mine", "Authorization": "Bearer x",
                                                  "Accept-Language": None, "Sec-WebSocket-Key": "theirs",
                                                  "Cookie": "a=1", "X-Last": "z"}},
        # (an http.Header has no order: the Go package sends the caller's other headers sorted)
        {"url": "wss://example.com/", "session": {"Accept-Encoding": None, "Origin": "https://set.example",
                                                  "X-Session": "s"}},
        {"url": "wss://example.com/", "headers": {"X-Bad": "a\r\nb"}},
    ]
    cases = []
    for profile, client_os, style in profiles:
        for i, v in enumerate(variants):
            kw: dict[str, Any] = {"client_identifier": profile, "trust_env": False, "headers": v.get("session", {})}
            if client_os: kw["client_os"] = client_os
            if style: kw["header_style"] = style
            session = tamamo.Session(**kw)
            case = {"name": f"{profile}/{client_os}/{style}/{i}", "profile": profile, "os": client_os or "",
                    "style": style or "", "session": v.get("session", {}), "headers": v.get("headers", {}),
                    "url": v["url"], "subprotocols": v.get("subprotocols", []), "originSet": "origin" in v,
                    "origin": v.get("origin"), "compression": v.get("compression", True)}
            try:
                case["want"] = ws._handshakeHeaders(session._core, v["url"], v.get("headers"), "KEY",
                                                    v.get("subprotocols", []), v.get("origin", ws._DEFAULT),
                                                    case["compression"])
            except tamamo.InvalidRequestError as e:
                case["error"] = "control characters"
                assert "control characters" in str(e)
            session.close()
            cases.append(case)
    path = tmp_path / "ws_headers.json"
    path.write_text(json.dumps(cases), encoding="utf-8")
    result = subprocess.run(["go", "test", "-count=1", "-run", "TestWebSocketHeadersFromPython", "-v", "."], cwd=ROOT,
                            capture_output=True, text=True, timeout=600,
                            env={**__import__("os").environ, "TAMAMO_WS_HEADERS": str(path)})
    assert result.returncode == 0 and "--- PASS: TestWebSocketHeadersFromPython" in result.stdout \
        and f"{len(cases)} cases, 0 differ" in result.stdout, result.stdout + result.stderr
