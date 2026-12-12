"""Cookies that outlive a session: CookieJar.save / load_file / from_file in JSON and
Netscape cookies.txt, export(format=), and update() / CookieJar() reading every attribute
from browser-extension, Playwright, Selenium, curl and http.cookiejar exports."""
from __future__ import annotations

import http.cookiejar
import io
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tamamo import CookieJar, Session
from tamamo.cookies import JarCookie

DAY = 86400


def _sample() -> CookieJar:
    jar = CookieJar()
    jar.set("SID", "abc", domain=".google.com", expires=time.time() + DAY, secure=True, http_only=True, same_site="Lax")
    jar.set("NID", "n1", domain="accounts.google.com", path="/signin", host_only=True)
    jar.set("ip", "1", domain="127.0.0.1", host_only=True, expires=time.time() + DAY)
    return jar


def _attrs(jar: CookieJar) -> list[tuple]:
    return sorted((c.name, c.value, c.domain, c.path, None if c.expires is None else int(c.expires), c.secure,
                   c.http_only, c.same_site, c.host_only) for c in jar)


def test_json_file_round_trip_keeps_every_attribute(tmp_path):
    jar = _sample()
    jar["plain"] = "p"  # no domain: sent everywhere, kept by JSON
    jar.save(tmp_path / "cookies.json")
    data = json.loads((tmp_path / "cookies.json").read_text(encoding="utf-8"))
    assert {item["name"] for item in data} == {"SID", "NID", "ip", "plain"}
    assert _attrs(CookieJar.from_file(tmp_path / "cookies.json")) == _attrs(jar)


def test_netscape_file_round_trip(tmp_path):
    jar = _sample()
    jar.save(tmp_path / "cookies.txt")
    text = (tmp_path / "cookies.txt").read_text(encoding="utf-8")
    assert text.startswith("# Netscape HTTP Cookie File")
    lines = [line.split("\t") for line in text.splitlines() if line and not line.startswith("# ")]
    assert ["#HttpOnly_.google.com", "TRUE", "/", "TRUE"] == lines[0][:4] and lines[0][5:] == ["SID", "abc"]
    assert ["accounts.google.com", "FALSE", "/signin", "FALSE", "0", "NID", "n1"] in lines
    loaded = CookieJar.from_file(tmp_path / "cookies.txt")
    # cookies.txt has no SameSite; the rest survives
    assert _attrs(loaded) == [a[:7] + (None,) + a[8:] for a in _attrs(jar)]


def test_format_follows_the_extension_or_the_argument(tmp_path):
    jar = _sample()
    jar.save(tmp_path / "c.dat", format="netscape")
    assert (tmp_path / "c.dat").read_text(encoding="utf-8").startswith("# Netscape")
    jar.save(tmp_path / "c.txt", format="json")
    assert (tmp_path / "c.txt").read_text(encoding="utf-8").startswith("[")
    # load_file recognizes the content whatever the name
    assert len(CookieJar.from_file(tmp_path / "c.dat")) == 3 and len(CookieJar.from_file(tmp_path / "c.txt")) == 3
    with pytest.raises(ValueError):
        jar.save(tmp_path / "x", format="yaml")


def test_file_objects_and_expired_cookies():
    jar = _sample()
    jar.set("gone", "x", domain="google.com", expires=time.time() - 10)
    buffer = io.StringIO()
    jar.save(buffer)  # no extension: JSON
    assert "gone" not in buffer.getvalue()
    assert "gone" in {item["name"] for item in jar.export()}
    assert "gone" not in {item["name"] for item in jar.export(expired=False)}
    loaded = CookieJar()
    loaded.load_file(io.StringIO(buffer.getvalue()))
    assert len(loaded) == 3


def test_save_replaces_the_file_atomically(tmp_path):
    target = tmp_path / "cookies.json"
    target.write_text("old", encoding="utf-8")
    _sample().save(target)
    assert len(CookieJar.from_file(target)) == 3
    assert [p.name for p in tmp_path.iterdir()] == ["cookies.json"]


def test_curl_and_yt_dlp_cookies_txt():
    text = ("# Netscape HTTP Cookie File\n"
            "# comment\n\n"
            ".example.com\tTRUE\t/\tFALSE\t2000000000\tdomain\tv1\n"
            "#HttpOnly_www.example.com\tFALSE\t/app\tTRUE\t0\thost\tv2\n"
            "example.com\tTRUE\t/\tFALSE\t1700000000000\tms\t\n"
            "example.org  TRUE  /  FALSE  0  spaced  v4\n")
    jar = CookieJar()
    jar.load_file(io.StringIO(text))
    cookies = {c.name: c for c in jar}
    assert cookies["domain"] == JarCookie("domain", "v1", "example.com", "/", 2000000000.0, False, False, None, False)
    assert cookies["host"] == JarCookie("host", "v2", "www.example.com", "/app", None, True, True, None, True)
    assert cookies["ms"].value == "" and cookies["ms"].expires == 1700000000.0
    assert cookies["spaced"].domain == "example.org"
    with pytest.raises(ValueError, match="line 2"):
        CookieJar().load_file(io.StringIO("# Netscape HTTP Cookie File\nnot a cookie line\n"))


def test_browser_extension_playwright_and_selenium_exports():
    cookie_editor = [{"domain": ".google.com", "expirationDate": 1999999999.5, "hostOnly": False, "httpOnly": True,
                      "name": "SID", "path": "/", "sameSite": "no_restriction", "secure": True, "session": False,
                      "storeId": "0", "value": "s1"},
                     {"domain": "accounts.google.com", "hostOnly": True, "httpOnly": False, "name": "ACC",
                      "path": "/", "sameSite": "unspecified", "secure": True, "session": True, "value": "a"}]
    playwright = {"cookies": [{"name": "pw", "value": "1", "domain": ".x.com", "path": "/", "expires": -1,
                               "httpOnly": True, "secure": True, "sameSite": "Strict"}], "origins": []}
    selenium = [{"name": "se", "value": "2", "domain": "y.com", "path": "/", "expiry": 1999999999,
                 "httpOnly": False, "secure": False, "sameSite": "Lax"}]
    jar = CookieJar(cookie_editor)
    jar.load_file(io.StringIO(json.dumps(playwright)))
    jar.update(selenium)
    cookies = {c.name: c for c in jar}
    assert cookies["SID"] == JarCookie("SID", "s1", "google.com", "/", 1999999999.5, True, True, "None", False)
    assert cookies["ACC"] == JarCookie("ACC", "a", "accounts.google.com", "/", None, True, False, None, True)
    assert cookies["pw"] == JarCookie("pw", "1", "x.com", "/", None, True, True, "Strict", False)
    assert cookies["se"] == JarCookie("se", "2", "y.com", "/", 1999999999.0, False, False, "Lax", False)


def test_update_accepts_snake_case_dates_and_milliseconds():
    jar = CookieJar()
    jar.update([{"name": "a", "value": "1", "domain": "x.com", "http_only": True, "host_only": True, "same_site": "lax",
                 "expires": "Wed, 18 May 2033 03:33:20 GMT"},
                {"name": "b", "value": "2", "domain": "x.com", "expires": 1999999999000},
                {"name": "c", "value": "3", "domain": "x.com", "expires": "2033-05-18T03:33:20Z"},
                {"name": "d", "value": "4"}], domain="fallback.com")
    cookies = {c.name: c for c in jar}
    assert cookies["a"].http_only and cookies["a"].host_only and cookies["a"].same_site == "Lax"
    assert cookies["a"].expires == cookies["c"].expires == 2000000000.0
    assert cookies["b"].expires == 1999999999.0
    assert cookies["d"].domain == "fallback.com"
    with pytest.raises(ValueError):
        jar.update([{"value": "no name"}])
    with pytest.raises(TypeError, match="load"):
        jar.update("a=1")


def test_update_from_jars():
    source = _sample()
    copy = CookieJar(source)
    assert _attrs(copy) == _attrs(source)
    copy.update(list(source))  # JarCookie objects: same keys, replaced in place
    assert len(copy) == 3

    stdlib = http.cookiejar.CookieJar()
    stdlib.set_cookie(http.cookiejar.Cookie(0, "host", "v", None, False, "h.example", False, False, "/", True, True,
                                            2000000000, False, None, None, {"HttpOnly": None}))
    stdlib.set_cookie(http.cookiejar.Cookie(0, "dom", "w", None, False, ".example", True, True, "/p", True, False,
                                            None, True, None, None, {}))
    cookies = {c.name: c for c in CookieJar(stdlib)}
    assert cookies["host"] == JarCookie("host", "v", "h.example", "/", 2000000000.0, True, True, None, True)
    assert cookies["dom"] == JarCookie("dom", "w", "example", "/p", None, False, False, None, False)

    # cookies without a domain (httpx.Cookies.set, curl_cffi) get the domain= of update()
    bare = http.cookiejar.CookieJar()
    bare.set_cookie(http.cookiejar.Cookie(0, "bare", "1", None, False, "", False, False, "/", True, False, None,
                                          True, None, None, {}))
    nowhere = CookieJar()
    nowhere.set("loose", "2")
    for source in (bare, list(bare), nowhere, list(nowhere)):
        jar = CookieJar()
        jar.update(source, domain="example.com")
        assert [c.domain for c in jar] == ["example.com"], source


def test_get_cookie_is_a_stdlib_cookie(tmp_path):
    jar = CookieJar()
    jar.set("sid", "s1", domain="example.com", path="/app", expires=2000000000, secure=True, http_only=True,
            same_site="Lax")
    jar.set("host", "v", domain="h.example", host_only=True)
    sid = jar.get_cookie("sid")
    assert (sid.name, sid.value, sid.domain, sid.path, sid.secure, sid.expires, sid.discard) == (
        "sid", "s1", ".example.com", "/app", True, 2000000000, False)
    assert sid.domain_specified and not sid.domain_initial_dot and sid.path_specified
    assert sid.has_nonstandard_attr("HttpOnly") and sid.get_nonstandard_attr("SameSite") == "Lax"
    host = jar.get_cookie("host")
    assert not host.domain_specified and host.discard and host.expires is None and not host.secure
    assert not host.has_nonstandard_attr("HttpOnly") and not host.has_nonstandard_attr("SameSite")
    assert jar.get_cookie("missing") is None
    # into a stdlib jar and back (as cookies from requests or httpx come in): nothing changes
    stdlib = http.cookiejar.CookieJar()
    stdlib.set_cookie(sid)
    stdlib.set_cookie(host)
    assert {c.name: c for c in CookieJar(stdlib)} == {c.name: c for c in jar}
    # saved by MozillaCookieJar, a domain cookie keeps its subdomains (TRUE in the second field)
    mozilla = http.cookiejar.MozillaCookieJar(str(tmp_path / "cookies.txt"))
    mozilla.set_cookie(sid)
    mozilla.set_cookie(host)
    mozilla.save(ignore_discard=True, ignore_expires=True)
    lines = [line.split("\t") for line in (tmp_path / "cookies.txt").read_text().splitlines() if line and not line.startswith("#")]
    assert sorted((f[0], f[1], f[5]) for f in lines) == [(".example.com", "TRUE", "sid"), ("h.example", "FALSE", "host")]
    loaded = http.cookiejar.MozillaCookieJar()
    loaded.load(str(tmp_path / "cookies.txt"), ignore_discard=True, ignore_expires=True)
    back = {c.name: c for c in CookieJar(loaded)}  # the stdlib format has no HttpOnly and SameSite
    assert (back["sid"].domain, back["sid"].host_only, back["host"].domain, back["host"].host_only) == (
        "example.com", False, "h.example", True)


def test_saved_cookies_reach_the_server_from_a_new_session(tmp_path):
    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *_: object) -> None: pass
        def do_GET(self) -> None:  # noqa: N802
            seen.append(self.headers.get("Cookie", ""))
            self.send_response(200)
            if self.path == "/login":
                self.send_header("Set-Cookie", "sid=s1; Path=/; Max-Age=3600; HttpOnly")
                self.send_header("Set-Cookie", "pref=dark; Path=/app")
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with Session(timeout=5) as session:
            session.get(base + "/login")
            session.cookies.save(tmp_path / "profile.json")
            session.cookies.save(tmp_path / "profile.txt")
        for name in ("profile.json", "profile.txt"):
            with Session(timeout=5, cookies=CookieJar.from_file(tmp_path / name)) as session:
                session.get(base + "/")
                session.get(base + "/app/x")
        assert seen[1:] == ["sid=s1", "pref=dark; sid=s1", "sid=s1", "pref=dark; sid=s1"]
        loaded = {c.name: c for c in CookieJar.from_file(tmp_path / "profile.json")}
        assert loaded["sid"].http_only and loaded["sid"].host_only and loaded["sid"].expires
        assert loaded["pref"].path == "/app" and loaded["pref"].expires is None
    finally:
        server.shutdown()
