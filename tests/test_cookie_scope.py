"""Cookie scoping (RFC 6265): domain / host-only, path, Secure, expiry, deletion, redirects,
per-request overrides and concurrent requests. A local forward proxy stands in for any
hostname, so http://www.example.test/... reaches the echo handler without DNS."""
from __future__ import annotations

import asyncio
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

from tamamo import AsyncSession, CookieJar, Session


class _Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_: object) -> None:
        pass

    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)          # absolute URI: we are the forward proxy
        query = parse_qs(parts.query)
        headers = [("Set-Cookie", value) for value in query.get("set", [])]
        if parts.path == "/redir":
            status, body = 302, b""
            headers.append(("Location", query["to"][0]))
        else:
            if "sleep" in query:
                time.sleep(float(query["sleep"][0]))
            status = 200
            body = json.dumps({"host": parts.hostname, "path": parts.path,
                               "cookie": self.headers.get("Cookie", "")}).encode()
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def proxy():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()
    httpd.server_close()


def url(host: str, path: str = "/echo", **query: object) -> str:
    q = urlencode(query, doseq=True)
    return f"http://{host}{path}" + (f"?{q}" if q else "")


def sent(response) -> list[str]:
    raw = response.json()["cookie"]
    return [part.strip() for part in raw.split(";") if part.strip()]


@pytest.fixture
def session(proxy):
    with Session(proxy=proxy, timeout=10) as s:
        yield s


def test_host_only_vs_domain_cookie(session):
    session.get(url("www.example.test", set=["h=1; Path=/", "d=2; Domain=example.test; Path=/"]))
    assert sorted(sent(session.get(url("www.example.test")))) == ["d=2", "h=1"]
    assert sent(session.get(url("api.example.test"))) == ["d=2"]          # host-only h stays on www
    assert sent(session.get(url("unrelated.test"))) == []
    host_only = next(c for c in session.cookies if c.name == "h")
    assert host_only.host_only and host_only.domain == "www.example.test"
    assert "h" not in session.cookies.to_dict(domain="sub.www.example.test")


def test_server_cannot_set_cookie_for_unrelated_domain(session):
    session.get(url("www.example.test", set=["evil=1; Domain=other.test; Path=/"]))
    assert "evil" not in session.cookies
    assert sent(session.get(url("other.test"))) == []


def test_public_suffix_domain_is_rejected(session):
    # Domain=co.uk / github.io would reach every site under the suffix (RFC 6265 5.3 step 5)
    session.get(url("shop.example.co.uk", set=["ps=1; Domain=co.uk; Path=/", "ok=2; Domain=example.co.uk; Path=/"]))
    session.get(url("alice.github.io", set=["gh=3; Domain=github.io; Path=/"]))
    assert sent(session.get(url("victim.co.uk"))) == []
    assert sent(session.get(url("bob.github.io"))) == []
    assert sent(session.get(url("www.example.co.uk"))) == ["ok=2"]
    assert sorted(c.name for c in session.cookies) == ["ok"]


def test_public_suffix_host_keeps_its_own_cookie_host_only(session):
    session.get(url("github.io", set=["own=1; Domain=github.io; Path=/"]))
    assert sent(session.get(url("github.io"))) == ["own=1"]
    assert sent(session.get(url("alice.github.io"))) == []
    cookie = next(iter(session.cookies))
    assert cookie.host_only and cookie.domain == "github.io"


def test_ip_host_domain_cookie_is_host_only(session):
    session.get(url("10.1.2.3", set=["ip=1; Domain=10.1.2.3; Path=/"]))
    cookie = next(iter(session.cookies))
    assert cookie.host_only and cookie.domain == "10.1.2.3"


def test_path_scope_and_order(session):
    jar = session.cookies
    jar.set("p", "admin", domain="example.test", path="/admin")
    jar.set("n", "root", domain="example.test", path="/")
    jar.set("n", "deep", domain="example.test", path="/admin/x")
    assert sent(session.get(url("example.test", "/public"))) == ["n=root"]
    assert sent(session.get(url("example.test", "/administrator"))) == ["n=root"]
    assert sent(session.get(url("example.test", "/admin/x/y"))) == ["n=deep", "p=admin", "n=root"]


def test_default_path_from_response(session):
    session.get(url("example.test", "/a/b/page", set=["dp=1"]))    # no Path: default-path /a/b
    assert sent(session.get(url("example.test", "/a/b/other"))) == ["dp=1"]
    assert sent(session.get(url("example.test", "/a"))) == []


def test_secure_cookie_never_sent_over_http(session):
    session.cookies.set("sec", "1", domain="example.test", secure=True)
    session.cookies.set("plain", "1", domain="example.test")
    assert sent(session.get(url("example.test"))) == ["plain=1"]
    assert session.cookies.to_dict(url="http://example.test/") == {"plain": "1"}
    assert session.cookies.to_dict(url="https://example.test/") == {"sec": "1", "plain": "1"}


def test_expired_cookie_not_sent(session):
    session.cookies.set("old", "1", domain="example.test", expires=time.time() - 10)
    session.cookies.set("new", "1", domain="example.test", expires=time.time() + 3600)
    assert sent(session.get(url("example.test"))) == ["new=1"]


def test_server_deletion_removes_from_python_jar(session):
    session.get(url("example.test", set=["gone=1; Path=/"]))
    assert session.cookies.get("gone") == "1"
    session.get(url("example.test", set=["gone=; Max-Age=0; Path=/"]))
    assert "gone" not in session.cookies
    assert sent(session.get(url("example.test"))) == []


def test_python_side_removal_is_honoured(session):
    session.get(url("example.test", set=["sid=1; Path=/"]))
    assert sent(session.get(url("example.test"))) == ["sid=1"]
    session.cookies.remove("sid")
    # the Python jar is the source of truth: no native jar keeps, sends or restores it
    assert sent(session.get(url("example.test"))) == []
    assert "sid" not in session.cookies


def test_redirect_hop_cookies(session):
    same = session.get(url("www.example.test", "/redir", set="r=1; Path=/", to="http://www.example.test/echo"))
    assert sent(same) == ["r=1"]
    other = session.get(url("www.example.test", "/redir", set="x=1; Path=/", to="http://other.test/echo"))
    assert sent(other) == []                                            # host-only x stays on www
    assert session.cookies.get("x") == "1" and session.cookies.get("r") == "1"


def test_per_request_cookies_override_and_are_transient(session):
    session.cookies.set("n", "jar", domain="example.test")
    assert sorted(sent(session.get(url("example.test"), cookies={"n": "req", "t": "1"}))) == ["n=req", "t=1"]
    assert session.cookies.get("n") == "jar" and "t" not in session.cookies
    session.get(url("example.test", set="t=server; Path=/"), cookies={"t": "1"})
    assert session.cookies.get("t") == "server"                         # kept: the server set it


def test_domainless_cookie_is_global_but_does_not_shadow_scoped(session):
    session.cookies["g"] = "any"                                        # requests semantics
    assert sent(session.get(url("a.test"))) == ["g=any"]
    session.cookies.set("g", "scoped", domain="b.test")                 # a separate, scoped entry
    assert sent(session.get(url("b.test"))) == ["g=scoped"]


def test_a_host_name_that_is_not_ascii_is_one_name_in_both_jars(session):
    # the request goes to the IDNA form, so the cookies of its response are stored for that form,
    # and the Python jar compares names in that form too
    r = session.get(url("www.BÜCHER.test", set=["d=1; Domain=xn--bcher-kva.test; Path=/", "h=2; Path=/"]))
    assert r.json()["host"] == "www.xn--bcher-kva.test"
    assert sorted(sent(session.get(url("www.bücher.test")))) == ["d=1", "h=2"]
    assert sent(session.get(url("api.xn--bcher-kva.test"))) == ["d=1"]
    jar = session.cookies
    assert jar.to_dict(url="http://www.Bücher.test/") == jar.to_dict(url="http://www.b%C3%BCcher.test/") == {"d": "1", "h": "2"}
    assert jar.to_dict(domain="api.bücher.test") == {"d": "1"}
    jar.set("p", "3", domain="BÜCHER.test")
    assert next(c for c in jar if c.name == "p").domain == "xn--bcher-kva.test"
    assert "p=3" in sent(session.get(url("www.xn--bcher-kva.test")))
    jar.remove("p", domain="bücher.test")
    assert "p" not in jar
    own = CookieJar()
    own.set("r", "4", domain="bücher.test")
    assert "r=4" in sent(session.get(url("www.BÜCHER.test"), cookies=own))
    jar.clear_domain("www.ＢÜＣＨＥＲ.test")  # full-width letters are the same name
    assert sorted(c.name for c in jar) == ["d"]


def test_concurrent_requests_keep_both_cookies(proxy):
    async def main() -> dict[str, str]:
        async with AsyncSession(proxy=proxy, timeout=10) as s:
            await asyncio.gather(s.get(url("example.test", set="a=1; Path=/", sleep=0.3)),
                                 s.get(url("example.test", set="b=1; Path=/", sleep=0.1)))
            return s.cookies.to_dict(url="http://example.test/")
    assert asyncio.run(main()) == {"a": "1", "b": "1"}


def test_a_cookie_for_an_ipv6_address_is_for_that_address():
    # with or without brackets and a port; before, the domain was cut at the first colon,
    # so "::1" was no domain and the cookie went to every host
    jar = CookieJar()
    jar.set("a", "1", domain="::1")
    jar.set("b", "2", domain="[::1]:8080")
    jar.set("n", "0")
    jar.set("d", "3", domain="Example.TEST.")  # a dot at the end, the root, as without it
    jar.set("e", "4", domain="B\u00dcCHER.test.")
    jar.set("p", "5", domain="example.test:443")
    assert [(c.name, c.domain) for c in jar] == [("a", "::1"), ("b", "::1"), ("n", ""), ("d", "example.test"),
                                                  ("e", "xn--bcher-kva.test"), ("p", "example.test")]
    assert [c.name for c in jar.for_url("http://[::1]:8080/")] == ["a", "b", "n"]
    assert [c.name for c in jar.for_url("http://other.test/")] == ["n"]
    assert [c.name for c in jar.for_url("http://example.test./")] == ["n", "d", "p"]
    jar.clear_domain("[::1]")
    assert [c.name for c in jar] == ["n", "d", "e", "p"]
    jar.clear_domain("::1")  # no cookie without a domain goes with it
    assert [c.name for c in jar] == ["n", "d", "e", "p"]
    jar.remove("e", domain="b\u00fccher.TEST")
    assert [c.name for c in jar] == ["n", "d", "p"]


def test_for_url_matches_python_selection():
    jar = CookieJar()
    jar.set("a", "1", domain="example.test", path="/x", host_only=True)
    jar.set("b", "2", domain="example.test", path="/")
    assert [c.name for c in jar.for_url("http://example.test/x/y")] == ["a", "b"]
    assert [c.name for c in jar.for_url("http://sub.example.test/x")] == ["b"]
    exported = jar.export()
    assert CookieJar(exported).export() == exported
