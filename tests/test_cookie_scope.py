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
from tamamo.cookies import JarCookie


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


def test_a_path_that_does_not_start_with_a_slash(session):
    # path="" is the cookie of "/", so it replaces that one; another path that does not
    # start with "/" matches no request path, as for_url and http.cookiejar read it, and
    # the request does not send it either (before, it was sent as one of "/")
    jar = session.cookies
    jar.set("e", "1", domain="example.test", path="/")
    jar.set("e", "2", domain="example.test", path="")
    jar.set("x", "1", domain="example.test", path="x")
    assert sorted((c.name, c.value, c.path) for c in jar) == [("e", "2", "/"), ("x", "1", "x")]
    assert [c.name for c in jar.for_url("http://example.test/x")] == ["e"]
    assert sent(session.get(url("example.test", "/x"))) == ["e=2"]
    assert (jar.get("e", path=""), jar.get_cookie("e", path="").value) == ("2", "2")
    jar.set("e", "3", path="")  # without a domain: that cookie, in place
    assert [(c.value, c.domain) for c in jar if c.name == "e"] == [("3", "example.test")]
    jar.remove("e", domain="example.test", path="")
    assert [(c.name, c.path) for c in jar] == [("x", "x")]
    # a server's cookie of that name is another one, as in http.cookiejar
    session.get(url("example.test", "/x", set=["x=2; Path=/"]))
    assert sorted((c.value, c.path) for c in jar) == [("1", "x"), ("2", "/")]
    assert sent(session.get(url("example.test", "/x"))) == ["x=2"]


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


def test_a_cookie_domain_in_any_form_of_its_host():
    # an IPv6 address in its short form, its zone unescaped as in a URL; a port before the
    # dot at the end; a domain that names no host is an error, not a cookie for every host
    jar = CookieJar()
    jar.set("a", "1", domain="0:0:0:0:0:0:0:1")
    jar.set("z", "2", domain="[FE80::1%25eth0]:80")
    jar.set("t", "3", domain="example.test.:443")
    assert [(c.name, c.domain) for c in jar] == [("a", "::1"), ("z", "fe80::1%eth0"), ("t", "example.test")]
    assert [c.name for c in jar.for_url("http://[::1]/")] == ["a"]
    assert [c.name for c in jar.for_url("http://[0:0::1]/")] == ["a"]
    assert [c.name for c in jar.for_url("http://[fe80::1%25eth0]/")] == ["z"]
    assert [c.name for c in jar.for_url("http://example.test/")] == ["t"]
    for domain in (".", ":443", "[", "[]:80", ".."):
        with pytest.raises(ValueError, match="the cookie domain"):
            jar.set("s", "x", domain=domain)
        assert jar.to_dict(domain=domain) == {}  # a lookup finds nothing
    assert [c.name for c in jar] == ["a", "z", "t"]


def test_a_cookie_for_an_ipv6_address_in_another_form_is_sent(session):
    # the native jar keeps one form of an address too: a cookie for "::1" goes to
    # [0:0:0:0:0:0:0:1], and one that it sets goes to [::1]
    session.cookies.set("py", "1", domain="::1")
    assert sent(session.get(url("[0:0:0:0:0:0:0:1]", set="go=2; Path=/"))) == ["py=1"]
    assert sorted(sent(session.get(url("[::1]")))) == ["go=2", "py=1"]
    assert [(c.name, c.domain) for c in session.cookies] == [("py", "::1"), ("go", "::1")]


def test_a_requests_cookie_of_localhost_is_for_localhost(session):
    # http.cookiejar keeps the cookie of "localhost" for "localhost.local" (its effective
    # host name) and sends it to both; before, it did not go to localhost. Another
    # "<name>.local" is an mDNS name too: it stays that name (http.cookiejar keeps the
    # cookie of printer.local for printer.local), and a host-only cookie of a name
    # without a dot is not sent to "<name>.local", which another machine can answer for
    import http.cookiejar
    std = http.cookiejar.CookieJar()
    std.set_cookie(http.cookiejar.Cookie(0, "lh", "1", None, False, "localhost.local", False, False, "/", True,
                                         False, None, True, None, None, {}))
    std.set_cookie(http.cookiejar.Cookie(0, "pr", "2", None, False, "printer.local", False, False, "/", True,
                                         False, None, True, None, None, {}))
    jar = CookieJar(std)
    assert [(c.name, c.domain, c.host_only) for c in jar] == [("lh", "localhost", True),
                                                              ("pr", "printer.local", True)]
    assert [c.name for c in jar.for_url("http://localhost/")] == ["lh"]
    assert jar.for_url("http://localhost.local/") == []
    assert [c.name for c in jar.for_url("http://printer.local/")] == ["pr"]
    assert jar.for_url("http://printer/") == []
    session.cookies.update(std)
    assert sent(session.get(url("localhost"))) == ["lh=1"]
    assert sent(session.get(url("printer.local"))) == ["pr=2"]
    assert sent(session.get(url("printer"))) == []
    session.get(url("intranet", set="sid=1; Path=/"))
    assert sent(session.get(url("intranet"))) == ["sid=1"]
    assert sent(session.get(url("intranet.local"))) == []
    session.cookies.set("own", "1", domain="intranet", host_only=True)
    assert sent(session.get(url("intranet.local"))) == []


def test_get_chooses_by_domain_and_path_as_requests_does():
    jar = CookieJar()
    jar.set("t", "parent", domain="example.test")
    jar.set("t", "child", domain="www.example.test")
    jar.set("t", "api", domain="www.example.test", path="/api")
    assert jar.get("t") in ("child", "api")
    assert jar.get("t", domain="example.test") == "parent"
    assert jar.get("t", None, "www.example.test", "/api") == "api"
    assert jar.get("t", domain="www.example.test", path="/") == "child"
    assert jar.get("t", "none", domain="other.test") == "none"
    assert jar.get_cookie("t", domain=".Example.TEST").value == "parent"


@pytest.mark.parametrize("domain", [".", ":443", "[]", "]", "a b", "a/b", "a%41b", "[v1.x]", "a:b:c",
                                    "[::1]junk", "[::1", "example.com:http", "[::1]:x",
                                    # what IDNA maps to a character that no host name has
                                    "a\uff0fb.example", "\u2100.example", "a\uff05b.example", "a\uff20b.example",
                                    # what DNS cannot carry, ASCII or not (no request URL has it)
                                    "a..example", "b\u00fccher..example", "x" * 64 + ".example",
                                    ("a" * 62 + ".") * 4 + "example"])
def test_a_domain_that_names_no_host_is_refused(domain):
    # before, "a b" and "a/b" were kept as names, "[::1]junk" and "[::1" were ::1
    with pytest.raises(ValueError, match="cookie domain"):
        CookieJar().set("a", "1", domain=domain)


def test_a_domain_is_stored_in_one_form():
    forms = {" Example.COM.:443 ": "example.com", "[::1]:8080": "::1", "0:0:0:0:0:0:0:1": "::1",
             "[fe80::1%25eth0]": "fe80::1%eth0", "fe80::1%eth0": "fe80::1%eth0",
             # the zone is escaped in brackets (as in a URL) only: the native jar reports
             # the domain of http://[fe80::1%25251]/ as "fe80::1%251"
             "fe80::1%25eth0": "fe80::1%25eth0", "fe80::1%251": "fe80::1%251", "[fe80::1%25251]": "fe80::1%251",
             "[::FFFF:1.2.3.4]": "::ffff:1.2.3.4", "::ffff:102:304": "::ffff:1.2.3.4", "x_y.example": "x_y.example",
             # the spaces that the native jar trims (Go's TrimSpace), the zone in its case
             # (an interface name), as Go writes it, a trailing dot after an address
             "\xa0example.com\u3000": "example.com", "\x85example.com": "example.com",
             "[::FFFF:1.2.3.4%25ETH0]": "::ffff:1.2.3.4%ETH0", "::1.": "::1", "[::1].": "::1",
             # the dots that IDNA maps to "." are dots at the ends too
             "\u3002example.com": "example.com", "example.com\uff0e": "example.com",
             "b\u00fccher\uff61example": "xn--bcher-kva.example", "x" * 63 + ".example": "x" * 63 + ".example"}
    for domain, stored in forms.items():
        jar = CookieJar()
        jar.set("a", "1", domain=domain)
        assert [c.domain for c in jar] == [stored], domain


def test_update_adds_no_cookie_when_one_names_no_host():
    # every domain is read first: before, the cookies up to the bad one stayed in the jar
    jar = CookieJar()
    jar.set("kept", "0", domain="example.test")
    with pytest.raises(ValueError, match="^the cookie 'b': the cookie domain 'a b'"):
        jar.update([{"name": "a", "value": "1", "domain": "ok.example"}, {"name": "b", "value": "2", "domain": "a b"}])
    assert [c.name for c in jar] == ["kept"]
    with pytest.raises(ValueError):
        jar.update({"x": "1"}, domain="a/b")
    # a JarCookie, another jar and domain= are checked too
    source = CookieJar()
    source.set("free", "1")
    for values, domain in (([JarCookie("j", "1")], "a b"), ([JarCookie("j", "1", domain=" A B ")], ""),
                           (source, "a/b")):
        with pytest.raises(ValueError, match="cookie domain"):
            jar.update(values, domain=domain)
    assert [c.name for c in jar] == ["kept"]
    jar.update([JarCookie("j", "1", domain=" Ex.TEST. ")])
    assert [(c.name, c.domain) for c in jar] == [("kept", "example.test"), ("j", "ex.test")]


def test_a_lookup_by_a_domain_that_names_no_host_finds_nothing():
    # as RequestsCookieJar's lookups: the default, no change, an empty dict (set() raises)
    jar = CookieJar()
    jar.set("a", "1", domain="example.test")
    assert jar.get("a", "default", domain="a b") == "default"
    assert jar.get_cookie("a", domain="a/b") is None
    jar.remove("a", domain="a b")
    jar.clear_domain("[::1]junk")
    assert jar.to_dict(domain="a b") == {}
    # nor one that is not a str (requests compares it with each cookie's)
    assert jar.get("a", "default", domain=b"example.test") == "default"
    jar.remove("a", domain=1)  # type: ignore[arg-type]
    assert jar.to_dict() == {"a": "1"}


def test_a_cookie_of_the_native_jar_with_a_domain_python_refuses_is_left_out():
    # no request URL has such a host (native/route.go asciiURL refuses "a%25b.example"):
    # the response does not fail, and every cookie of the jar can be found, saved and
    # loaded by its domain
    jar = CookieJar()
    jar._applyNative([{"name": "x", "value": "1", "domain": "a%b.example", "path": "/"},
                      {"name": "y", "value": "2", "domain": "Example.TEST", "path": "/", "hostOnly": True}])
    assert [(c.name, c.domain, c.host_only) for c in jar] == [("y", "example.test", True)]
    jar._applyNative([{"name": "y", "domain": "a%b.example", "path": "/", "deleted": True}])
    assert [c.name for c in jar] == ["y"]
    assert [c.name for c in CookieJar(jar.export())] == ["y"]


def test_a_requests_cookie_of_an_ipv6_address_is_for_that_address():
    # http.cookiejar stores the host-only cookie of http://[::1]:8080/ for "[::1].local"
    # (its effective host name); before, reading it raised ValueError
    import http.cookiejar
    std = http.cookiejar.CookieJar()
    std.set_cookie(http.cookiejar.Cookie(0, "v6", "1", None, False, "[::1].local", False, False, "/", True,
                                         False, None, True, None, None, {}))
    jar = CookieJar(std)
    assert [(c.name, c.domain, c.host_only) for c in jar] == [("v6", "::1", True)]
    assert [c.name for c in jar.for_url("http://[::1]:8080/")] == ["v6"]
    # with Domain=[::1].local or Domain=localhost.local (".<name>.local"), which
    # http.cookiejar sends to [::1] and localhost but not to a.localhost: host-only cookies
    # of the address and localhost; before, the first raised ValueError, and the second
    # was a cookie of localhost.local only
    std = http.cookiejar.CookieJar()
    for name, domain in (("d6", ".[::1].local"), ("dl", ".localhost.local")):
        std.set_cookie(http.cookiejar.Cookie(0, name, "1", None, False, domain, True, True, "/", True,
                                             False, None, False, None, None, {}))
    jar = CookieJar(std)
    assert sorted((c.name, c.domain, c.host_only) for c in jar) == [("d6", "::1", True), ("dl", "localhost", True)]
    assert [c.name for c in jar.for_url("http://[::1]:8080/")] == ["d6"]
    assert [c.name for c in jar.for_url("http://localhost:8080/")] == ["dl"]
    assert jar.for_url("http://a.localhost:8080/") == []


def test_a_pickled_jar_of_an_older_version_gets_the_form_of_the_jar():
    # a jar pickled by v0.4.0 could hold domains as the responses gave them: each one in
    # the form of the jar, and a cookie whose domain names no host left out; before,
    # CookieJar(old), update(old) and Session(cookies=old) raised ValueError
    import pickle
    old = CookieJar()
    old._items = [JarCookie("v6", "1", "[", "/"), JarCookie("u", "1", "B\u00dcCHER.example", "/"),
                  JarCookie("a", "1", "0:0:0:0:0:0:0:1", "/", host_only=True),
                  JarCookie("a", "2", "[::1]", "/", host_only=True),
                  JarCookie("p", "1", "a.example", ""), JarCookie("p", "2", "a.example", "/")]
    jar = pickle.loads(pickle.dumps(old))
    assert [(c.name, c.value, c.domain, c.path, c.host_only) for c in jar] == [
        ("u", "1", "xn--bcher-kva.example", "/", False), ("a", "2", "::1", "/", True),
        ("p", "2", "a.example", "/", False)]
    assert [c.name for c in CookieJar(jar)] == ["u", "a", "p"]


def test_update_names_the_cookie_whose_domain_is_not_a_str():
    with pytest.raises(TypeError, match="the cookie 'x': the cookie domain must be a str, not bytes"):
        CookieJar().update([JarCookie("x", "1", b"a.example")])  # type: ignore[arg-type]
    jar = CookieJar()
    jar.update([JarCookie("x", "1", None)], domain="a.example")  # type: ignore[arg-type]
    jar.update([JarCookie("y", "1", None)])  # type: ignore[arg-type]
    assert [(c.name, c.domain) for c in jar] == [("x", "a.example"), ("y", "")]


def test_the_idna_form_is_not_cached_without_the_native_library(monkeypatch):
    import tamamo._proxies as proxies
    from tamamo import cookies
    calls = []

    def missing(host):
        calls.append(host)
        raise RuntimeError("no library")
    monkeypatch.setattr(proxies, "no_proxy_host", missing)
    name = "b\u00fccher-cache.test"
    cookies._idnaName.cache_clear()
    try:
        assert cookies._asciiHost(name) == name
        monkeypatch.setattr(proxies, "no_proxy_host", lambda host: "xn--bcher-cache-xyz.test")
        assert cookies._asciiHost(name) == "xn--bcher-cache-xyz.test"  # the native form once it loads
        assert calls == [name]
    finally:
        cookies._idnaName.cache_clear()  # not the fake form for the tests after this one


def test_for_url_matches_python_selection():
    jar = CookieJar()
    jar.set("a", "1", domain="example.test", path="/x", host_only=True)
    jar.set("b", "2", domain="example.test", path="/")
    assert [c.name for c in jar.for_url("http://example.test/x/y")] == ["a", "b"]
    assert [c.name for c in jar.for_url("http://sub.example.test/x")] == ["b"]
    exported = jar.export()
    assert CookieJar(exported).export() == exported
