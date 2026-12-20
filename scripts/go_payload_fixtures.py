"""Generate tests/fixtures/go_payloads.json.gz: the engine payloads of the Python package
for a set of requests, which the Go package (payload_test.go) must build the same.

Each case has a session spec, a request spec and what Python sent for them: the JSON
payload of the native call (as tamamo._callArgs encodes it, the body taken out) and the
body, or the error the session or the request raised. The cases cover every profile on
every client OS it supports with a GET and a POST, and per profile (on its default OS)
redirects off, a jar cookie, a Cookie header, request and session header orders, an
HTTP and a SOCKS proxy (with HTTP/3: redirect routes), every header style, the HTTP
versions, keep_alpn, a removed and an added
header, a Host override and a timeout; a few custom (JA3) sessions; and trust_env=True
sessions over a fixed fake environment (the proxy variables, NO_PROXY, no_proxy=).

Nothing is sent: tamamo._call is replaced by one that records the payload and stops
the request.

    python scripts/go_payload_fixtures.py           # write the fixture
    python scripts/go_payload_fixtures.py --check   # exit 1 if the fixture is not current

tests/test_go_package.py runs the check.
"""

import argparse
import gzip
import json
import sys
import warnings
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

OUTPUT = ROOT / "tests" / "fixtures" / "go_payloads.json.gz"

URL = "https://example.com/path/page?q=1&r=two"
FORM = "a=1&b=two"
CHROME_JA3 = ("771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,"
              "0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513-21,29-23-24,0")


class _Captured(BaseException):
    """Stops a request at its native call (a BaseException, so that no handler of the
    package takes it for an engine error)."""
    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__()
        self.payload = payload


def _specs() -> list[dict[str, Any]]:
    from tamamo import profiles as p
    cases: list[dict[str, Any]] = []

    def add(name: str, session: dict[str, Any], request: dict[str, Any] | None = None) -> None:
        req = {"method": "GET", "url": URL, "headers": [], "body": None, "order": None, "follow": True,
               "host": None}
        req.update(request or {})
        cases.append({"name": name, "session": session, "request": req})

    post = {"method": "POST", "body": FORM, "headers": [["Content-Type", "application/x-www-form-urlencoded"]]}
    for ident in p.ALL_IDENTIFIERS:
        oses = []
        for os_name in p.ALL_CLIENT_OS:
            try: p.validate_os(os_name, ident)
            except ValueError: continue
            oses.append(os_name)
        for os_name in oses:
            add(f"{ident}/{os_name}/GET", {"profile": ident, "os": os_name})
            add(f"{ident}/{os_name}/POST", {"profile": ident, "os": os_name}, post)
        base = {"profile": ident}
        add(f"{ident}/default/GET", base)
        add(f"{ident}/POST-octet", base, {"method": "POST", "body": "raw bytes"})
        add(f"{ident}/PUT", base, {"method": "PUT", "body": "{}", "headers": [["Content-Type", "application/json"]]})
        add(f"{ident}/HEAD", base, {"method": "HEAD"})
        add(f"{ident}/no-redirects", {**base, "transport": True})
        add(f"{ident}/no-redirects/POST", {**base, "transport": True}, post)
        add(f"{ident}/jar", {**base, "jar": [{"name": "sid", "value": "abc", "domain": "example.com"}]})
        add(f"{ident}/jar/POST", {**base, "jar": [{"name": "sid", "value": "abc", "domain": "example.com"}]}, post)
        add(f"{ident}/cookie-header", base, {"headers": [["Cookie", "a=1; b=2"]]})
        add(f"{ident}/request-order", base,
            {"order": ["user-agent", "accept", "accept-language", "accept-encoding", "x-extra"],
             "headers": [["X-Extra", "1"]]})
        add(f"{ident}/session-order", {**base, "headerOrder": ["accept-encoding", "accept", "user-agent"]})
        add(f"{ident}/proxy-http", {**base, "proxy": "http://user:pass@127.0.0.1:3128"})
        add(f"{ident}/proxy-http/POST", {**base, "proxy": "http://user:pass@127.0.0.1:3128"}, post)
        add(f"{ident}/proxy-socks", {**base, "proxy": "socks5://127.0.0.1:1080"})
        add(f"{ident}/proxy-http/http-3", {**base, "proxy": "http://127.0.0.1:3128", "httpVersion": "3"},
            {"url": "http://example.com/plain"})
        add(f"{ident}/proxy-http/http-3/https", {**base, "proxy": "http://127.0.0.1:3128", "httpVersion": "3"})
        add(f"{ident}/proxy-http/udp-proxy", {**base, "proxy": "http://127.0.0.1:3128", "httpVersion": "3",
                                              "udpProxy": "socks5://127.0.0.1:1080"})
        add(f"{ident}/keep-alpn", {**base, "httpVersion": "1.1", "keepAlpn": True})
        add(f"{ident}/proxy-http/no-redirects", {**base, "proxy": "http://127.0.0.1:3128", "transport": True})
        for style in p.ALL_HEADER_STYLES:
            add(f"{ident}/style-{style}", {**base, "headerStyle": style})
            add(f"{ident}/style-{style}/POST", {**base, "headerStyle": style}, post)
        for version in ("1.1", "2", "3"):
            add(f"{ident}/http-{version}", {**base, "httpVersion": version})
        add(f"{ident}/force-http1", {**base, "forceHttp1": True})
        add(f"{ident}/disable-http3", {**base, "disableHttp3": True})
        add(f"{ident}/http-plain", base, {"url": "http://example.com/plain"})
        add(f"{ident}/removed-header", base, {"headers": [["Accept-Language", None]]})
        add(f"{ident}/added-headers", base, {"headers": [["Referer", "https://example.org/"],
                                                         ["User-Agent", "custom/1.0"], ["X-Custom", "v"]]})
        # added headers in the order they were set (a dict); Go: ContextWithExtraHeaderOrder
        add(f"{ident}/added-headers-order", base, {"headers": [["X-Zeta", "z"], ["Referer", "https://example.org/"],
                                                               ["Accept", "*/*"], ["X-Alpha", "a"]]})
        add(f"{ident}/session-headers", {**base, "headers": [["Accept", "*/*"], ["X-Session", "s"]]})
        add(f"{ident}/host-override", base, {"host": "other.example"})
        add(f"{ident}/timeout", {**base, "timeout": 7.5})
    add("custom/ja3", {"ja3": CHROME_JA3})
    add("custom/ja3/POST", {"ja3": CHROME_JA3}, post)
    add("custom/ja3/proxy", {"ja3": CHROME_JA3, "proxy": "http://127.0.0.1:3128"})
    add("custom/ja3/http-1.1", {"ja3": CHROME_JA3, "httpVersion": "1.1"})
    add("custom/ja3/style-okhttp", {"ja3": CHROME_JA3, "headerStyle": "okhttp"})
    add("custom/ja3/bad", {"ja3": "771,4865"})
    add("error/unknown-profile", {"profile": "chrome_9999"})
    add("error/unknown-os", {"profile": "chrome_160", "os": "plan9"})
    add("error/unknown-style", {"profile": "chrome_160", "headerStyle": "curl"})
    add("error/http3-no-http3", {"profile": "chrome_160", "httpVersion": "3", "disableHttp3": True})
    add("error/proxy-no-scheme", {"profile": "chrome_160", "proxy": "127.0.0.1:8080"})
    add("error/ftp-url", {"profile": "chrome_160"}, {"url": "ftp://example.com/"})
    _envSpecs(add)
    return cases


HTTP_PROXY = "http://127.0.0.1:3128"
SOCKS_PROXY = "socks5://127.0.0.1:1080"


def _envSpecs(add: Any) -> None:
    """trust_env=True over a fixed environment ("env": the variables, in order; both
    sides read them as environ_proxies does)."""
    def env(name: str, pairs: list[list[str]], request: dict[str, Any] | None = None, **session: Any) -> None:
        add(f"env/{name}", {"profile": "chrome_160", "env": pairs, **session}, request)

    plain = {"url": "http://example.com/plain"}
    https = [["HTTPS_PROXY", HTTP_PROXY]]
    env("http-only/https-url", [["HTTP_PROXY", HTTP_PROXY]])
    env("http-only/http-url", [["HTTP_PROXY", HTTP_PROXY]], plain)
    env("https-only/http-url", https, plain)
    env("https-only", https)
    env("https-only/POST", https, {"method": "POST", "body": FORM,
                                   "headers": [["Content-Type", "application/x-www-form-urlencoded"]]})
    env("https-only/no-redirects", https, transport=True)
    env("both", [["HTTP_PROXY", HTTP_PROXY], ["HTTPS_PROXY", "http://127.0.0.1:3129"]])
    env("all-socks", [["ALL_PROXY", SOCKS_PROXY]])
    env("all-and-http/https-url", [["HTTP_PROXY", HTTP_PROXY], ["ALL_PROXY", SOCKS_PROXY]])
    env("no-scheme", [["https_proxy", "127.0.0.1:3128"]])
    env("userinfo", [["HTTPS_PROXY", "http://user:pa%20ss@127.0.0.1:3128"]])
    env("https-proxy-scheme", [["HTTPS_PROXY", "https://proxy.example:8443"]])
    env("lowercase-wins", [["HTTPS_PROXY", "http://a.invalid:1"], ["https_proxy", "http://b.invalid:2"]])
    env("lowercase-first", [["https_proxy", "http://b.invalid:2"], ["HTTPS_PROXY", "http://a.invalid:1"]])
    env("empty-lowercase-removes", [["HTTPS_PROXY", "http://a.invalid:1"], ["https_proxy", ""]])
    env("mixed-case-name", [["Https_Proxy", HTTP_PROXY]])
    env("httpoxy", [["REQUEST_METHOD", "GET"], ["HTTP_PROXY", HTTP_PROXY]], plain)
    env("httpoxy-lowercase", [["REQUEST_METHOD", "GET"], ["http_proxy", HTTP_PROXY]], plain)
    env("other-variables", [["PATH", "/usr/bin"], ["FTP_PROXY", HTTP_PROXY], ["no_proxy_x", "1"]])
    env("trust-env-false", https, trustEnv=False)
    env("proxy-given", https + [["NO_PROXY", "example.com"]], proxy=SOCKS_PROXY)
    env("direct", https, direct=True)
    for rules, url in (("example.com", URL), ("other.example,.internal", URL), ("*", URL),
                       ("example.com:8443", "https://example.com:8443/x"), ("example.com:8443", URL),
                       ("example.com:", URL), (".EXAMPLE.COM.", "https://Example.com./"),
                       ("*.example.com", "https://www.example.com/"), ("www.example.com", URL),
                       ("notexample.com", "https://www.notexample.com/"), ("ample.com", URL),
                       ("127.0.0.0/8 [::1]", "https://127.0.0.1:8443/"), ("127.0.0.0/8 [::1]", "http://[::1]/"),
                       ("10.0.0.0/255.0.0.0", "https://10.1.2.3/"), ("10.0.0.0/0.255.255.255", "https://10.1.2.3/"),
                       ("10.0.0.0/08", "https://10.9.9.9/"), ("::1", "https://[::1]:8443/"),
                       ("[fe80::]/10", "https://[fe80::1%25eth0]/"), ("10.0.0.1", "https://[::ffff:10.0.0.1]/"),
                       ("127.0.0.1", "https://localhost/"), ("bücher.example", "https://xn--bcher-kva.example/"),
                       ("xn--bcher-kva.example", "https://BÜCHER.example/"),
                       ("１２７.0.0.1", "https://127.0.0.1/"), ("a.example\u3000example.com", URL),
                       ("a.example\x1fexample.com", URL), ("[::1]:8443", "https://[::1]:8443/"),
                       ("example.com:443", URL), ("example.com:80", "http://example.com/")):
        name = f"no-proxy/{rules}->{url}"
        env(name, https + [["HTTP_PROXY", HTTP_PROXY], ["NO_PROXY", rules]], {"url": url})
    env("no-proxy/without-proxy", [["NO_PROXY", "example.com"]])
    env("no-proxy/lowercase", https + [["NO_PROXY", "other.example"], ["no_proxy", "example.com"]])
    env("no-proxy-option", https, noProxy="example.com")
    env("no-proxy-option/list", https, noProxy=["a.example, example.com", "b.example"])
    env("no-proxy-option/empty", https + [["NO_PROXY", "example.com"]], noProxy=[])
    env("no-proxy-option/star", https, noProxy="*")
    env("session-proxy/no-proxy", [], proxy=HTTP_PROXY, noProxy="example.com")
    env("session-proxy/no-proxy-other", [], proxy=HTTP_PROXY, noProxy="other.example")
    env("session-proxy/no-proxy-star", [], proxy=HTTP_PROXY, noProxy="*")
    env("http3/https-proxy", https, httpVersion="3")
    env("http3/all-socks", [["ALL_PROXY", SOCKS_PROXY]], httpVersion="3")
    env("http3/http-proxy-only", [["HTTP_PROXY", HTTP_PROXY]], httpVersion="3")
    env("http3/all-http", [["ALL_PROXY", HTTP_PROXY]], httpVersion="3")
    env("http3/no-proxy-host", https + [["NO_PROXY", "example.com"]], httpVersion="3")
    env("http3/udp-proxy", https, httpVersion="3", udpProxy=SOCKS_PROXY)
    env("okhttp/mapped-address", https + [["NO_PROXY", "127.0.0.1"]], {"url": "https://[::ffff:127.0.0.1]/"},
        headerStyle="okhttp")
    env("okhttp/mapped-address-browser", https + [["NO_PROXY", "127.0.0.1"]],
        {"url": "https://[::ffff:127.0.0.1]/"})
    for bad in ("[::1", "10.0.0.0/33", "a/b", "example.com:99999", "example.com:x", "*:", "."):
        env(f"bad-no-proxy/{bad}", https + [["NO_PROXY", bad]])
        env(f"bad-no-proxy-option/{bad}", [], noProxy=bad)
    env("bad-proxy/scheme", [["HTTPS_PROXY", "ftp://127.0.0.1:21"]])
    env("bad-proxy/port", [["HTTP_PROXY", "http://127.0.0.1:99999"]])
    env("bad-proxy/ignored-by-trust-env", [["HTTPS_PROXY", "ftp://127.0.0.1:21"]], trustEnv=False)
    env("bad-no-proxy/without-proxy", [["NO_PROXY", "[::1"]])


def _withoutIds(value: Any) -> Any:
    """The payload with its ids (requestId, sessionId: random per run) blanked, so that
    the fixture is the same on every run. The Go test ignores them."""
    if isinstance(value, dict):
        return {k: "" if k.endswith("Id") and isinstance(v, str) else _withoutIds(v) for k, v in value.items()}
    if isinstance(value, list): return [_withoutIds(v) for v in value]
    return value


def _capture(case: dict[str, Any]) -> dict[str, Any]:
    import tamamo
    spec, req = case["session"], case["request"]
    kwargs: dict[str, Any] = {"trust_env": spec.get("trustEnv", "env" in spec)}
    if spec.get("direct"): kwargs["proxy"] = ""
    if "noProxy" in spec: kwargs["no_proxy"] = spec["noProxy"]
    for key, arg in (("profile", "client_identifier"), ("os", "client_os"), ("headerStyle", "header_style"),
                     ("proxy", "proxy"), ("headerOrder", "header_order"), ("httpVersion", "http_version"),
                     ("forceHttp1", "force_http1"), ("disableHttp3", "disable_http3"), ("timeout", "timeout"),
                     ("ja3", "ja3_string"), ("udpProxy", "udp_proxy"), ("keepAlpn", "keep_alpn")):
        if key in spec: kwargs[arg] = spec[key]
    if "headers" in spec: kwargs["headers"] = dict(spec["headers"])
    out: dict[str, Any] = {}
    original = tamamo.environ_proxies
    pairs = dict(spec.get("env", []))  # in order: a later name replaces an earlier one
    tamamo.environ_proxies = lambda environ=None: original(pairs)
    try:
        session = tamamo.Session(**kwargs)
    except (ValueError, TypeError, tamamo.TLSClientError) as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    finally:
        tamamo.environ_proxies = original
    try:
        for cookie in spec.get("jar", ()):
            session.cookies.set(cookie["name"], cookie["value"], domain=cookie["domain"])
        options: dict[str, Any] = {"headers": dict(req["headers"]), "allow_redirects": not spec.get("transport"),
                                   "stream": True}  # the Go package always streams the response body
        if req["body"] is not None: options["data"] = req["body"].encode()
        if req["order"] is not None: options["header_order"] = req["order"]
        if req["host"] is not None: options["host_override"] = req["host"]
        try:
            session.request(req["method"], req["url"], **options)
        except _Captured as captured:
            data, raw, _ = tamamo._callArgs(captured.payload)
            out = {"payload": _withoutIds(json.loads(data)), "body": raw.decode() if raw is not None else None}
        except (ValueError, TypeError, tamamo.TLSClientError) as exc:
            out = {"error": f"{type(exc).__name__}: {exc}"}
        else:
            raise RuntimeError(f"{case['name']}: the request was not captured")
    finally:
        session.close()
    return out


def generate() -> bytes:
    import tamamo

    def call(payload: dict[str, Any]) -> dict[str, Any]:
        raise _Captured(payload)

    original = tamamo._call
    tamamo._call = call
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # no captured HTTP/3 fingerprint, ...
            cases = [{**case, **_capture(case)} for case in _specs()]
    finally:
        tamamo._call = original
    text = json.dumps({"generator": "scripts/go_payload_fixtures.py", "cases": cases}, indent=1,
                      ensure_ascii=False) + "\n"
    # mtime=0: the same cases give the same bytes
    return gzip.compress(text.encode(), compresslevel=9, mtime=0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="exit 1 if the fixture is not current")
    args = parser.parse_args()
    data = generate()
    if args.check:
        current = OUTPUT.read_bytes() if OUTPUT.exists() else b""
        if current != data:
            # compare the JSON, not the gzip stream (another zlib may compress differently)
            if not current or json.loads(gzip.decompress(current)) != json.loads(gzip.decompress(data)):
                print(f"{OUTPUT.relative_to(ROOT)} is not current: run python scripts/go_payload_fixtures.py",
                      file=sys.stderr)
                return 1
        return 0
    OUTPUT.write_bytes(data)
    print(f"wrote {OUTPUT.relative_to(ROOT)} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
