"""Proxy settings from the environment and ``no_proxy`` rules.

``environ_proxies`` reads the variables as curl and urllib do: ``http_proxy``,
``https_proxy``, ``all_proxy`` and ``no_proxy``, lowercase names first, then the
uppercase ones; ``HTTP_PROXY`` (uppercase) is skipped when ``REQUEST_METHOD`` is set,
since in a CGI program it can come from a request header (httpoxy).
"""

from __future__ import annotations

import ipaddress
import os
import unicodedata
from typing import Any, Mapping, Sequence
from urllib.parse import unquote, urlsplit

_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def environ_proxies(environ: Mapping[str, str] | None = None) -> dict[str, tuple[str, str]]:
    """``{"http" | "https" | "all" | "no": (value, variable name)}`` from the environment."""
    env = os.environ if environ is None else environ
    found: dict[str, tuple[str, str]] = {}
    for name, value in env.items():
        if value and name.lower().endswith("_proxy"):
            found[name.lower()[:-6]] = (value, name)
    if "REQUEST_METHOD" in env:
        found.pop("http", None)
    for name, value in env.items():
        if name.endswith("_proxy") and name == name.lower():  # lowercase names win
            if value:
                found[name[:-6]] = (value, name)
            else:
                found.pop(name[:-6], None)
    return {key: found[key] for key in ("http", "https", "all", "no") if key in found}


_URL_TRIM = "".join(map(chr, range(0x21)))  # control characters and the space
_DOT_SEGMENTS = {".": ".", "%2e": ".", "..": "..", ".%2e": "..", "%2e.": "..", "%2e%2e": ".."}


def _removeDots(path: str) -> str:
    """path (one that starts with "/") without dot segments, escaped ones ("%2e") too, as
    browsers and okhttp remove them: "." is dropped, ".." drops the segment before it too,
    and either one at the end leaves a "/" ("/a/b/.." is "/a/")."""
    low = path.lower()
    if "/." not in low and "/%2e" not in low: return path
    segments = path[1:].split("/")
    out: list[str] = []
    for i, segment in enumerate(segments):
        dots = _DOT_SEGMENTS.get(segment.lower())
        if dots is None:
            out.append(segment)
            continue
        if dots == ".." and out: out.pop()
        if i == len(segments) - 1: out.append("")
    return "/" + "/".join(out)


def _browserUrl(url: str) -> str:
    """The URL of a request as browsers (the WHATWG URL parser) and okhttp read it, before
    urlsplit reads it here and the native library sends it (RequestReference, which reads
    it the same way): without spaces and control characters at the ends and without
    tabs; in an http, https, ws, or wss URL, a backslash before the query or fragment is
    a slash ("http://h.example\\a" is "http://h.example/a"), and the path has no dot
    segments (WHATWG reads ws and wss so too: a session sends neither, but
    CookieJar.for_url reads them). So the host and path that the proxy rules and the jar see are those the request goes
    to: urlsplit reads "http://a.example\\@b.example/" as b.example, the browsers as
    a.example. A newline or a NUL is refused before (_urlProblem), as before."""
    url = url.strip(_URL_TRIM).replace("\t", "")
    scheme, colon, rest = url.partition(":")
    if colon and scheme.lower() in ("http", "https", "ws", "wss"):
        end = min((i for i in (rest.find("?"), rest.find("#")) if i >= 0), default=len(rest))
        head = rest[:end].replace("\\", "/")
        if head.startswith("//") and (slash := head.find("/", 2)) >= 0:
            head = head[:slash] + _removeDots(head[slash:])
        elif head.startswith("//"): head += "/"  # "http://h?q": the path "/", as browsers and requests write it
        url = scheme + colon + head + rest[end:]
    return url


def _httpUrl(url: str) -> str:
    """url as okhttp's HttpUrl holds it (header_style="okhttp", as native/okhttp.go
    httpUrlRequest reads it): an IPv4-mapped address, such as [::ffff:7f00:1], is its IPv4
    address, 127.0.0.1 (HttpUrl's toCanonicalHost); a zone keeps the address as it is."""
    try: parts = urlsplit(url)
    except ValueError: return url
    netloc = parts.netloc
    at = netloc.rfind("@") + 1
    close = netloc.find("]", at)
    if not netloc.startswith("[", at) or close < 0 or "%" in netloc[at:close]: return url
    try: mapped = ipaddress.IPv6Address(netloc[at + 1:close]).ipv4_mapped
    except ValueError: return url
    start = url.find("//") + 2
    if mapped is None or not url.startswith(netloc, start): return url
    return url[:start] + netloc[:at] + str(mapped) + netloc[close + 1:] + url[start + len(netloc):]


# the dots that IDNA reads as label separators
_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})


def no_proxy_host(host: str) -> str:
    """A host name as ``no_proxy`` compares it: the name the transport connects to, in lower
    case and without trailing dots. An ASCII name is that name; any other is mapped and encoded
    to ASCII by IDNA (UTS #46), so ``BÜCHER.example`` and ``xn--bcher-kva.example`` are one
    name, and ``ｅｘａｍｐｌｅ.com`` is ``example.com``. A name that is not ASCII goes to the
    native library (native/route.go noProxyHost, which also matches the redirect hops), so
    that both sides compare one form, made by the code that connects."""
    if host.isascii():
        return host.lower().rstrip(".")
    from tamamo import _nativeHost  # the package imports this module first
    return _nativeHost(host)


def _host(netloc: str) -> str:
    """The host of a URL's netloc as Go's url.Parse reads it: neither lowered (urlsplit's
    hostname is, with Python's full case mapping) nor percent-encoded."""
    hostinfo = netloc.rpartition("@")[2]
    _, bracket, bracketed = hostinfo.partition("[")
    host = bracketed.partition("]")[0] if bracket else hostinfo.partition(":")[0]
    return unquote(host)


def with_scheme(value: str) -> str:
    """A proxy variable without a scheme names an HTTP proxy, as curl reads it."""
    return value if "://" in value else "http://" + value


class NoProxy:
    """Hosts that bypass the proxy: a comma- or space-separated string or a list.

    ``*`` matches every host; ``example.com`` (also ``.example.com`` and
    ``*.example.com``) the domain and its subdomains, in Unicode or ``xn--`` form; an IP address or a CIDR block
    (``10.0.0.0/8``, ``::1``, ``[fe80::]/10``) addresses inside it; ``:port`` after an
    entry limits it to that port.
    """

    def __init__(self, rules: str | Sequence[str] | None) -> None:
        if rules is None:
            entries: list[str] = []
        elif isinstance(rules, str):
            entries = rules.replace(",", " ").split()
        else:
            entries = []
            for rule in rules:
                if not isinstance(rule, str):
                    raise ValueError(f"no_proxy entries must be strings, got {type(rule).__name__}")
                entries += rule.replace(",", " ").split()
        self.everything = False
        self.rules: list[tuple[str, Any, int | None]] = []  # (kind, ip_network or domain, port)
        for entry in entries:
            if entry == "*":
                self.everything = True
                continue
            self.rules.append(self._parse(entry))

    def __bool__(self) -> bool:
        return self.everything or bool(self.rules)

    def payload(self) -> dict[str, object]:
        """The rules for the native side, which routes redirect hops (native/route.go)."""
        def net(value: Any) -> str:  # without a zone: matches() ignores it, Go cannot parse it
            return f"{str(value.network_address).split('%', 1)[0]}/{value.prefixlen}"
        rules = [{"net": net(value), "port": port or 0} if kind == "net" else {"domain": value, "port": port or 0}
                 for kind, value, port in self.rules]
        return {"everything": self.everything, "rules": rules}

    @staticmethod
    def _parse(entry: str) -> tuple[str, object, int | None]:
        host, port = entry, None
        if host.startswith("["):  # [::1] or [::1]:8080 or [fe80::]/10
            end = host.find("]")
            if end < 0:
                raise ValueError(f"no_proxy entry {entry!r}: missing ]")
            rest = host[end + 1:]
            host = host[1:end] + (rest if rest.startswith("/") else "")
            if rest.startswith(":"):
                port = _port(entry, rest[1:])
        elif host.count(":") == 1:  # host:port (one colon: not an IPv6 address)
            host, _, portText = host.partition(":")
            port = _port(entry, portText)
        try:
            return "net", ipaddress.ip_network(host, strict=False), port
        except ValueError:
            pass
        if not host.isascii():  # full-width digits read as a URL's host is: １２７.0.0.1 is 127.0.0.1
            address, slash, bits = host.partition("/")
            try:
                return "net", ipaddress.ip_network(no_proxy_host(address.translate(_DOTS)) + slash
                                                   + unicodedata.normalize("NFKC", bits), strict=False), port
            except ValueError:
                pass
        if "/" in host:  # no host name has one: a network that does not parse
            raise ValueError(f"no_proxy entry {entry!r}: invalid network; write it as "
                             "address/prefix, such as 10.0.0.0/8")
        domain = no_proxy_host(host.translate(_DOTS).lstrip("*").lstrip("."))
        if not domain:
            raise ValueError(f"no_proxy entry {entry!r}: no host")
        return "domain", domain, port

    def matches(self, url: str) -> bool:
        if self.everything:
            return True
        if not self.rules:
            return False
        try:
            parts = urlsplit(url)
            name = _host(parts.netloc)
            host = no_proxy_host(name)
        except ValueError:  # not a URL: the request itself fails
            return False
        try:
            port = parts.port or _DEFAULT_PORTS.get(parts.scheme.lower())
        except ValueError:
            port = None
        try:  # the zone apart first: it may hold any characters, and the address none of them
            address = ipaddress.ip_address(no_proxy_host(name.split("%", 1)[0]))
        except ValueError:
            address = None
        for kind, value, rulePort in self.rules:
            if rulePort is not None and rulePort != port:
                continue
            if kind == "net":
                if address is not None and address.version == value.version and address in value:
                    return True
            elif address is None and (host == value or host.endswith("." + str(value))):
                return True
        return False


def _port(entry: str, text: str) -> int | None:
    if not text:  # "localhost:" as curl reads it: any port
        return None
    if not text.isdigit() or not 0 < int(text) < 65536:
        raise ValueError(f"no_proxy entry {entry!r}: invalid port")
    return int(text)
