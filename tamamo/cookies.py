from __future__ import annotations

import email.utils
import http.cookiejar
import ipaddress
import json
import os
import tempfile
import threading
from dataclasses import dataclass, replace
from functools import lru_cache
from datetime import datetime
from http.cookiejar import Cookie
from time import time
from typing import Any, Iterator, Mapping
from urllib.parse import unquote, urlsplit

from ._proxies import _browserUrl, _host


# what no host name has: the forbidden domain code points of the WHATWG URL standard
# (C0 controls, space, "#", "%", "/", ":", "<", ">", "?", "@", "[", "\\", "]", "^", "|", DEL)
_NOT_IN_NAME = frozenset(map(chr, range(0x21))) | frozenset('#%/:<>?@[\\]^|\x7f')
# the spaces that Go's strings.TrimSpace removes (unicode.IsSpace), as the native jar trims a domain
_SPACES = "\t\n\v\f\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a" \
          "\u2028\u2029\u202f\u205f\u3000"
# the dots that IDNA (UTS #46) maps to "." ("\u3002example.com" is ".example.com")
_DOTS = str.maketrans("\u3002\uff0e\uff61", "...")


def _normalize_domain(domain: str) -> str:
    """A cookie domain as the jar stores it: without spaces at the ends, a port, and a leading
    or trailing dot; an IPv6 address without brackets (its zone unescaped, as in a URL); a
    name in the form of _asciiHost. A domain that names no host (".", ":443", "[]", "a b",
    "a/b", "[::1]x", "example.com:http", "a／b.example", which IDNA maps to "a/b.example";
    "a..example" or a label longer than 63 bytes, which DNS cannot carry and no request URL
    has, native/route.go dnsLength) is a ValueError: an empty domain is the one of a cookie
    for every host."""
    if not isinstance(domain, str): raise TypeError(f"the cookie domain must be a str, not {type(domain).__name__}")
    name = domain.strip(_SPACES).translate(_DOTS).strip(".")
    port = ""
    if name.startswith("["):  # [::1], [::1]:8080, [fe80::1%25eth0]
        name, close, port = name[1:].partition("]")
        if not close: raise ValueError(f"the cookie domain {domain!r} has no closing bracket")
        if port: port = port[1:] if port[0] == ":" else "x"
        name = _ipv6(name, domain, escaped=True)
    elif name.count(":") == 1: name, port = name.split(":")  # name:port; an IPv6 address has more
    elif ":" in name: name = _ipv6(name.rstrip("."), domain, escaped=False)  # ::1, fe80::1%eth0
    if port and not (port.isascii() and port.isdigit()):
        raise ValueError(f"the cookie domain {domain!r} has a port that is not a number")
    if ":" not in name:
        name = name.strip(".")
        if any(c in _NOT_IN_NAME for c in name): raise ValueError(f"the cookie domain {domain!r} is not a host name")
        if name.isascii(): name = name.lower()
        else:
            try: name = _idnaName(name)
            except RuntimeError: name = name.lower()  # TLSClientError: no native library, the name as it is
            else:  # what IDNA refuses or maps to a character that no host name has ("℀" is "a/c")
                if not name.isascii() or any(c in _NOT_IN_NAME for c in name):
                    raise ValueError(f"the cookie domain {domain!r} is not a host name") from None
        if name and (len(name) > 253 or any(not label or len(label) > 63 for label in name.split("."))):
            raise ValueError(f"the cookie domain {domain!r} is not a host name: a label is empty or "
                             "longer than 63 bytes, or the name longer than 253")
    if domain and not name: raise ValueError(f"the cookie domain {domain!r} names no host")
    return name


def _lookupDomain(domain: Any) -> str | None:
    """The domain of a lookup (get, remove, clear_domain, to_dict) in the form of the jar, or
    None for a domain that names no host (or is not a str), which no cookie has: a lookup
    finds nothing, as RequestsCookieJar.get() does, instead of raising as set() does."""
    if not isinstance(domain, str): return None
    try: return _normalize_domain(domain)
    except ValueError: return None


def _ipv6(address: str, domain: str, escaped: bool) -> str:
    """An IPv6 address (with a zone) in its short form. In brackets (``escaped``), the
    zone is escaped as in a URL ("[fe80::1%25eth0]", RFC 6874); without them it is as it
    is ("fe80::1%eth0"), as the native jar reports the domain of a request to an address
    with a zone, and a zone of "251" stays "251"."""
    head, sep, zone = address.partition("%")
    if escaped and zone.startswith("25") and len(zone) > 2: zone = unquote(zone[2:])
    try: return _ipv6Text(ipaddress.IPv6Address(head + sep + zone))
    except ValueError: raise ValueError(f"the cookie domain {domain!r} is not an IPv6 address") from None


def _ipv6Text(address: ipaddress.IPv6Address) -> str:
    """The short form in lower case, with an IPv4-mapped address in dotted form
    ("::ffff:1.2.3.4"), as Go writes it (native/cookiejar.go) and Python from 3.13; Python
    3.11 and 3.12 write "::ffff:102:304". The zone, an interface name, keeps its case
    ("fe80::1%Eth0"), as in the native jar and in redirects."""
    mapped = address.ipv4_mapped
    if mapped is None: return str(address)
    zone = f"%{address.scope_id}" if address.scope_id else ""
    return f"::ffff:{mapped}{zone}"


def _asciiHost(host: str) -> str:
    """A host name in lower case and in the form that the connection uses: a name that is not
    ASCII mapped and encoded by IDNA (UTS #46) in the native library, which stores the cookies
    of a response for that form (native/cookiejar.go), so "bücher.example" and
    "xn--bcher-kva.example" are one name; an IPv6 address in its short form ("::1", not
    "0:0:0:0:0:0:0:1"). Without the native library, a name that is not ASCII as it is."""
    if ":" in host:
        try: return _ipv6Text(ipaddress.IPv6Address(host))
        except ValueError: pass
    if not host.isascii(): return _idnaHost(host)
    return host.lower()


def _idnaHost(host: str) -> str:
    try: return _idnaName(host)
    except RuntimeError: return host.lower()  # TLSClientError: no native library (not cached)


@lru_cache(maxsize=512)
def _idnaName(host: str) -> str:  # one native call per name, not per cookie
    from ._proxies import no_proxy_host
    return no_proxy_host(host).rstrip(".")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _domain_match(host: str, domain: str) -> bool:
    """RFC 6265 5.1.3 (an IP address only matches itself)."""
    return host == domain or (not _is_ip(host) and host.endswith("." + domain))


def _path_match(request_path: str, cookie_path: str) -> bool:
    """RFC 6265 5.1.4."""
    request_path = request_path or "/"
    if request_path == cookie_path: return True
    if request_path.startswith(cookie_path):
        return cookie_path.endswith("/") or request_path[len(cookie_path)] == "/"
    return False


# sameSite spellings of browser exports (chrome.cookies: no_restriction / lax / strict /
# unspecified) -> the attribute values the native jar reports
_SAME_SITE = {"lax": "Lax", "strict": "Strict", "none": "None", "no_restriction": "None"}


def _flag(value: Any) -> bool:
    if isinstance(value, str): return value.strip().lower() in ("true", "1", "yes")
    return bool(value)


def _expiry(value: Any) -> float | None:
    """Unix time in seconds, or None for a session cookie. Accepts seconds, milliseconds
    (JavaScript ``Date.getTime()``), numeric strings, HTTP / ISO 8601 dates and datetime;
    0 and negative values (Netscape, Playwright ``-1``) mean a session cookie."""
    if value is None or value == "" or isinstance(value, bool): return None
    if isinstance(value, datetime): return value.timestamp()
    if isinstance(value, str):
        text = value.strip()
        try: value = float(text)
        except ValueError:
            try: return email.utils.parsedate_to_datetime(text).timestamp()
            except (TypeError, ValueError, IndexError): pass
            try: return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
            except ValueError: raise ValueError(f"cookie expiry {value!r} is neither a Unix time nor a date") from None
    seconds = float(value)
    if seconds <= 0: return None
    # 1e12 s is the year 33658, 1e12 ms is 2001: larger values can only be milliseconds
    return seconds / 1000 if seconds >= 1e12 else seconds


def _fromMapping(item: Mapping[str, Any], domain: str) -> dict[str, Any]:
    """Keyword arguments of :meth:`CookieJar.set` from one exported cookie, whatever the
    exporter: tamamo / Cookie-Editor / EditThisCookie (``expirationDate``, ``hostOnly``,
    ``session``), Playwright and Puppeteer (``expires``, -1 = session), Selenium (``expiry``),
    snake_case (``http_only``, ``host_only``, ``same_site``). Keys ignore case."""
    keys = {str(k).lower().replace("_", "").replace("-", ""): v for k, v in item.items()}
    name = keys.get("name")
    if not name: raise ValueError(f"cookie without a name: {dict(item)!r}")
    expires = None
    for key in ("expirationdate", "expires", "expiry"):
        if keys.get(key) is not None:
            expires = _expiry(keys[key]); break
    if keys.get("session") is True: expires = None
    hostOnly = keys.get("hostonly")
    if hostOnly is None and keys.get("includesubdomains") is not None: hostOnly = not _flag(keys["includesubdomains"])
    sameSite = keys.get("samesite")
    sameSite = _SAME_SITE.get(str(sameSite).lower()) if sameSite else None
    value = keys.get("value")
    return {"name": str(name), "value": "" if value is None else str(value),
            "domain": str(keys.get("domain") or domain or ""), "path": str(keys.get("path") or "/"),
            "expires": expires, "secure": _flag(keys.get("secure", False)),
            "http_only": _flag(keys.get("httponly", False)), "same_site": sameSite,
            "host_only": _flag(hostOnly or False)}


def _fromStdlib(c: http.cookiejar.Cookie) -> dict[str, Any]:
    """An http.cookiejar.Cookie (requests' RequestsCookieJar, curl_cffi, httpx): a domain
    without the leading dot that was not set by a Domain attribute is host-only.
    http.cookiejar keeps the cookies of a host without a dot for "<host>.local" (its
    effective host name, RFC 2965) and sends them to both names, and so it sends a cookie
    with "Domain=<host>.local" (".<host>.local") to the host too, but not to its
    subdomains. A "localhost.local" cookie is a host-only cookie of "localhost" (RFC 6761:
    localhost is this machine), with the Domain attribute or without, and so is a
    "[<IPv6 address>].local" cookie the address's. Any other "<host>.local" stays as it
    is: it is also an mDNS name, which another machine can answer for. The domain is
    taken as it is: http.cookiejar lowercases the domains of the cookies that it takes
    from responses, the zone of an address too ("fe80::1%eth0" for a response from
    "[fe80::1%25Eth0]"), so such a cookie is for the zone in lower case."""
    httpOnly = any(c.has_nonstandard_attr(k) for k in ("HttpOnly", "httponly"))
    sameSite = next((c.get_nonstandard_attr(k) for k in ("SameSite", "samesite") if c.has_nonstandard_attr(k)), None)
    domain = c.domain or ""
    hostOnly = bool(domain) and not domain.startswith(".") and not c.domain_specified
    base = domain.lower().lstrip(".")
    if base.endswith(".local") and (base == "localhost.local" or base.startswith("[")):
        domain, hostOnly = domain.lstrip(".")[:-6], True
    return {"name": c.name, "value": c.value or "", "domain": domain, "path": c.path or "/",
            "expires": _expiry(c.expires), "secure": bool(c.secure), "http_only": httpOnly,
            "same_site": _SAME_SITE.get(str(sameSite).lower()) if sameSite else None,
            "host_only": hostOnly}


def _stdlibJar(value: Any) -> http.cookiejar.CookieJar | None:
    """The http.cookiejar.CookieJar of a cookie jar from another library: requests'
    RequestsCookieJar is one, httpx.Cookies and curl_cffi's Cookies keep one in ``.jar``.
    They are mappings too, but name -> value would lose the domains."""
    if isinstance(value, http.cookiejar.CookieJar): return value
    inner = getattr(value, "jar", None) if not isinstance(value, CookieJar) else None
    return inner if isinstance(inner, http.cookiejar.CookieJar) else None


def _toStdlib(c: JarCookie) -> http.cookiejar.Cookie:
    """The inverse of _fromStdlib: HttpOnly and SameSite go into the nonstandard attributes,
    a host-only cookie has no Domain attribute (domain_specified=False), and a domain cookie
    has the leading dot that http.cookiejar gives it, so MozillaCookieJar and LWPCookieJar
    save it for the subdomains too."""
    rest: dict[str, str | None] = {}
    if c.http_only: rest["HttpOnly"] = None
    if c.same_site: rest["SameSite"] = c.same_site
    specified = bool(c.domain) and not c.host_only
    domain = "." + c.domain if specified and not c.domain.startswith(".") else c.domain
    return Cookie(version=0, name=c.name, value=c.value, port=None, port_specified=False,
                  domain=domain, domain_specified=specified, domain_initial_dot=False,
                  path=c.path, path_specified=True,
                  secure=c.secure, expires=c.expires, discard=c.expires is None,  # type: ignore[arg-type]  # float seconds
                  comment=None, comment_url=None, rest=rest)  # type: ignore[arg-type]  # HttpOnly has no value


_COOKIE_DEFAULTS: dict[str, Any] = {"domain": "", "path": "/", "expires": None, "secure": False,
                                    "http_only": False, "same_site": None, "host_only": False}

_NETSCAPE_HEADER = ("# Netscape HTTP Cookie File\n"
                    "# https://curl.se/docs/http-cookies.html\n"
                    "# Written by tamamo. Fields: domain, include subdomains, path, secure, expires, name, value\n\n")


def _parseNetscape(text: str) -> list[dict[str, Any]]:
    """cookies.txt of curl, wget, yt-dlp and the "Get cookies.txt" extensions."""
    items: list[dict[str, Any]] = []
    for number, raw in enumerate(text.lstrip("\ufeff").splitlines(), 1):
        line, httpOnly = raw.rstrip("\r\n"), False
        if line.startswith("#HttpOnly_"): line, httpOnly = line[len("#HttpOnly_"):], True
        elif not line.strip() or line.lstrip().startswith("#"): continue
        parts = line.split("\t")
        if len(parts) not in (6, 7): parts = line.split(None, 6)  # space-separated files
        if len(parts) == 6: parts.append("")  # empty value
        if len(parts) != 7:
            raise ValueError(f"line {number}: not a Netscape cookie line (7 tab-separated fields): {raw!r}")
        domain, subdomains, path, secure, expires, name, value = parts
        if expires.strip() and not expires.strip().lstrip("-").isdigit():
            raise ValueError(f"line {number}: expires must be a Unix time, got {expires!r}")
        items.append({"name": name, "value": value, "domain": domain.strip(), "path": path or "/",
                      "expires": _expiry(expires.strip() or None), "secure": _flag(secure),
                      "http_only": httpOnly, "same_site": None, "host_only": not _flag(subdomains)})
    return items


def _formatFor(path: Any, format: str | None) -> str | None:
    if format is not None:
        if format not in ("json", "netscape"): raise ValueError(f"format must be 'json' or 'netscape', got {format!r}")
        return format
    if isinstance(path, (str, os.PathLike)):
        return "netscape" if os.fspath(path).lower().endswith(".txt") else "json"
    return None


@dataclass
class JarCookie:
    name: str
    value: str
    domain: str = ""
    path: str = "/"
    expires: float | None = None
    secure: bool = False
    http_only: bool = False
    same_site: str | None = None
    # host-only (no Domain attribute): sent to exactly ``domain``, not to its subdomains
    host_only: bool = False

    def matches(self, host: str) -> bool:
        if not self.domain: return True  # set without a domain: every host (requests semantics)
        if self.host_only: return host == self.domain
        return _domain_match(host, self.domain)


class CookieJar:
    """Small browser-export-compatible cookie store with (name, domain, path) identity.

    It is the single source of truth for a session: every request sends a snapshot to the
    native layer, which selects cookies per hop with RFC 6265 rules (domain / host-only,
    path, Secure, expiry) and reports back what the server set or deleted. A cookie set
    without a domain (``jar["sid"] = "x"``) is sent to every host, like in requests, unless a
    host- or domain-scoped cookie of the same name applies.
    """
    def __init__(self, initial: Any = None) -> None:
        self._items: list[JarCookie] = []
        # requests running in parallel (threads, AsyncSession workers) update the jar at the
        # same time; without the lock concurrent set() calls would lose each other's cookies
        self._lock = threading.RLock()
        if initial is not None: self.update(initial)

    def __getstate__(self) -> dict[str, Any]:
        with self._lock: return {"_items": [replace(c) for c in self._items]}

    def __setstate__(self, state: dict[str, Any]) -> None:
        # a jar pickled by an older version can hold a domain in another form (a name
        # that is not ASCII, "[::1]" or "0:0:0:0:0:0:0:1") or one that names no host:
        # each in the form of the jar, as update() would store it, and a cookie whose
        # domain names no host, which no request can send, left out
        items: dict[tuple[str, str, str], JarCookie] = {}
        for c in state.get("_items", []):
            domain = _lookupDomain(c.domain or "")
            if domain is None: continue
            c.domain, c.host_only, c.path = domain, bool(c.host_only and domain), c.path or "/"
            items.pop((c.name, domain, c.path), None)
            items[(c.name, domain, c.path)] = c
        self._items = list(items.values())
        self._lock = threading.RLock()

    def set(self, name: str, value: str, *, domain: str = "", path: str = "/", expires: float | None = None, secure: bool = False, http_only: bool = False, same_site: str | None = None, host_only: bool = False) -> None:
        with self._lock: self._set(name, value, domain, path, expires, secure, http_only, same_site, host_only)

    def _set(self, name: str, value: str, domain: str, path: str, expires: float | None, secure: bool,
             http_only: bool, same_site: str | None, host_only: bool, normalized: bool = False) -> None:
        path = path or "/"  # as it is stored: path="" is the cookie of "/"
        if not domain:
            # update the most specific existing same-name cookie in place instead of
            # shadowing it with a domainless duplicate (jar["sid"] = "x" semantics)
            candidates = [c for c in self._items if c.name == name and c.path == path]
            if candidates:
                target = max(candidates, key=lambda c: len(c.domain))
                target.value = str(value)
                if expires is not None: target.expires = expires
                return
        if not normalized: domain = _normalize_domain(domain)
        self._items = [c for c in self._items if not (c.name == name and c.domain == domain and c.path == path)]
        self._items.append(JarCookie(str(name), str(value), domain, path, expires, secure, http_only, same_site, bool(host_only and domain)))

    def update(self, values: Any, *, domain: str = "") -> None:
        """Add cookies with all their attributes. ``values``: a ``dict`` name -> value (each
        cookie gets ``domain``), another :class:`CookieJar`, an ``http.cookiejar.CookieJar``
        (requests, curl_cffi, httpx), or a list of :class:`JarCookie`, ``http.cookiejar.Cookie``
        or dicts in a browser / Playwright / Selenium export format (see :func:`_fromMapping`).
        Every cookie without a domain gets ``domain``. A domain that names no host raises
        ValueError, and then no cookie is added."""
        if isinstance(values, (str, bytes)):
            raise TypeError("CookieJar.update() takes cookies, not text: use load() for a Cookie header "
                            "or load_file() for a cookies.json / cookies.txt file")
        stdlib = _stdlibJar(values)
        if isinstance(values, CookieJar): items = [vars(c).copy() for c in values._copy()]
        elif stdlib is not None: items = [_fromStdlib(c) for c in stdlib]
        elif hasattr(values, "items"):
            items = [{"name": name, "value": value, "domain": domain} for name, value in values.items()]
        else:
            items = []
            for item in values:
                if isinstance(item, JarCookie): items.append(vars(item).copy())
                elif isinstance(item, http.cookiejar.Cookie): items.append(_fromStdlib(item))
                elif isinstance(item, Mapping): items.append(_fromMapping(item, domain))
                else: raise TypeError(f"cannot read a cookie from {type(item).__name__}")
        for item in items:  # every domain first: a domain that names no host adds no cookie
            if item.get("domain") is None or item.get("domain") == "": item["domain"] = domain or ""
            if item["domain"] or not isinstance(item["domain"], str):
                try: item["domain"] = _normalize_domain(item["domain"])
                except (ValueError, TypeError) as exc:
                    raise type(exc)(f"the cookie {item.get('name')!r}: {exc}") from None
        with self._lock:
            for item in items: self._set(**{**_COOKIE_DEFAULTS, **item}, normalized=True)

    def _applyNative(self, delta: list[dict[str, Any]]) -> None:
        """What the server set and deleted during one request, as the native jar reports it.
        Its domains are those of request URLs, which native/route.go asciiURL checks as
        _normalize_domain does; one that Python refuses all the same is left out, so that
        every cookie of the jar can be found, saved and loaded by its domain."""
        with self._lock:
            for item in delta:
                domain, path = _lookupDomain(item.get("domain") or ""), item.get("path") or "/"
                if domain is None: continue
                if item.get("deleted"):
                    self._items = [c for c in self._items if not (c.name == item["name"] and c.domain == domain
                                                                  and c.path == path)]
                    continue
                expires = item.get("expires")
                self._set(item["name"], str(item.get("value", "")), domain, path, float(expires) if expires else None,
                          bool(item.get("secure")), bool(item.get("httpOnly")), item.get("sameSite"),
                          bool(item.get("hostOnly")), normalized=True)

    # -- files ----------------------------------------------------------------
    def save(self, path: Any, *, format: str | None = None) -> None:
        """Write the cookies to a file (or a text file object) with every attribute: domain,
        path, expiry, Secure, HttpOnly, SameSite, host-only. ``format``: ``"json"`` (the
        :meth:`export` list) or ``"netscape"`` (cookies.txt of curl / wget / yt-dlp; it has no
        SameSite and no domainless cookies). By default ``*.txt`` is Netscape, anything else JSON.
        Expired cookies are left out; a path is replaced atomically."""
        kind = _formatFor(path, format) or "json"
        text = self.export(format=kind, expired=False)
        if kind == "json": text = json.dumps(text, ensure_ascii=False, indent=1) + "\n"
        if hasattr(path, "write"):
            path.write(text); return
        target = os.fspath(path)
        fd, temp = tempfile.mkstemp(prefix=".cookies-", dir=os.path.dirname(os.path.abspath(target)))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle: handle.write(text)
            os.replace(temp, target)
        except BaseException:
            try: os.unlink(temp)
            except OSError: pass
            raise

    def load_file(self, path: Any, *, format: str | None = None) -> None:
        """Add the cookies of a file (or a text file object) written by :meth:`save`, a
        browser extension (Cookie-Editor, EditThisCookie, Get cookies.txt), Playwright
        (``storage_state()`` or ``context.cookies()``), Selenium, curl or yt-dlp. The format
        is recognized by the content: JSON (a list, ``{"cookies": [...]}`` or a name -> value
        object) or Netscape cookies.txt."""
        if hasattr(path, "read"): text = path.read()
        else:
            with open(os.fspath(path), encoding="utf-8-sig") as handle: text = handle.read()
        if isinstance(text, bytes): text = text.decode("utf-8-sig")
        if format is None: format = "json" if text.lstrip("\ufeff \t\r\n")[:1] in ("[", "{") else "netscape"
        elif format not in ("json", "netscape"): raise ValueError(f"format must be 'json' or 'netscape', got {format!r}")
        if format == "netscape":
            self.update(_parseNetscape(text)); return
        data = json.loads(text.lstrip("\ufeff"))
        if isinstance(data, dict) and isinstance(data.get("cookies"), list): data = data["cookies"]
        if not isinstance(data, (list, dict)): raise ValueError("a cookie JSON file holds a list of cookies or an object")
        self.update(data)

    @classmethod
    def from_file(cls, path: Any, *, format: str | None = None) -> "CookieJar":
        """A new jar with the cookies of a file (see :meth:`load_file`)."""
        jar = cls()
        jar.load_file(path, format=format)
        return jar

    def load(self, header: str, *, domain: str = "") -> None:
        for pair in header.split(";"):
            name, sep, value = pair.strip().partition("=")
            if sep and name: self.set(name, value, domain=domain)

    def get_cookie(self, name: str, *, domain: str | None = None, path: str | None = None) -> Cookie | None:
        """The cookie ``name`` (of ``domain`` and ``path`` when given); of several, the one
        with the longest domain. A domain that names no host has none; ``path=""`` is "/"."""
        if path == "": path = "/"
        if domain is not None:
            domain = _lookupDomain(domain)
            if domain is None: return None
        with self._lock:
            found = [c for c in self._items if c.name == name and (domain is None or c.domain == domain)
                     and (path is None or c.path == path)]
        if not found: return None
        return _toStdlib(max(found, key=lambda x: len(x.domain)))

    def get(self, name: str, default: Any = None, domain: str | None = None, path: str | None = None) -> Any:
        """The value of the cookie ``name``, as RequestsCookieJar.get takes it (``domain``
        and ``path`` choose among cookies of one name)."""
        item = self.get_cookie(name, domain=domain, path=path)
        return item.value if item else default

    def remove(self, name: str, *, domain: str | None = None, path: str | None = None) -> None:
        if path == "": path = "/"
        if domain is not None:
            domain = _lookupDomain(domain)
            if domain is None: return
        with self._lock: self._items = [c for c in self._items if not (c.name == name and (domain is None or c.domain == domain) and (path is None or c.path == path))]

    def clear_domain(self, domain: str) -> None:
        normalized = _lookupDomain(domain)
        if normalized is None: return
        domain = normalized
        with self._lock: self._items = [c for c in self._items if c.domain != domain]

    def to_dict(self, *, domain: str | None = None, url: str | None = None) -> dict[str, str]:
        """name -> value. ``url=`` applies full RFC 6265 selection (see :meth:`for_url`, the
        first cookie per name wins); ``domain=`` filters by host only (host-only cookies match
        exactly that host)."""
        if url is not None:
            selected: dict[str, str] = {}
            for c in self.for_url(url): selected.setdefault(c.name, c.value)
            return selected
        host = _lookupDomain(domain) if domain else ""
        if host is None: return {}
        chosen: dict[str, JarCookie] = {}
        for c in self._copy():
            if host and not c.matches(host): continue
            if c.expires is not None and c.expires < time(): continue
            if c.name not in chosen or len(c.domain) > len(chosen[c.name].domain): chosen[c.name] = c
        return {name: item.value for name, item in chosen.items()}

    def for_url(self, url: str) -> list[JarCookie]:
        """Cookies a request to ``url`` sends, in RFC 6265 order (longer path first, then older):
        domain / host-only match, path match, Secure only over https, not expired. The URL
        is read as the request reads it (backslashes, tabs, dot segments), in the browser
        form: the okhttp style holds an IPv4-mapped address as its IPv4 address."""
        if not isinstance(url, str): raise TypeError(f"url must be a str, not {type(url).__name__}")
        parts = urlsplit(_browserUrl(url))
        host = parts.hostname or ""
        if not host.isascii() or "%" in host or ":" in host: host = _asciiHost(_host(parts.netloc))  # as the request goes
        host = host.rstrip(".")
        path = parts.path or "/"
        secure = parts.scheme.lower() in ("https", "wss")
        now = time()
        chosen: list[tuple[int, JarCookie]] = []
        for index, c in enumerate(self._copy()):
            if c.expires is not None and c.expires <= now: continue
            if c.secure and not secure: continue
            if not c.matches(host) or not _path_match(path, c.path or "/"): continue
            chosen.append((index, c))
        scoped = {c.name for _, c in chosen if c.domain}
        chosen = [(i, c) for i, c in chosen if c.domain or c.name not in scoped]
        chosen.sort(key=lambda item: (-len(item[1].path or "/"), item[0]))
        return [c for _, c in chosen]

    def _snapshot(self) -> list[dict[str, Any]]:
        """Wire form for the native per-request jar (expired cookies left out)."""
        now = time()
        return [{"name": c.name, "value": c.value, "domain": c.domain, "path": c.path or "/",
                 "expires": c.expires or 0, "secure": c.secure, "httpOnly": c.http_only,
                 "hostOnly": c.host_only, "sameSite": c.same_site or ""}
                for c in self._copy() if c.name and not (c.expires is not None and c.expires <= now)]

    def export(self, *, format: str = "json", expired: bool = True) -> Any:
        """Every cookie with its attributes. ``format="json"``: a list of dicts in the browser
        extension format (``name``, ``value``, ``domain``, ``path``, ``expirationDate``,
        ``secure``, ``httpOnly``, ``sameSite``, ``hostOnly``), which :class:`CookieJar` and
        :meth:`update` read back as is. ``format="netscape"``: cookies.txt text (cookies
        without a domain, or with a tab or line break, cannot be written and are left out).
        ``expired=False`` leaves out expired cookies."""
        if format not in ("json", "netscape"): raise ValueError(f"format must be 'json' or 'netscape', got {format!r}")
        now = time()
        cookies = [c for c in self._copy() if expired or c.expires is None or c.expires > now]
        if format == "json":
            return [{"name": c.name, "value": c.value, "domain": c.domain, "path": c.path, "expirationDate": c.expires, "secure": c.secure, "httpOnly": c.http_only, "sameSite": c.same_site, "hostOnly": c.host_only} for c in cookies]
        lines = []
        for c in cookies:
            if not c.domain or not c.name or any(ch in c.name + c.value + c.path for ch in "\t\r\n"): continue
            # curl writes domain cookies with a leading dot, host-only ones without
            domain = c.domain if c.host_only or _is_ip(c.domain) else "." + c.domain
            expires = str(int(c.expires)) if c.expires else "0"
            lines.append("\t".join([("#HttpOnly_" if c.http_only else "") + domain, "FALSE" if c.host_only else "TRUE",
                                    c.path or "/", "TRUE" if c.secure else "FALSE", expires, c.name, c.value]))
        return _NETSCAPE_HEADER + "".join(line + "\n" for line in lines)

    def __getitem__(self, name: str) -> str:
        value = self.get(name)
        if value is None: raise KeyError(name)
        return value
    def __setitem__(self, name: str, value: str) -> None: self.set(name, value)
    def __contains__(self, name: object) -> bool: return isinstance(name, str) and self.get(name) is not None
    def __iter__(self) -> Iterator[JarCookie]: return iter(self._copy())
    def __len__(self) -> int: return len(self._items)

    def _copy(self) -> list[JarCookie]:
        with self._lock: return list(self._items)
