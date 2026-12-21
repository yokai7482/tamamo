"""tamamo — requests-style sync/async HTTP client with browser and app fingerprints.

Every request goes through the native library (native/, Go, loaded with ctypes): it
builds the profile's TLS ClientHello with uTLS, speaks HTTP/1.1, HTTP/2 and HTTP/3
(QUIC) the way the profile's client does, and follows redirects. Its network stack is
bogdanfinn/tls-client with patched upstream modules (native/third_party).
``session.cookies`` is the single source of truth: each call sends a snapshot, the native
per-request jar selects cookies per redirect hop (RFC 6265) and only the changes
(``jarDelta``) come back.

Documentation: https://github.com/yokai7482/tamamo/tree/main/docs
"""
from __future__ import annotations

import asyncio
import base64
import contextvars
import ctypes
import functools
import hashlib
import difflib
import http.cookiejar
import inspect
import ipaddress
import json
import mimetypes
import os
import platform
import random
import re
import sys
import threading
import time
import types
import uuid
import warnings
import weakref
import concurrent.futures
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import (TYPE_CHECKING, Any, AsyncIterator, Collection, Generator, Iterable, Iterator, Literal, Mapping,
                    Protocol, Sequence, TypeAlias, TypedDict, Unpack)
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

from ._headers import Headers
from ._proxies import NoProxy, _browserUrl, _httpUrl, environ_proxies, with_scheme
from .cookies import CookieJar, JarCookie, _stdlibJar
from .multipart import FieldError, choose_boundary, encode_multipart
from .profiles import (ALL_CLIENT_OS, ALL_HEADER_STYLES, ALL_IDENTIFIERS, APPLE_H2_PRIORITY, FIREFOX_H2_EXTRA, HTTP3_FINGERPRINTS, NO_HTTP2, NO_HTTP3,
                       ClientIdentifier, ClientOs, HeaderStyle, Profiles, chromium_major, default_headers, find,
                       dalvik_user_agent, h1_header_slots, header_slots, resolve_header_style, resumes_by_default, validate, validate_os,
                       orders_by_header_set, webkit_priority,
                       _native_identifier)

__all__ = ["Session", "AsyncSession", "Response", "CookieJar", "Headers", "Profiles",
           "ALL_IDENTIFIERS", "ALL_CLIENT_OS", "ALL_HEADER_STYLES", "ClientIdentifier", "ClientOs", "HeaderStyle",
           "find", "default_headers", "TLSClientError", "RequestError",
           "SessionConfigurationError", "close_runtime", "encode_multipart", "choose_boundary",
           "TimeoutConfig", "Retry", "InvalidRequestError", "RequestCancelled", "ConnectError", "ProxyError", "TLSError",
           "ConnectionClosed", "Timeout", "ConnectTimeout", "ReadTimeout", "WriteTimeout", "ResponseTooLarge",
           "StreamClosed", "HTTPStatusError", "ProtocolError", "TooManyRedirects", "fingerprint_diff", "describe",
           "tcp_fingerprint", "parse_syn", "SessionOptions", "RequestOptions", "__version__"]

__version__ = "0.6.1"


class TLSClientError(RuntimeError): pass


class RequestError(TLSClientError):
    """A request failed. ``kind`` names the failure class and ``stage`` where it happened
    (connect / write / read / body / request); the subclasses below map one-to-one onto kinds.

    Attributes: ``kind``, ``stage``, ``method``, ``url`` (credentials removed), ``elapsed``,
    ``request_id``, ``retryable``, ``detail`` (native message, redacted) and ``response``
    (only for :class:`HTTPStatusError`).
    """
    def __init__(self, message: str = "", *, kind: str = "request", stage: str | None = None,
                 method: str | None = None, url: str | None = None, elapsed: float | None = None,
                 request_id: str | None = None, retryable: bool = False, detail: str | None = None,
                 response: "Response | None" = None) -> None:
        super().__init__(message)
        self.kind, self.stage, self.method, self.url = kind, stage, method, url
        self.elapsed, self.request_id, self.retryable = elapsed, request_id, retryable
        self.detail = message if detail is None else detail
        self.response = response
        self.attempts = 1  # how many times the request was sent (Retry)
        # whether the request may have reached a server (None: judge by the stage)
        self._sent: bool | None = None


class SessionConfigurationError(TLSClientError, ValueError):
    """An invalid or conflicting option, raised by the constructor, or before a request
    its options cannot carry is sent (for a redirect, before that hop was sent:
    "redirect to URL: ...")."""
class InvalidRequestError(RequestError, ValueError):
    """The request or its transport configuration was rejected before it was sent (for a
    redirect, before that hop was sent: "redirect to URL: ...")."""
class RequestCancelled(RequestError):
    """The native request was cancelled (task cancellation, session close)."""
class ConnectError(RequestError, ConnectionError):
    """DNS resolution, TCP connect, proxy negotiation or the TLS handshake failed. A TLSError or
    ProxyError of TLS after the handshake (TLS 1.3 refuses a client certificate so, a TLS 1.2
    renegotiation fails) has ``stage`` ``write``, ``read`` or ``body``, and the request may
    have gone out; so has a ProtocolError of a server that asks for HTTP/1.1 (one of the
    ``connect`` stage may have gone out, but the server did not process it)."""
class ProxyError(ConnectError):
    """The proxy leg failed: connecting to the proxy, the https:// proxy's certificate or its
    refusal of ``proxy_cert``, a TLS failure with an https:// proxy after the handshake that
    another attempt would meet again (a declined or failed renegotiation, also while a body is
    read), CONNECT / SOCKS negotiation, proxy auth."""
class TLSError(ConnectError):
    """TLS handshake with the server or verification of its certificate failed, or the server
    refused the client certificate (``cert``), also after the handshake (TLS 1.3), or TLS failed
    after the handshake so that another attempt would fail alike (a declined renegotiation)."""
class ProtocolError(ConnectError):
    """The server negotiated an HTTP version the session does not allow (``http_version='2'``
    got HTTP/1.1 or does not speak h2c on http://; ``keep_alpn=True`` got h2). The connection
    is closed before the request is written. Also a request that the server refused over
    HTTP/2 or HTTP/3 with HTTP_1_1_REQUIRED or H3_VERSION_FALLBACK: the message says
    ``http_version='1.1'``; its stage is ``connect`` when the server did not process the
    request."""
class ConnectionClosed(RequestError, ConnectionError):
    """The connection was closed or reset after it had been established, or its TLS broke after
    the handshake (a damaged record, the server's internal_error alert, which usually means a
    loaded server)."""
class Timeout(RequestError, TimeoutError):
    """Base class of every timeout; raised itself when the total deadline expires."""
class ConnectTimeout(Timeout, ConnectError):
    """DNS + proxy + TCP + TLS of one hop took longer than ``TimeoutConfig.connect``."""
class ReadTimeout(Timeout):
    """No response headers, or no body bytes, within ``TimeoutConfig.read``."""
class WriteTimeout(Timeout):
    """Sending the request took longer than ``TimeoutConfig.write``."""
class ResponseTooLarge(RequestError):
    """The response body exceeded ``max_content_size``."""
class StreamClosed(RequestError):
    """The streamed response body was already closed."""
class HTTPStatusError(RequestError):
    """Raised by :meth:`Response.raise_for_status`; the response is in ``.response``."""
class TooManyRedirects(RequestError):
    """The request was redirected more than 20 times (the Fetch standard's limit)."""


_ERROR_KINDS: dict[str, type[RequestError]] = {
    "timeout": Timeout, "connect_timeout": ConnectTimeout, "read_timeout": ReadTimeout,
    "write_timeout": WriteTimeout, "connect": ConnectError, "dns": ConnectError, "proxy": ProxyError,
    "tls": TLSError, "connection_closed": ConnectionClosed, "cancelled": RequestCancelled,
    "body_too_large": ResponseTooLarge, "invalid_request": InvalidRequestError,
    "configuration": InvalidRequestError, "stream_closed": StreamClosed, "protocol": ProtocolError,
    "too_many_redirects": TooManyRedirects}
_RETRYABLE = frozenset({"timeout", "connect_timeout", "read_timeout", "write_timeout", "connect", "dns",
                        "proxy", "connection_closed"})
# up to the last @ of the authority: a password may hold another @
_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/?#]*@")
# the words that follow a scheme name in messages ("NTLM challenge", "Negotiate
# message") are not tokens; anything else after one is
_AUTH_WORDS = ("challenge|message|authentication|authenticate|authenticates|negotiate|realm|tokens?"
               "|and|or|with|without|only|from|the|under|against|is|in|goes|answers?")
_AUTH_VALUE = re.compile(r"\b((?i:basic|bearer|ntlm|negotiate))\s+"
                         rf"(?!(?i:{_AUTH_WORDS})(?![A-Za-z0-9._~+/-]))[A-Za-z0-9._~+/=-]+")


def _redact(text: str) -> str:
    """Drop credentials from URLs (scheme://user:pass@) and Basic/Bearer/NTLM tokens."""
    return _AUTH_VALUE.sub(r"\1 ***", _USERINFO.sub(r"\1***@", text))


_PROXY_SCHEMES = ("http", "https", "socks5", "socks5h", "socks4", "socks4a")
# the characters of the user info of a URL (RFC 3986); any other must be percent-encoded
# (and @, which ends the user info at the last one, as in Go and urllib)
_USERINFO_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:%@")


def _shownProxy(value: str) -> str:
    """A proxy URL for messages: everything up to its last @ hidden, as the URL parser
    would mistake a password that holds / or # for the host."""
    scheme, sep, rest = value.partition("://")
    if not sep or "@" not in rest: return value
    return f"{scheme}://***@{rest.rpartition('@')[2]}"


def _resolveMap(resolve: Any) -> dict[str, list[str]] | None:
    """resolve=: host name -> IP address or addresses, checked and normalized (lower case,
    no final dot, IDNA as the connection encodes the name: UTS #46) before any request."""
    if resolve is None:
        return None
    if not isinstance(resolve, Mapping):
        raise SessionConfigurationError("resolve must be a mapping of host names to IP addresses")
    out: dict[str, list[str]] = {}
    for name, value in resolve.items():
        host = name.strip().rstrip(".").lower() if isinstance(name, str) else ""
        if not host or any(c in host for c in "/:@[]% "):
            raise SessionConfigurationError(f"resolve: {name!r} is not a host name")
        if not host.isascii():
            try: lib: ctypes.CDLL | None = _native()
            except TLSClientError: lib = None  # no native library yet: it checks and encodes the name itself
            if lib is not None:
                try: host = _nativeHost(host)
                except TLSClientError as exc:
                    raise SessionConfigurationError(f"resolve: {name!r} is not a host name ({exc})") from None
        if len(host) > 253 or any(not label or len(label) > 63 for label in host.split(".")):
            raise SessionConfigurationError(f"resolve: {name!r} is not a host name (an empty label, a label "
                                            "longer than 63 bytes or a name longer than 253)")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise SessionConfigurationError(f"resolve: {name!r} is an IP address, not a host name")
        values = [value] if isinstance(value, str) else list(value) if isinstance(value, Iterable) else [value]
        if not values:
            raise SessionConfigurationError(f"resolve: {name!r} has no address")
        for item in values:
            try:
                if not isinstance(item, str) or "%" in item:
                    raise ValueError
                address = str(ipaddress.ip_address(item.strip().strip("[]")))
            except ValueError:
                raise SessionConfigurationError(f"resolve: {name!r}: {item!r} is not an IP address") from None
            out.setdefault(host, []).append(address)
    return out or None


_SYN_OSES = ("android", "ios", "linux", "macos", "windows")
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
# the same words as native/tcpsyn.go errSynProxy
_SYN_PROXY = "tcp_syn: the target sees the SYN of the proxy, not this host's; tcp_syn needs a direct connection"


def _tcpSyn(value: Any, *, identifier: str | None, client_os: str) -> str | None:
    """tcp_syn=: the OS whose TCP SYN the session's connections send (docs/tcp-syn.md):
    "profile" (the profile's client_os), an OS name, or None (this host's own SYN).
    identifier: the session's profile, None for ja3_string."""
    if value is None: return None
    # as Go's WithTCPSyn and Node.js read it: only space, tab, CR and LF trimmed and only A-Z
    # lowered (str.strip takes \x1c-\x1f, U+0085 and U+00A0; str.lower other letters too)
    name = value.strip(" \t\r\n").translate(_ASCII_LOWER) if isinstance(value, str) else None
    if name not in (*_SYN_OSES, "profile"):
        raise SessionConfigurationError(f"tcp_syn must be 'profile', one of {', '.join(_SYN_OSES)}, or None; got {value!r}")
    if sys.platform != "win32":
        raise SessionConfigurationError("tcp_syn works on Windows only (through the WinDivert driver); "
                                        "on this OS the SYN is the kernel's, see docs/tcp-syn.md")
    if name != "profile": return name
    if identifier is None:
        raise SessionConfigurationError("tcp_syn='profile' needs a client_identifier; with ja3_string name the OS, "
                                        "e.g. tcp_syn='windows'")
    return client_os


def _dnsServer(dns: Any) -> str | None:
    """dns=: a DNS-over-HTTPS URL (https://...; a {?dns} template sends GET) or the IP
    address of a DNS server ("8.8.8.8", "[2001:4860:4860::8888]:53")."""
    if dns is None:
        return None
    value = dns.strip() if isinstance(dns, str) else ""
    if value.lower().startswith("https://"):
        try:
            if urlsplit(value.replace("{?dns}", "")).hostname:
                return value
        except ValueError:
            pass
    else:
        server = value[len("udp://"):] if value.lower().startswith("udp://") else value
        host, port = server, None
        if server.startswith("["):
            host, _, rest = server[1:].partition("]")
            port = rest[1:] if rest.startswith(":") else None if not rest else ""
        elif server.count(":") == 1:
            host, port = server.split(":")
        try:
            if port is not None and not (port.isascii() and port.isdigit()):
                raise ValueError
            if "%" not in host and ipaddress.ip_address(host) and (port is None or 0 < int(port) < 65536):
                return value
        except ValueError:
            pass
    raise SessionConfigurationError(f"dns must be an https:// DNS-over-HTTPS URL or the IP address of a DNS server, not {dns!r}")


def _proxyUrl(value: Any, option: str = "proxy") -> str | None:
    """A proxy URL, checked before any request: a typo raises SessionConfigurationError
    right away, not at the first request. "" means no proxy (per request: a direct
    connection even when the session has a proxy)."""
    if value is None or value == "": return value
    if not isinstance(value, str): raise SessionConfigurationError(f"{option} must be a URL string, got {type(value).__name__}")
    shown = _shownProxy(value)
    if "://" not in value:
        raise SessionConfigurationError(f"{option} {shown!r} has no scheme; write it as http://host:port "
                                        f"(or {', '.join(s + '://' for s in _PROXY_SCHEMES[1:])})")
    parts = urlsplit(value)
    scheme = parts.scheme.lower()
    if scheme not in _PROXY_SCHEMES:
        raise SessionConfigurationError(f"{option} {shown!r}: unsupported scheme {parts.scheme!r}; "
                                        f"use one of {', '.join(s + '://' for s in _PROXY_SCHEMES)}")
    userinfo = value.partition("://")[2].rpartition("@")[0]
    if bad := next((c for c in userinfo if c not in _USERINFO_CHARS), None):
        # the native URL parser would refuse it at the first request, quoting the URL whole
        what = {" ": "a space", "\\": "a backslash"}.get(bad, repr(bad))
        hint = " (DOMAIN\\user as DOMAIN%5Cuser)" if bad == "\\" else ""
        raise SessionConfigurationError(f"{option} {shown!r}: the user name or password holds {what}; "
                                        f"write it as {quote(bad, safe='')}{hint}")
    try: port = parts.port
    except ValueError: raise SessionConfigurationError(f"{option} {shown!r}: invalid port") from None
    if not parts.hostname: raise SessionConfigurationError(f"{option} {shown!r}: no host")
    if re.search(r"%(?![0-9A-Fa-f]{2})", value):  # the native URL parser would refuse it, quoting it whole
        raise SessionConfigurationError(f"{option} {shown!r}: invalid percent-escape; write % as %25")
    if port is None and scheme.startswith("socks"):
        raise SessionConfigurationError(f"{option} {shown!r}: a SOCKS proxy needs a port (usually 1080)")
    return value


_PROXY_AUTH = ("basic", "digest", "ntlm", "negotiate", "auto")


def _proxyAuth(value: Any) -> str:
    if not isinstance(value, str) or value.lower() not in _PROXY_AUTH:
        raise SessionConfigurationError(f"proxy_auth must be one of {', '.join(map(repr, _PROXY_AUTH))}, got {value!r}")
    return value.lower()


def _caFile(value: str | os.PathLike[str], option: str) -> str:
    """The CAs of a PEM file to trust instead of the system roots (verify=, proxy_verify=),
    read once, now, by the code that uses them: the native layer keeps them under the id
    returned, so a file changed or removed later changes nothing."""
    path = os.fspath(value)
    if not isinstance(path, str):
        raise SessionConfigurationError(f"{option}: the path must be a str, got {type(path).__name__}")
    if not path: raise SessionConfigurationError(f"{option}: the path is empty")
    if os.path.isdir(path):
        raise SessionConfigurationError(f"{option}: {path!r} is a directory; give a PEM file of CA certificates")
    try: pem = Path(path).read_bytes()
    except OSError as exc: raise SessionConfigurationError(f"{option}: cannot read {path!r}: {exc}") from None
    lib = _native()
    result = _decodeNative(lib, lib.tamamo_ca_add(pem, len(pem)))
    if "id" not in result:
        raise SessionConfigurationError(f"{option}: {path!r} {result.get('error') or 'cannot be read'}")
    return str(result["id"])


def _certFile(value: Any, option: str) -> str | None:
    """The client certificate of cert= or proxy_cert=: a PEM file with the certificate
    chain and its private key, or (certificate file, key file), as in requests. Read once,
    now: the native layer keeps them under the id returned. None for no certificate."""
    if value is None: return None
    paths: list[Any]
    if isinstance(value, (str, os.PathLike)): paths = [value]
    elif isinstance(value, (tuple, list)) and len(value) == 2:
        for name, item in zip(("certificate file", "key file"), value):
            if not isinstance(item, (str, os.PathLike)):
                raise SessionConfigurationError(f"{option}: the {name} must be a path, got {type(item).__name__}")
        paths = list(value)
    else:
        raise SessionConfigurationError(f"{option} must be the path of a PEM file with the certificate and its key, "
                                        f"or a (certificate file, key file) pair, got {type(value).__name__}")
    files: list[tuple[str, bytes]] = []
    for item in paths:
        path = os.fspath(item)
        if not isinstance(path, str):
            raise SessionConfigurationError(f"{option}: the path must be a str, got {type(path).__name__}")
        if not path: raise SessionConfigurationError(f"{option}: the path is empty")
        if os.path.isdir(path): raise SessionConfigurationError(f"{option}: {path!r} is a directory, not a PEM file")
        try: files.append((path, Path(path).read_bytes()))
        except OSError as exc: raise SessionConfigurationError(f"{option}: cannot read {path!r}: {exc}") from None
    (certPath, certPem), (keyPath, keyPem) = files[0], files[-1]  # one file: read once, both
    lib = _native()
    if not hasattr(lib, "tamamo_cert_add"):
        raise SessionConfigurationError(f"{option}: the native library {_libraryPath()} is older than this package "
                                        "(it has no tamamo_cert_add); rebuild native/")
    result = _decodeNative(lib, lib.tamamo_cert_add(certPem, len(certPem), keyPem, len(keyPem)))
    if "id" not in result:
        path = keyPath if result.get("file") == "key" else certPath
        raise SessionConfigurationError(f"{option}: {path!r} {result.get('error') or 'cannot be read'}")
    return str(result["id"])


def _verify(value: Any) -> str | None:
    """verify: the id of the CAs of verify='ca.pem'; None for True and False."""
    if isinstance(value, bool): return None
    if not isinstance(value, (str, os.PathLike)):
        # verify=None or verify=0 used to pass as "no check" or "check" by truthiness
        raise SessionConfigurationError("verify must be True, False or the path of a PEM CA file, "
                                        f"got {type(value).__name__}")
    return _caFile(value, "verify")


def _proxyVerify(value: Any) -> tuple[bool | None, str | None]:
    """proxy_verify: (check the certificate, the id of the CAs to trust); None = follow verify."""
    if value is None or isinstance(value, bool): return value, None
    if not isinstance(value, (str, os.PathLike)):
        raise SessionConfigurationError("proxy_verify must be True, False, None (follow verify) or the path "
                                        f"of a PEM CA file, got {type(value).__name__}")
    return True, _caFile(value, "proxy_verify")


def _noProxy(value: Any, option: str = "no_proxy") -> NoProxy:
    if value is not None and not isinstance(value, (str, list, tuple)):
        raise SessionConfigurationError(f"{option} must be a string or a list of hosts, got {type(value).__name__}")
    try: return NoProxy(value)
    except ValueError as exc: raise SessionConfigurationError(str(exc).replace("no_proxy", option, 1)) from None


def _environProxies() -> tuple[dict[str, tuple[str, str]], NoProxy]:
    """The proxy variables of the environment ({"http"|"https"|"all": (url, variable)}),
    checked like proxy=, and NO_PROXY (read only when one of them is set)."""
    found = environ_proxies()
    proxies: dict[str, tuple[str, str]] = {}
    for scheme in ("http", "https", "all"):
        if scheme not in found: continue
        value, name = found[scheme]
        try: proxies[scheme] = (_proxyUrl(with_scheme(value), name) or "", name)
        except SessionConfigurationError as exc:
            raise SessionConfigurationError(f"{exc} (an environment variable; trust_env=False ignores it)") from None
    noProxy = NoProxy(None)
    if "no" in found and proxies:  # without a proxy variable, NO_PROXY cannot matter
        value, name = found["no"]
        try: noProxy = _noProxy(value, name)
        except SessionConfigurationError as exc:
            raise SessionConfigurationError(f"{exc} (an environment variable; trust_env=False ignores it)") from None
    return proxies, noProxy


def _urlProblem(url: Any) -> str | None:
    """Why a request URL cannot be sent, or None. Checked before the native call, so such
    a URL raises InvalidRequestError rather than a retryable ConnectError."""
    if not isinstance(url, str): return f"URL must be a str, not {type(url).__name__}"
    if any(ch in url for ch in "\r\n\x00"): return "URL contains control characters"
    try:
        parts = urlsplit(_browserUrl(url))
        port = parts.port
    except ValueError as exc:
        return f"invalid URL: {exc}"
    scheme = parts.scheme.lower()
    if not scheme: return "URL has no scheme; use http:// or https://"
    if scheme not in ("http", "https"): return f"unsupported URL scheme {parts.scheme!r}; use http:// or https://"
    if not parts.hostname: return "URL has no host"
    if port == 0: return "invalid URL port 0"
    return None


def _safeUrl(url: str | None) -> str | None:
    if not url: return url
    try:
        parts = urlsplit(url)
        if parts.username is None and parts.password is None: return url
        host = parts.hostname or ""
        if ":" in host: host = f"[{host}]"
        if parts.port is not None: host += f":{parts.port}"
        return urlunsplit((parts.scheme, host, parts.path, parts.query, parts.fragment))
    except ValueError:
        return _redact(url)


class _NativeError(Exception):
    """Native (Go) error text, attached as ``__cause__`` of the public exception."""


def _errorFromResult(result: Mapping[str, Any], method: str | None = None,
                     url: str | None = None) -> RequestError | SessionConfigurationError:
    kind = str(result.get("errorKind") or "request")
    detail = _redact(str(result.get("body") or "request failed"))
    safe = _safeUrl(url)
    message = f"{detail} [{method} {safe}]" if method and safe else detail
    if kind == "session_configuration":
        # a redirect hop that its route cannot carry (native/route.go): the error of the
        # same request to that URL, raised before the hop was sent
        return SessionConfigurationError(message)
    cls = _ERROR_KINDS.get(kind, RequestError)
    error = cls(message, kind=kind, stage=result.get("errorStage"), method=method, url=safe,
                elapsed=result.get("elapsed"), request_id=result.get("requestId"),
                retryable=kind in _RETRYABLE and result.get("errorFinal") is not True, detail=detail)
    # a failure while connecting sent nothing, unless redirects were already followed: then the
    # request reached the first server (a POST must not be repeated)
    error._sent = result.get("errorStage") != "connect" or bool(result.get("redirects"))
    error.__cause__ = _NativeError(detail)
    return error


@dataclass(frozen=True)
class TimeoutConfig:
    """Split timeouts in seconds (``None`` = no limit for that stage).

    * ``connect`` - DNS + proxy + TCP + TLS handshake of every hop (redirects included);
    * ``write`` - sending the request headers and body once a connection is available;
    * ``read`` - waiting for the response headers, and the longest pause between body chunks;
    * ``total`` - the whole exchange. With ``stream=True`` it ends when the headers arrive; the
      body is then bounded by ``read`` (``total`` serves as the read limit when ``read`` is None).

    ``timeout=`` accepts a number (= ``total``), a ``(connect, read)`` tuple, a ``TimeoutConfig``
    or ``None`` (no limits). The stages are the same for HTTP/1.1, HTTP/2 and HTTP/3 (where
    ``connect`` is the QUIC handshake).
    """
    total: float | None = None
    connect: float | None = None
    read: float | None = None
    write: float | None = None

    def __post_init__(self) -> None:
        for name in ("total", "connect", "read", "write"):
            value = getattr(self, name)
            if value is None: continue
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not value > 0:
                raise SessionConfigurationError(f"timeout {name} must be a positive number or None, got {value!r}")


# the forms of options that the session and a request take, for type checkers (SessionOptions,
# RequestOptions and the signature of Session)
class _Readable(Protocol):
    """An open file, binary or text (anything with read(), as gzip.open() returns)."""
    def read(self) -> bytes | str: ...


class _H2SettingsArg(Protocol):
    """HTTP/2 SETTINGS, names or ids -> values: a dict with keys of either type, or both (a
    Mapping[str | int, int] would not take a dict[str, int], whose keys are invariant)."""
    def items(self) -> Iterable[tuple[str | int, int]]: ...


_TimeoutArg: TypeAlias = (float | tuple[float | None, float | None] | list[float | None] | list[float] | list[int]
                          | list[int | None] | TimeoutConfig | None)
# a header as a (name, value) tuple or a [name, value] list, as dict() takes them
_HeaderPair: TypeAlias = tuple[str, str | None] | list[str] | list[str | None]
_HeadersValue: TypeAlias = Mapping[str, str | None] | Iterable[_HeaderPair]
_HeadersArg: TypeAlias = _HeadersValue | None
_CookiesArg: TypeAlias = (Mapping[str, str] | CookieJar | http.cookiejar.CookieJar
                          | Iterable[Mapping[str, Any] | JarCookie | http.cookiejar.Cookie] | None)
_HttpVersionArg: TypeAlias = Literal["auto", "1", "1.1", "h1", "2", "h2", "3", "h3", "quic", 1, 2, 3] | str | int | None
_ProxyAuthArg: TypeAlias = Literal["basic", "digest", "ntlm", "negotiate", "auto"] | str
_PathArg: TypeAlias = str | os.PathLike[str]
# cert= and proxy_cert=: a PEM file with the certificate and its key, or (certificate file, key file)
_CertArg: TypeAlias = _PathArg | tuple[_PathArg, _PathArg] | list[_PathArg] | None


class _FormItems(Protocol):
    """A form or query as a mapping, names str, bytes or numbers as requests takes them (a
    Mapping[str | bytes, Any] would not take a dict[str, str], whose keys are invariant)."""
    def items(self) -> Iterable[tuple[str | bytes | int | float, Any]]: ...


_FormPair: TypeAlias = tuple[str | bytes | int | float, Any] | list[Any]
_ParamsArg: TypeAlias = _FormItems | Iterable[_FormPair] | str | bytes | None
_DataArg: TypeAlias = (_FormItems | Sequence[_FormPair] | bytes | bytearray | memoryview | str
                       | _Readable | None)
_FilesArg: TypeAlias = _FormItems | Sequence[_FormPair] | None


def _timeoutConfig(value: Any) -> TimeoutConfig:
    if value is None: return TimeoutConfig()
    if isinstance(value, TimeoutConfig): return value
    if isinstance(value, (tuple, list)):
        if len(value) != 2: raise SessionConfigurationError("timeout tuple must be (connect, read)")
        return TimeoutConfig(connect=value[0], read=value[1])
    return TimeoutConfig(total=value)


_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"})


@dataclass(frozen=True)
class Retry:
    """Automatic retries: ``Session(retries=...)`` or ``retries=`` on one request.

    * ``total`` - how many times a request is repeated after the first attempt (0 = never);
    * errors: a request is repeated after a :class:`RequestError` with ``retryable=True``
      (timeouts, connection failures, ``ConnectionClosed``, proxy and DNS errors). A failure while
      connecting (``stage == "connect"``: the server did not process the request) is retried
      for every method; any other failure, and a connect failure after a redirect (the request
      already reached the first server), only for ``methods`` (``None`` = every method, POST and
      PATCH included: the server may then process a request twice) or a request with an
      ``Idempotency-Key`` header;
    * ``statuses`` - responses with these codes are repeated too (same method rule), for example
      ``{429, 502, 503, 504}``; when the retries run out the last response is returned;
    * ``backoff`` - the pause before retry n is ``backoff * 2 ** (n - 1)`` seconds with jitter
      (between half of it and all of it), at most ``max_backoff``;
    * ``respect_retry_after`` - for a repeated status, ``Retry-After`` sets the pause; a pause
      longer than ``max_backoff`` ends the retries and the response is returned.

    Every attempt gets the full ``timeout``. ``retries=5`` is ``Retry(total=5)``.
    """
    total: int = 3
    backoff: float = 0.5
    max_backoff: float = 30.0
    methods: frozenset[str] | None = _IDEMPOTENT_METHODS
    statuses: frozenset[int] = frozenset()
    respect_retry_after: bool = True

    if TYPE_CHECKING:  # any collection is taken, and stored as a frozenset (__post_init__)
        def __init__(self, total: int = 3, backoff: float = 0.5, max_backoff: float = 30.0,
                     methods: Collection[str] | None = _IDEMPOTENT_METHODS, statuses: Collection[int] = frozenset(),
                     respect_retry_after: bool = True) -> None: ...

    def __post_init__(self) -> None:
        if isinstance(self.total, bool) or not isinstance(self.total, int) or self.total < 0:
            raise SessionConfigurationError(f"retries: total must be an int >= 0, got {self.total!r}")
        for name in ("backoff", "max_backoff"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not value >= 0:
                raise SessionConfigurationError(f"retries: {name} must be a number >= 0, got {value!r}")
        if self.methods is not None:
            if isinstance(self.methods, (str, bytes)):
                raise SessionConfigurationError("retries: methods must be a collection of method names or None, "
                                                f"got {self.methods!r}")
            object.__setattr__(self, "methods", frozenset(str(m).upper() for m in self.methods))
        if isinstance(self.statuses, (str, bytes, int)):
            raise SessionConfigurationError(f"retries: statuses must be a collection of codes, got {self.statuses!r}")
        statuses = frozenset(self.statuses)
        for code in statuses:
            if isinstance(code, bool) or not isinstance(code, int) or not 100 <= code <= 599:
                raise SessionConfigurationError(f"retries: status {code!r} is not an HTTP status code")
        object.__setattr__(self, "statuses", statuses)

    def _allows(self, method: str, keyed: bool = False) -> bool:
        """Whether a request that may have reached the server can be sent again (``keyed``: it
        carries an ``Idempotency-Key`` header)."""
        return keyed or self.methods is None or method.upper() in self.methods

    def _pause(self, attempt: int) -> float:
        delay = min(self.max_backoff, self.backoff * 2 ** min(attempt - 1, 62))
        return random.uniform(delay / 2, delay) if delay > 0 else 0.0

    def _afterError(self, method: str, error: "RequestError", attempt: int, keyed: bool = False) -> float | None:
        """Pause before the next attempt after ``error``, or None to give up."""
        if attempt > self.total or not error.retryable: return None
        sent = getattr(error, "_sent", None)
        if sent is None: sent = error.stage != "connect"
        if sent and not self._allows(method, keyed): return None
        return self._pause(attempt)

    def _afterResponse(self, method: str, response: "Response", attempt: int, keyed: bool = False) -> float | None:
        if attempt > self.total or response.status_code not in self.statuses or not self._allows(method, keyed):
            return None
        if self.respect_retry_after:
            wait = _retryAfter(response)
            if wait is not None: return wait if wait <= self.max_backoff else None
        return self._pause(attempt)


def _retryAfter(response: "Response") -> float | None:
    """Seconds from a Retry-After header (delay-seconds or an HTTP date), or None."""
    values = response.headers.get("Retry-After") or []
    if not values: return None
    value = values[0].strip()
    if value.isdigit(): return float(value)
    try: when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError): return None
    if when is None: return None
    return max(0.0, when.timestamp() - time.time())


def _retryPolicy(value: Any) -> Retry:
    if value is None: return Retry(total=0)
    if isinstance(value, Retry): return value
    if isinstance(value, bool) or not isinstance(value, int):
        raise SessionConfigurationError(f"retries must be an int or a tamamo.Retry, got {value!r}")
    return Retry(total=value)


def _rewindableFiles(files: Any) -> Any:
    """``files=`` with file objects read into bytes once, so a retry sends the same content
    (a second read of a file object returns nothing)."""
    if files is None: return None
    from .multipart import _guessFilename
    try: pairs = list(files.items()) if hasattr(files, "items") else [(name, spec) for name, spec in files]
    except (TypeError, ValueError) as exc: raise _filesError(exc) from None
    out = []
    for name, spec in pairs:
        what = f"files=: the file {name!r}"  # as encode_multipart's errors name it
        try:
            if isinstance(spec, (tuple, list)):
                spec = tuple(_readData(item, what) if index == 1 and hasattr(item, "read") else item
                             for index, item in enumerate(spec))
            elif hasattr(spec, "read"):
                spec = (_guessFilename(spec) or name, _readData(spec, what))
        except InvalidRequestError: raise  # a text file that cannot be decoded
        except (TypeError, ValueError) as exc:  # a closed file, a name that is not a file name
            raise InvalidRequestError(f"{what}: {exc}", kind="invalid_request") from None
        out.append((name, spec))
    return out


def _filesError(exc: Exception) -> InvalidRequestError:
    return InvalidRequestError(f"files must be a dict or a list of (name, file) pairs, each file a file object, bytes, "
                               f"a str, or a (filename, content[, content type[, headers]]) tuple: {exc}",
                               kind="invalid_request")


# opening one connection (DNS, TCP, the proxy tunnel) never takes longer than this, even
# with no timeouts; per-request limits are shorter and apply on top
_DIAL_LIMIT_MS = 240_000


def _ms(seconds: float | None) -> int:
    return 0 if seconds is None else max(1, int(round(seconds * 1000)))


_poolLock = threading.Lock()
_executor = ThreadPoolExecutor(max_workers=64, thread_name_prefix="tamamo")
_library: ctypes.CDLL | None = None


def _libraryPath() -> Path:
    configured = os.getenv("TAMAMO_LIBRARY")
    if configured: return Path(configured)
    suffix = {"Windows": ".dll", "Darwin": ".dylib"}.get(platform.system(), ".so")
    return Path(__file__).with_name("tamamo" + suffix)


def _native() -> ctypes.CDLL:
    global _library
    with _poolLock:
        if _library is None:
            path = _libraryPath()
            if not path.is_file():
                raise TLSClientError(f"native library not found: {path}; build native/cshared with `go build -buildmode=c-shared`")
            lib = ctypes.CDLL(str(path))
            lib.tamamo_call.argtypes = [ctypes.c_char_p]; lib.tamamo_call.restype = ctypes.c_void_p
            if not hasattr(lib, "tamamo_call_raw"):
                raise TLSClientError(f"the native library {path} is older than this package (it has no "
                                     "tamamo_call_raw); rebuild native/")
            lib.tamamo_call_raw.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_longlong]
            lib.tamamo_call_raw.restype = ctypes.c_void_p
            lib.tamamo_close.argtypes = [ctypes.c_char_p]; lib.tamamo_close.restype = None
            lib.tamamo_free.argtypes = [ctypes.c_void_p]; lib.tamamo_free.restype = None
            lib.tamamo_upload_open.argtypes = [ctypes.c_char_p]; lib.tamamo_upload_open.restype = None
            lib.tamamo_upload_write.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_longlong]
            lib.tamamo_upload_write.restype = ctypes.c_int
            lib.tamamo_upload_close.argtypes = [ctypes.c_char_p, ctypes.c_char_p]; lib.tamamo_upload_close.restype = None
            lib.tamamo_upload_release.argtypes = [ctypes.c_char_p]; lib.tamamo_upload_release.restype = None
            lib.tamamo_cancel.argtypes = [ctypes.c_char_p]; lib.tamamo_cancel.restype = ctypes.c_int
            lib.tamamo_stream_read.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int]
            lib.tamamo_stream_read.restype = ctypes.c_void_p
            lib.tamamo_stream_close.argtypes = [ctypes.c_char_p]; lib.tamamo_stream_close.restype = None
            lib.tamamo_ca_add.argtypes = [ctypes.c_char_p, ctypes.c_int]; lib.tamamo_ca_add.restype = ctypes.c_void_p
            if hasattr(lib, "tamamo_cert_add"):  # a library older than the package has not: cert= says so
                lib.tamamo_cert_add.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
                lib.tamamo_cert_add.restype = ctypes.c_void_p
            if hasattr(lib, "tamamo_host"):  # a library older than the package has not: _nativeHost tells
                lib.tamamo_host.argtypes = [ctypes.c_char_p]; lib.tamamo_host.restype = ctypes.c_void_p
            if hasattr(lib, "tamamo_call_wait"):  # an older library has not: AsyncSession uses the pool
                lib.tamamo_call_start.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_longlong, ctypes.c_ulonglong]
                lib.tamamo_call_start.restype = None
                lib.tamamo_stream_read_start.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_ulonglong]
                lib.tamamo_stream_read_start.restype = None
                lib.tamamo_call_wait.argtypes = [ctypes.POINTER(ctypes.c_ulonglong), ctypes.POINTER(ctypes.c_void_p),
                                                 ctypes.c_int, ctypes.c_int]
                lib.tamamo_call_wait.restype = ctypes.c_int
            _library = lib
        return _library


def _decodeNative(lib: ctypes.CDLL, pointer: int | None) -> dict[str, Any]:
    if not pointer: raise RequestError("native client returned a null response")
    try: return json.loads(ctypes.string_at(pointer).decode("utf-8"))
    finally: lib.tamamo_free(pointer)


def _utf8(text: str) -> bytes:
    """text as UTF-8; a lone surrogate becomes U+FFFD, as a browser converts a string body
    (USVString) and as the native side decoded it from JSON before."""
    try: return text.encode("utf-8")
    except UnicodeEncodeError: return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace").encode("utf-8")


def _callArgs(payload: dict[str, Any]) -> tuple[bytes, bytes | None, int]:
    """The arguments of tamamo_call_raw / tamamo_call_start: a bytes body goes beside the
    JSON, not base64 inside it."""
    raw = payload.get("requestBody")
    if isinstance(raw, str) and raw: raw = _utf8(raw)  # json= and str bodies: UTF-8, as the native side sends them
    if isinstance(raw, bytes): payload = {**payload, "requestBody": None}
    else: raw = None
    return json.dumps(payload, separators=(",", ":")).encode(), raw, len(raw) if raw else 0


def _decodeFramed(lib: ctypes.CDLL, pointer: int | None) -> dict[str, Any]:
    """A framed native result (native/call.go framedOut): its JSON, and the raw body that
    follows it under "body" (bodyLen bytes). Frees the pointer."""
    if not pointer: raise RequestError("native client returned a null response")
    try:
        size = int.from_bytes(ctypes.string_at(pointer, 8), "little")
        result = json.loads(ctypes.string_at(pointer + 8, size))
        bodyLen = result.get("bodyLen")
        if bodyLen is not None: result["body"] = ctypes.string_at(pointer + 8 + size, bodyLen) if bodyLen else b""
    finally: lib.tamamo_free(pointer)
    return result


def _checked(result: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    if not result.get("status"):
        raise _errorFromResult(result, payload.get("requestMethod"), payload.get("requestUrl"))
    return result


def _call(payload: dict[str, Any]) -> dict[str, Any]:
    """One native request, blocking (the response body comes back after the JSON)."""
    lib = _native()
    return _checked(_decodeFramed(lib, lib.tamamo_call_raw(*_callArgs(payload))), payload)


class _Completions:
    """Native async calls (tamamo_call_start, tamamo_stream_read_start): one daemon thread
    waits for their results in tamamo_call_wait, without the GIL, and hands each to the
    callback of its token. The thread runs while calls are pending."""
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pending: dict[int, Any] = {}
        self._token = 0
        self._thread: threading.Thread | None = None

    def submit(self, start: Any, done: Any) -> None:
        """start(token) starts the native call; done(result or exception) runs in the waiting
        thread and must not block."""
        with self._lock:
            self._token += 1
            token = self._token
            self._pending[token] = done
            if self._thread is None:
                thread = threading.Thread(target=self._wait, name="tamamo-async", daemon=True)
                try: thread.start()  # RuntimeError: no thread can start (a limit, interpreter shutdown)
                except BaseException:
                    self._pending.pop(token, None)
                    raise
                self._thread = thread
        try: start(token)
        except BaseException:
            with self._lock: self._pending.pop(token, None)
            raise

    def _wait(self) -> None:
        try:
            lib = _native()
            tokens, outs = (ctypes.c_ulonglong * 64)(), (ctypes.c_void_p * 64)()
            while True:
                n = lib.tamamo_call_wait(tokens, outs, 64, 1000)
                if n == 0:
                    # a second without results and none pending: the thread ends (it waits that
                    # long, so back-to-back requests do not start a thread each)
                    with self._lock:
                        if not self._pending:
                            self._thread = None
                            return
                    continue
                for i in range(n):
                    try: outcome: Any = _decodeFramed(lib, outs[i])
                    except BaseException as exc: outcome = exc
                    with self._lock: done = self._pending.pop(tokens[i], None)
                    if done is None:  # its submit failed after the call started: a stream is closed
                        if isinstance(outcome, dict) and outcome.get("streamId"): _closeStreamNative(outcome["streamId"])
                        continue
                    try: done(outcome)
                    except BaseException: pass  # the callbacks catch what they can: this thread must go on
        except BaseException as exc:  # never expected: the pending calls fail instead of waiting forever
            with self._lock:
                self._thread = None
                pending, self._pending = self._pending, {}
            for done in pending.values():
                try: done(RequestError(f"native async calls: the waiting thread failed: {exc!r}"))
                except BaseException: pass


_completions = _Completions()


def _afterFork() -> None:
    """In a forked child: the waiting thread of the parent does not exist there, nor do its
    pending calls; a new one starts with the child's first async call."""
    _completions.__init__()  # type: ignore[misc]


if hasattr(os, "register_at_fork"): os.register_at_fork(after_in_child=_afterFork)


def _nativeAsync() -> bool:
    return hasattr(_native(), "tamamo_call_wait")


class _NativeCall:
    """A native async call awaited on an event loop: start(lib, token) starts it, and
    its result (a dict, or the exception of decoding it) is what result() returns. A result
    that no task takes (the awaiting one was cancelled, or the loop closed) goes to
    orphan(result) exactly once, in the loop or in the waiting thread; a cancelled task
    that is still waiting calls cancel() instead, and the result goes to orphan when it comes."""
    __slots__ = ("_loop", "_future", "_orphan", "_cancel", "_lock", "_outcome", "_abandoned", "_delivered")

    def __init__(self, start: Any, orphan: Any, cancel: Any) -> None:
        self._loop = asyncio.get_running_loop()
        self._future: asyncio.Future[Any] = self._loop.create_future()
        self._orphan, self._cancel, self._lock = orphan, cancel, threading.Lock()
        self._outcome: tuple[Any] | None = None  # between its arrival and the loop taking it
        self._abandoned = False
        self._delivered = False  # the result went to orphan: nothing left to cancel
        _completions.submit(functools.partial(start, _native()), self._arrived)

    def _arrived(self, outcome: Any) -> None:  # the waiting thread
        with self._lock:
            abandoned = self._abandoned
            if not abandoned: self._outcome = (outcome,)
            else: self._delivered = True
        if abandoned:
            _offThread(self._orphan, outcome)
            return
        try: self._loop.call_soon_threadsafe(self._settle)
        except RuntimeError: self._abandon(offThread=True)  # the loop is closed

    def _settle(self) -> None:  # the loop; a cancelled future leaves the result to _abandon
        with self._lock:
            if self._abandoned or self._outcome is None or self._future.done(): return
            outcome, self._outcome = self._outcome[0], None
        self._future.set_result(outcome)

    def _abandon(self, offThread: bool = False) -> bool:
        """No task takes the result: one that is in goes to orphan (in the pool when
        offThread: not in the waiting thread); False if none came yet."""
        with self._lock:
            self._abandoned = True
            outcome, self._outcome = self._outcome, None
            delivered = self._delivered
            if outcome is not None: self._delivered = True
        if outcome is None and self._future.done() and not self._future.cancelled():
            outcome = (self._future.result(),)  # set, but the task was cancelled before it woke
        if outcome is None: return delivered  # True: already handed to orphan, nothing to cancel
        if offThread: _offThread(self._orphan, outcome[0])
        else: self._orphan(outcome[0])
        return True

    async def result(self) -> Any:
        try: return await self._future
        except BaseException:  # cancelled, or GeneratorExit: a task of a closed loop that was dropped
            if not self._abandon(): self._cancel()
            raise


def _offThread(fn: Any, arg: Any) -> None:
    """fn(arg) in the pool, not in the waiting thread of _Completions, which must not block
    (an orphan may close a stream or a retired native session); directly at shutdown."""
    try: _executor.submit(fn, arg)
    except RuntimeError: fn(arg)


def _closeNative(sessionId: str) -> None:
    _native().tamamo_close(sessionId.encode())


def _closeForgotten(ids: dict[str, Any]) -> None:
    """weakref.finalize callback of a session that was never closed: release its native
    sessions (connections, pools). No lock and no library loading: it can run from the
    garbage collector in any thread, and a library that was never loaded has nothing open."""
    lib = _library
    if lib is None: return
    for sessionId in [ids["main"], *list(ids["proxies"])]:
        try: lib.tamamo_close(sessionId.encode())
        except Exception: pass


def _cancelNative(requestId: str) -> None:
    """Cancel an in-flight native request (or one that has not started yet); never blocks."""
    _native().tamamo_cancel(requestId.encode())


def _nativeHost(host: str) -> str:
    """native/route.go noProxyHost: a host name in the form that no_proxy compares (see
    tamamo/_proxies.py no_proxy_host)."""
    lib = _native()
    if not hasattr(lib, "tamamo_host"):
        raise TLSClientError(f"the native library {_libraryPath()} is older than this package (it has no tamamo_host, "
                             "which a host name that is not ASCII needs); rebuild native/")
    result = _decodeNative(lib, lib.tamamo_host(json.dumps(host).encode()))
    if "host" not in result:
        raise TLSClientError(f"native library: {result.get('error') or result.get('body')}")
    return str(result["host"])


def _debugStats() -> dict[str, Any]:
    """Native bookkeeping (in-flight requests, open streams, goroutines) - for leak tests."""
    lib = _native()
    lib.tamamo_debug_stats.restype = ctypes.c_void_p
    return _decodeNative(lib, lib.tamamo_debug_stats())


def _closeStreamNative(streamId: str, after: list[Any] | None = None) -> None:
    try: _native().tamamo_stream_close(streamId.encode())
    except Exception: pass  # interpreter shutdown / library already gone
    for callback in after or ():  # the request body still sent while the response streamed
        try: callback()
        except Exception: pass


def _version(value: Any) -> str:
    if value is None or str(value).lower() == "auto": return "auto"
    if value in (1, "1", "1.1", "h1"): return "1.1"
    if value in (2, "2", "h2"): return "2"
    if value in (3, "3", "h3", "quic"): return "3"
    raise SessionConfigurationError(f"invalid http_version: {value!r}")


_PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))


def _warn(message: str, category: type[Warning] = UserWarning) -> None:
    """warnings.warn attributed to the first caller outside this package."""
    frame: types.FrameType | None = sys._getframe(0)
    level = 1
    while frame is not None and os.path.dirname(os.path.abspath(frame.f_code.co_filename)) == _PACKAGE_DIR:
        frame, level = frame.f_back, level + 1
    warnings.warn(message, category, stacklevel=level)


_mainPool: ThreadPoolExecutor | None = None


def _interruptible(call: Any, abort: Any) -> Any:
    """Run a blocking native call so that Ctrl+C reaches the main thread.

    A ctypes call keeps the main thread in C until it returns, so SIGINT would be handled
    only after the whole response had arrived. On the main thread the call runs on a helper
    thread and is awaited in short slices; on KeyboardInterrupt ``abort()`` cancels it natively
    and the interrupt is re-raised once the native call has returned. Other threads call directly.
    """
    global _mainPool
    if threading.current_thread() is not threading.main_thread(): return call()
    with _poolLock:
        # main-thread calls are sequential; spare workers cover calls whose cancel is still unwinding
        if _mainPool is None: _mainPool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="tamamo-main")
        pool = _mainPool
    try: future = pool.submit(contextvars.copy_context().run, call)  # caller's contextvars (and 3.14 warning filters)
    except RuntimeError: return call()  # interpreter shutdown (atexit handlers): plain blocking call
    done = threading.Lock(); done.acquire()
    future.add_done_callback(lambda _: done.release())
    try:
        # short waits return to the interpreter, which runs pending signal handlers (SIGINT).
        # A plain lock, not a Condition (future.result, concurrent.futures.wait): an interrupt
        # inside Condition.wait can leave its lock released on free-threaded 3.14, and the
        # with block then raises RuntimeError("release unlocked lock") instead
        while not done.acquire(timeout=0.05): pass
    except BaseException:  # KeyboardInterrupt, or whatever a custom signal handler raised
        abort()
        try: late = future.result(timeout=5)
        except BaseException: late = None
        _closeLate(late)
        raise
    return future.result()


_UPLOAD_CHUNK = 1 << 20


class _Upload:
    """A request body sent while it is read: from an iterator of chunks or a file object
    larger than one chunk. A feeder thread hands each chunk to the native request
    (tamamo_upload_write blocks until the request has read it), so one chunk is held at a
    time. length: Content-Length, -1 when unknown (HTTP/1.1 then sends it chunked)."""
    def __init__(self, chunks: Iterator[Any], length: int) -> None:
        self.id = uuid.uuid4().hex
        self.chunks, self.length, self.sent = chunks, length, 0
        self.error: BaseException | None = None
        self._started = False

    def start(self) -> None:
        if self._started: raise InvalidRequestError("request body: an iterator or file body can be sent once",
                                                    kind="invalid_request")
        self._started = True
        _native().tamamo_upload_open(self.id.encode())
        # the caller's contextvars, as in the request (and in _interruptible)
        threading.Thread(target=contextvars.copy_context().run, args=(self._feed,), name="tamamo-upload",
                         daemon=True).start()

    def _feed(self) -> None:
        lib, key, message = _native(), self.id.encode(), None
        try:
            for chunk in self.chunks:
                if isinstance(chunk, str): chunk = _utf8(chunk)
                elif not isinstance(chunk, bytes): chunk = bytes(memoryview(chunk))  # bytearray, ...; an int is not bytes
                if not chunk: continue
                if lib.tamamo_upload_write(key, chunk, len(chunk)) != 0: return  # no longer read
                self.sent += len(chunk)
        except BaseException as exc:  # the source failed: so does the request, with this error
            self.error = exc
            message = (f"{type(exc).__name__}: {exc}").encode("utf-8", "replace")
        finally:
            close = getattr(self.chunks, "close", None)  # a generator: its finally blocks run now
            if close is not None and self.error is None:
                try: close()
                except Exception: pass
        lib.tamamo_upload_close(key, message)

    def release(self) -> None:
        """After the call: forget the upload; a write that still waits returns, and an async
        source that still waits for its next chunk is cancelled."""
        if not self._started: return
        _native().tamamo_upload_release(self.id.encode())
        cancel = getattr(self.chunks, "cancel", None)
        if cancel is not None: cancel()

    def summary(self) -> dict[str, Any]:
        return {"length": self.length if self.length >= 0 else self.sent, "sha256": None}


def _fileChunks(file: Any, first: bytes) -> Iterator[bytes]:
    yield first
    while True:
        chunk = file.read(_UPLOAD_CHUNK)
        if not chunk: return
        yield chunk


def _fileUpload(file: Any) -> Any:
    """The body of a file object in data=: str or bytes when it is text or fits in one
    chunk, else an _Upload that reads it chunk by chunk."""
    first = _readData(file, size=_UPLOAD_CHUNK)
    if not isinstance(first, (bytes, bytearray)) or not first:
        return first + _readData(file) if isinstance(first, str) else first
    more = _readData(file, size=_UPLOAD_CHUNK)
    if not more: return bytes(first)
    first = bytes(first) + bytes(more)
    length = -1
    try:
        position = file.tell()
        end = file.seek(0, os.SEEK_END)
        file.seek(position)
        if isinstance(end, int) and isinstance(position, int): length = len(first) + end - position
    except (AttributeError, OSError, ValueError, TypeError): pass  # a seek() that returns None: length unknown
    return _Upload(_fileChunks(file, first), length)


def _streamed(data: Any) -> bool:
    """data= is an iterator of chunks (sync or async): sent once, retries= does not apply."""
    if data is None or hasattr(data, "read") or isinstance(data, (str, bytes, bytearray, memoryview)) or _isForm(data):
        return False
    return hasattr(data, "__iter__") or hasattr(data, "__aiter__")


class _AsyncChunks:
    """An async iterator of chunks read from the feeder thread: each __anext__ runs on its
    event loop in the caller's contextvars. cancel() (the request ended) cancels the one
    that waits, and the iterator ends; close() runs its aclose() on the loop."""
    def __init__(self, chunks: Any, loop: asyncio.AbstractEventLoop) -> None:
        self._iterator, self._loop = chunks.__aiter__(), loop
        self._context = contextvars.copy_context()
        self._lock = threading.Lock()
        self._future: Any = None
        self._cancelled = False

    def __iter__(self) -> "_AsyncChunks": return self

    async def _step(self) -> tuple[bool, Any]:
        try: return True, await self._loop.create_task(self._iterator.__anext__(), context=self._context)
        except StopAsyncIteration: return False, None

    def __next__(self) -> Any:
        with self._lock:
            if self._cancelled: raise StopIteration
            step = self._step()
            try: future = self._future = asyncio.run_coroutine_threadsafe(step, self._loop)
            except RuntimeError:  # the loop is closed: the source can give nothing more
                step.close()
                raise asyncio.CancelledError("the event loop of the request body is closed") from None
        try: more, chunk = future.result()
        except concurrent.futures.CancelledError:
            if self._cancelled: raise StopIteration from None  # the request no longer reads it
            # the source's own task was cancelled: as an awaited source raises it
            raise asyncio.CancelledError("the request body's source was cancelled") from None
        if not more: raise StopIteration
        return chunk

    def cancel(self) -> None:
        with self._lock:
            self._cancelled = True
            future = self._future
        if future is not None and not self._loop.is_closed(): future.cancel()

    def close(self) -> None:
        aclose = getattr(self._iterator, "aclose", None)
        if aclose is None or self._loop.is_closed(): return
        async def run() -> None:
            try: await aclose()
            except Exception: pass
        coro = run()
        try: asyncio.run_coroutine_threadsafe(coro, self._loop)
        except RuntimeError: coro.close()  # the loop closed meanwhile


class _NativeStream:
    """Native body handle of a ``stream=True`` response; closed exactly once (also on GC)."""
    __slots__ = ("stream_id", "request_id", "eof", "_finalizer", "_after", "__weakref__")

    def __init__(self, streamId: str, requestId: str | None, after: list[Any] | None = None) -> None:
        self.stream_id, self.request_id, self.eof = streamId, requestId, False
        self._after = after or []
        self._finalizer = weakref.finalize(self, _closeStreamNative, streamId, self._after)

    @property
    def closed(self) -> bool: return not self._finalizer.alive

    def read(self, size: int, method: str | None, url: str | None) -> bytes:
        """Blocking read of up to ``size`` bytes; b"" at end of body."""
        if self.eof: return b""
        if self.closed:
            raise StreamClosed("response stream is closed", kind="stream_closed", method=method, url=_safeUrl(url))
        lib = _native()
        buffer = ctypes.create_string_buffer(size)
        result = _decodeNative(lib, lib.tamamo_stream_read(self.stream_id.encode(), buffer, size))
        n = int(result.get("n") or 0) if result.get("status") else 0
        return self._took(result, ctypes.string_at(buffer, n) if n else b"", method, url)

    async def read_async(self, size: int, method: str | None, url: str | None) -> bytes:
        """read() over a native async call (tamamo_stream_read_start): no thread waits;
        cancelling the awaiting task aborts the read."""
        if self.eof: return b""
        if self.closed:
            raise StreamClosed("response stream is closed", kind="stream_closed", method=method, url=_safeUrl(url))
        streamId = self.stream_id.encode()
        result = await _NativeCall(lambda lib, token: lib.tamamo_stream_read_start(streamId, size, token),
                                   lambda _: None, self.cancel).result()
        if isinstance(result, BaseException): raise result
        return self._took(result, result.get("body") or b"" if result.get("status") else b"", method, url)

    def _took(self, result: dict[str, Any], data: bytes, method: str | None, url: str | None) -> bytes:
        if not result.get("status"):
            self.close()
            raise _errorFromResult(result, method, url)
        if result.get("eof"):
            self.eof = True
            self.close()
        return data

    def cancel(self) -> None:
        """Abort a read in progress (it fails with RequestCancelled); never blocks."""
        if self.request_id and not self.closed: _cancelNative(self.request_id)

    def read_sync(self, size: int, method: str | None, url: str | None) -> bytes:
        return _interruptible(functools.partial(self.read, size, method, url), self.cancel)

    def close(self) -> None: self._finalizer()


class Response:
    """HTTP response.

    With ``stream=True`` the body stays in the native layer until it is consumed with
    :meth:`iter_bytes` / :meth:`read` (sync) or :meth:`aiter_bytes` / :meth:`aread` (async).
    Close an unconsumed stream with :meth:`close` / :meth:`aclose` or a ``with`` block;
    an abandoned stream is also released when the response is garbage-collected.
    """
    __slots__ = ("status_code", "headers", "cookies", "_content", "url", "used_protocol", "history",
                 "elapsed", "encoding", "fingerprint", "connection_info", "request_id", "_stream", "_async",
                 "_owner", "_method", "_request", "attempts", "__weakref__")

    def __init__(self, status_code: int, headers: dict[str, list[str]], cookies: dict[str, str],
                 content: bytes = b"", url: str = "", used_protocol: str = "",
                 history: list["Response"] | None = None, elapsed: float = 0.0, encoding: str = "utf-8",
                 fingerprint: dict[str, Any] | None = None) -> None:
        self.status_code, self.headers, self.cookies, self._content = status_code, headers, cookies, content
        self.url, self.used_protocol, self.history, self.elapsed = url, used_protocol, history or [], elapsed
        self.encoding, self.fingerprint = encoding, fingerprint
        self.connection_info: dict[str, Any] | None = None
        self.request_id: str | None = None
        self._stream: _NativeStream | None = None
        self._async = False
        self._owner: Any = None
        self._method: str | None = None
        self._request: dict[str, Any] | None = None
        self.attempts = 1  # how many times the request was sent (Retry)

    def trace(self, *, redact: Any = (), values: bool = True, redact_query: bool = True) -> dict[str, Any]:
        """Redacted, JSON-safe description of this request (see :func:`tamamo.diagnostics.request_trace`):
        header order, ALPN, protocol, TLS fingerprint, timings and body hashes; credentials redacted."""
        from .diagnostics import request_trace
        return request_trace(self, redact=redact, values=values, redact_query=redact_query)

    # -- body ---------------------------------------------------------------
    @property
    def content(self) -> bytes:
        if self._stream is not None:
            if self._async and not self._stream.closed:
                raise StreamClosed("streamed body not read yet: use `await response.aread()`",
                                   kind="stream_not_read", method=self._method, url=_safeUrl(self.url))
            self.read()
        return self._content
    @content.setter
    def content(self, value: bytes) -> None:
        self._content = value

    @property
    def is_stream_consumed(self) -> bool:
        """True once a streamed body was read to the end or closed."""
        return self._stream is None or self._stream.closed
    @property
    def status(self) -> int: return self.status_code
    @property
    def text(self) -> str:
        content = self.content
        charset = self._charset()
        try: return content.decode(charset, errors="replace")
        except LookupError: return content.decode("utf-8", errors="replace")
    def _charset(self) -> str:
        charset = self.encoding
        for key, values in self.headers.items():
            if key.lower() == "content-type" and values:
                for piece in values[0].split(";")[1:]:
                    if piece.strip().lower().startswith("charset="): charset = piece.split("=", 1)[1].strip(' "')
        return charset
    @property
    def http_version(self) -> str:
        protocol = self.used_protocol.lower()
        if "3" in protocol or "quic" in protocol: return "3"
        if "2" in protocol: return "2"
        return "1.1" if protocol else ""
    @property
    def ok(self) -> bool: return 200 <= self.status_code < 400
    @property
    def is_redirect(self) -> bool:
        """A 3xx with a Location header (followed ones are in :attr:`history`)."""
        return 300 <= self.status_code < 400 and any(k.lower() == "location" for k in self.headers)
    def json(self) -> Any: return json.loads(self.text)
    def raise_for_status(self) -> None:
        if not self.ok:
            raise HTTPStatusError(f"HTTP {self.status_code} for {_safeUrl(self.url)}", kind="http_status",
                                  method=self._method, url=_safeUrl(self.url), request_id=self.request_id,
                                  response=self)
    def __getitem__(self, key: str) -> str:
        vals = next((v for k, v in self.headers.items() if k.lower() == key.lower()), None)
        if vals is None: raise KeyError(key)
        return ", ".join(vals)
    def __repr__(self) -> str:
        return f"<Response [{self.status_code}] {self.elapsed*1000:.0f}ms>"

    # -- streaming (sync) ----------------------------------------------------
    def iter_bytes(self, chunk_size: int = 65536) -> Iterator[bytes]:
        """Yield the body in chunks of at most ``chunk_size`` bytes (bounded memory for streams).
        Leaving the loop early closes the stream."""
        if chunk_size < 1: raise ValueError("chunk_size must be positive")
        stream = self._stream
        if stream is None:
            data = self._content
            for start in range(0, len(data), chunk_size): yield data[start:start + chunk_size]
            return
        try:
            while not stream.eof:
                chunk = stream.read_sync(chunk_size, self._method, self.url)
                if chunk: yield chunk
        finally:
            self.close()

    def iter_content(self, chunk_size: int | None = 65536, decode_unicode: bool = False) -> Iterator[Any]:
        """requests-compatible alias of :meth:`iter_bytes` (``decode_unicode`` yields str)."""
        chunks = self.iter_bytes(chunk_size or 65536)
        if not decode_unicode:
            yield from chunks
            return
        import codecs
        try: decoder = codecs.getincrementaldecoder(self._charset())(errors="replace")
        except LookupError: decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        for chunk in chunks:
            text = decoder.decode(chunk)
            if text: yield text
        tail = decoder.decode(b"", final=True)
        if tail: yield tail

    def read(self) -> bytes:
        """Read the rest of a streamed body into :attr:`content` (no-op for buffered responses)."""
        stream = self._stream
        if stream is not None:
            if stream.closed:
                raise StreamClosed("response body was already consumed or closed", kind="stream_closed",
                                   method=self._method, url=_safeUrl(self.url))
            parts: list[bytes] = []
            try:
                while not stream.eof: parts.append(stream.read_sync(1 << 20, self._method, self.url))
            finally:
                self.close()
            self._content, self._stream = b"".join(parts), None
        return self._content

    def close(self) -> None:
        """Release the native stream (and the one-shot session that produced it)."""
        if self._stream is not None: self._stream.close()
        owner, self._owner = self._owner, None
        if owner is not None: owner.close()

    def __enter__(self) -> "Response": return self
    def __exit__(self, *_: Any) -> None: self.close()

    # -- streaming (async) ---------------------------------------------------
    async def aiter_bytes(self, chunk_size: int = 65536) -> AsyncIterator[bytes]:
        """Async :meth:`iter_bytes`: no thread waits for a native read; cancelling the
        consuming task aborts the read in progress."""
        if chunk_size < 1: raise ValueError("chunk_size must be positive")
        stream = self._stream
        if stream is None:
            data = self._content
            for start in range(0, len(data), chunk_size): yield data[start:start + chunk_size]
            return
        try:
            while not stream.eof:
                if _nativeAsync(): chunk = await stream.read_async(chunk_size, self._method, self.url)
                else:  # an older library: a read in the pool
                    future = _executor.submit(stream.read, chunk_size, self._method, self.url)
                    try: chunk = await asyncio.wrap_future(future)
                    except asyncio.CancelledError:
                        stream.cancel()
                        raise
                if chunk: yield chunk
        finally:
            self._closeInBackground()

    async def aread(self) -> bytes:
        """Async :meth:`read`."""
        if self._stream is not None:
            if self._stream.closed:
                raise StreamClosed("response body was already consumed or closed", kind="stream_closed",
                                   method=self._method, url=_safeUrl(self.url))
            parts = [chunk async for chunk in self.aiter_bytes(1 << 20)]
            self._content, self._stream = b"".join(parts), None
        return self._content

    async def aclose(self) -> None:
        self._closeInBackground()

    def _closeInBackground(self) -> None:
        # closing waits for a native read that is being aborted: keep that off the event loop
        stream, owner = self._stream, self._owner
        self._owner = None
        if (stream is None or stream.closed) and owner is None: return
        def closer() -> None:
            if stream is not None: stream.close()
            if owner is not None: owner.close()
        try: _executor.submit(closer)
        except RuntimeError: closer()  # executor shut down

    async def __aenter__(self) -> "Response": return self
    async def __aexit__(self, *_: Any) -> None: await self.aclose()


# ---------------------------------------------------------------------------
# shared engine: one implementation, two frontends (sync / async)
# ---------------------------------------------------------------------------

def _applyJarDelta(jar: CookieJar, delta: Any) -> None:
    """Merge what the server set / deleted during one request (every redirect hop) into the jar."""
    if not isinstance(delta, list): return
    jar._applyNative([item for item in delta if isinstance(item, dict) and item.get("name")])


def _carriesQuic(proxy: str | None, udp_proxy: str | None) -> bool:
    """Whether QUIC can take this route: direct, a SOCKS5 proxy (UDP ASSOCIATE), or
    udp_proxy. An HTTP, HTTPS or SOCKS4 proxy tunnels TCP only."""
    return not proxy or bool(udp_proxy) or proxy.lower().startswith(("socks5://", "socks5h://"))


def _tlsUrl(url: Any) -> bool:
    """Whether a request to url would use TLS. A URL that cannot be sent is not: the request
    raises InvalidRequestError for it, as in a session without these checks."""
    try: return isinstance(url, str) and urlsplit(url).scheme.lower() == "https"
    except ValueError: return False


def _transportFlags(httpVer: str, *, force_http1: bool, disable_http3: bool, header_style: str,
                    quic: bool) -> dict[str, bool]:
    """The protocol flags of a native session. quic=False (a proxy that tunnels TCP only):
    a session without HTTP/3, which carries the http:// requests of an HTTP/3 session."""
    if header_style == "urlconnection":
        # an HTTP/1.1 layer: also on a profile whose ALPN offers h2 (which it then
        # leaves out, unless keep_alpn), as HttpURLConnection does
        force_http1 = disable_http3 = True
    return {"forceHttp1": force_http1 or httpVer == "1.1",
            "disableHttp3": disable_http3 or httpVer == "2" or (httpVer == "3" and not quic),
            "withProtocolRacing": httpVer == "3" and quic}


def _checkProtocol(*, http_version: str, force_http1: bool, disable_http3: bool, keep_alpn: bool,
                   udp_proxy: str | None, proxy: str | None, alpn: Sequence[str] | None) -> None:
    """Conflicting protocol options: rejected before any network I/O (constructor and
    every request, since session attributes may be reassigned). proxy: the route of an
    https:// request (None at construction and for http://, which HTTP/3 never carries)."""
    httpVer = _version(http_version)
    forced = force_http1 or httpVer == "1.1"
    if force_http1 and httpVer in ("2", "3"):
        raise SessionConfigurationError(f"force_http1=True conflicts with http_version={httpVer!r}")
    if disable_http3 and httpVer == "3": raise SessionConfigurationError("http_version='3' conflicts with disable_http3=True")
    if keep_alpn and not forced:
        raise SessionConfigurationError("keep_alpn=True needs http_version='1.1' (or force_http1=True); "
                                        "with http_version='auto' the profile's ALPN is already sent unchanged")
    if keep_alpn and udp_proxy: raise SessionConfigurationError("keep_alpn cannot be combined with udp_proxy")
    if httpVer == "3" and proxy and not _carriesQuic(proxy, udp_proxy):
        raise SessionConfigurationError(f"HTTP/3 for an https:// URL through the {proxy.split(':', 1)[0].lower()}:// proxy: QUIC "
                                        "needs UDP, which only SOCKS5 tunnels. Use a socks5:// proxy, add "
                                        "udp_proxy='socks5://...' for QUIC, or disable HTTP/3")
    if alpn is None: return
    offer = list(alpn)
    if not offer or not all(isinstance(p, str) and p for p in offer):
        raise SessionConfigurationError("alpn_protocols must be a non-empty list of protocol names")
    if forced and not keep_alpn and offer != ["http/1.1"]:
        raise SessionConfigurationError(
            f"alpn_protocols={offer!r} conflicts with forced HTTP/1.1: the ClientHello would offer "
            "['http/1.1'] instead. Pass alpn_protocols=['http/1.1'], or keep_alpn=True to offer this "
            "list and still speak HTTP/1.1")
    if keep_alpn and "http/1.1" not in offer:
        raise SessionConfigurationError(f"keep_alpn=True with alpn_protocols={offer!r}: the server cannot select http/1.1")
    if httpVer == "2" and "h2" not in offer:
        raise SessionConfigurationError(f"http_version='2' with alpn_protocols={offer!r}: h2 is not offered")


# profiles whose QUIC handshake and HTTP/3 layer come from captures of the real client
# (profiles.HTTP3_FINGERPRINTS); "*chrome" = custom JA3 filled with Chrome defaults,
# which takes that Chrome's.
_HTTP3_PROFILES = HTTP3_FINGERPRINTS | {"*chrome"}


# Chromium 124+ sends "priority: u=0, i" (RFC 9218) with a navigation over HTTP/2 and
# HTTP/3, not over HTTP/1.1 (captures of Chrome 99-157, Opera 89-91, 2026-11-20); HTTP/3
# adds it from the profile's captured fingerprint, HTTP/2 from the request (native
# h2Headers). Unless the request sets its own.
_H2_PRIORITY_PROFILES = frozenset({
    "chrome_124", "chrome_130_PSK", "chrome_131", "chrome_131_PSK", "chrome_133", "chrome_133_PSK",
    "chrome_144", "chrome_144_PSK", "chrome_146", "chrome_146_PSK", "chrome_150", "chrome_150_PSK",
    "chrome_152", "chrome_152_PSK", "brave_146", "brave_146_PSK", "edge_131", "edge_latest", "*chrome"})


def _h2Priority(identifier: str) -> bool:
    """Chromium 124+: the profiles above and every Chromium build added from a capture
    (Chrome 153 and later, Edge 159, Brave 159, Opera 142 and later: native/chrome_hellos.json;
    Edge 159, Brave 1.101 and Opera 142 sent it too, 2026-12-19)."""
    if identifier in _H2_PRIORITY_PROFILES:
        return True
    match = re.fullmatch(r"(chrome|edge|brave|opera)_(\d+)(?:_PSK)?", identifier)
    return match is not None and (chromium_major(identifier) or 0) > 152


def _checkClientProtocol(httpVer: str, client_identifier: str, header_style: str = "raw") -> None:
    """The HTTP versions a client never speaks: NO_HTTP2, NO_HTTP3, and the HTTP/1.1-only
    HttpURLConnection layer (header_style="urlconnection") on any profile."""
    if httpVer in ("2", "3") and header_style == "urlconnection":
        raise SessionConfigurationError(f"http_version={httpVer!r} with header_style='urlconnection': "
                                        "HttpURLConnection speaks HTTP/1.1 only")
    if httpVer == "2" and client_identifier in NO_HTTP2:
        raise SessionConfigurationError(f"http_version='2' with client_identifier={client_identifier!r}: "
                                        f"{NO_HTTP2[client_identifier]}; this client never sends HTTP/2")
    if httpVer == "3" and client_identifier in NO_HTTP3:
        raise SessionConfigurationError(f"http_version='3' with client_identifier={client_identifier!r}: "
                                        f"{NO_HTTP3[client_identifier]}; this client never sends HTTP/3")


def _validateTransport(*, http_version: str, force_http1: bool, disable_http3: bool,
                       proxy: str | None, client_identifier: str, keep_alpn: bool = False,
                       udp_proxy: str | None = None, alpn: Sequence[str] | None = None,
                       header_style: str = "raw", tls: bool = True) -> dict[str, bool]:
    """The flags of a request through proxy; tls=False: an http:// request, which HTTP/3
    never carries, so that a proxy without UDP is no conflict."""
    httpVer = _version(http_version)
    _checkProtocol(http_version=httpVer, force_http1=force_http1, disable_http3=disable_http3, keep_alpn=keep_alpn,
                   udp_proxy=udp_proxy, proxy=proxy if tls else None, alpn=alpn)
    _checkClientProtocol(httpVer, client_identifier, header_style)
    flags = _transportFlags(httpVer, force_http1=force_http1, disable_http3=disable_http3, header_style=header_style,
                            quic=_carriesQuic(proxy, udp_proxy))
    if flags["withProtocolRacing"] and client_identifier not in _HTTP3_PROFILES:
        _warn("no captured HTTP/3 fingerprint for this profile: the QUIC handshake and HTTP/3 "
              "settings are the library's defaults, not this client's")
    return flags


_NEVER_OMITTED = frozenset({"host", "content-length", "transfer-encoding", "cookie"})
_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")  # RFC 9110 field name
_BAD_FIELD_VALUE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")  # control characters (HTAB allowed)


# header styles whose HTTP layer (header order, defaults, Host) is the native bridge's
_LAYER_STYLES = frozenset({"okhttp", "urlconnection"})


def _encodeBody(*, data: Any, jsonBody: Any, files: Any, headers: dict[str, str],
                layer: bool = False, rawType: bool = True) -> tuple[str | bytes | _Upload | None, bool]:
    """Returns (body, isByteRequest); mutates headers to add a matching Content-Type.

    layer (okhttp and urlconnection styles): raw bytes get no implicit Content-Type (an okhttp
    RequestBody without a MediaType sends none, HttpURLConnection sends its form type);
    pass Content-Type to match the app. rawType=False
    (Content-Type: None) drops the octet-stream default, which requests never adds."""
    if files:  # as in requests, empty files= are no files
        if data is not None and not _isForm(data):
            raise InvalidRequestError(f"data= with files= must be a dict or a list of (name, value) pairs, the "
                                      f"fields of the multipart body; got {type(data).__name__}", kind="invalid_request")
        files = _rewindableFiles(files)  # InvalidRequestError for a list that is not of pairs
        try: bodyBytes, contentType = encode_multipart(data, files)
        except FieldError as exc:
            argument = "data= with files=" if exc.argument == "data" else "files="
            raise InvalidRequestError(f"{argument}: {exc}", kind="invalid_request") from None
        except (TypeError, ValueError) as exc: raise _filesError(exc) from None
        headers.setdefault("Content-Type", contentType)
        return bytes(bodyBytes), True
    if jsonBody is not None:
        headers.setdefault("Content-Type", "application/json")
        return json.dumps(jsonBody, separators=(",", ":")), False
    if hasattr(data, "read"):  # a file object: its content, read while it is sent when large
        data = _fileUpload(data)
        if isinstance(data, _Upload):
            if not layer and rawType: headers.setdefault("Content-Type", "application/octet-stream")
            return data, True
    if isinstance(data, memoryview): data = data.tobytes()  # any layout
    if data is None or (not data and isinstance(data, (bytes, bytearray, str, list, tuple, Mapping))):
        return None, False  # as in requests, an empty body is none: no Content-Type
    if isinstance(data, (bytes, bytearray)):
        if not layer and rawType: headers.setdefault("Content-Type", "application/octet-stream")
        return bytes(data), True
    if isinstance(data, str): return data, False
    if _isForm(data):
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        return _urlencode("data", data), False
    if hasattr(data, "__iter__"):  # an iterator of chunks, sent as they come (as requests does)
        declared = headers.get("Content-Length")
        try:
            if declared is not None and not re.fullmatch(r"[0-9]+", str(declared).strip()): raise ValueError
            length = int(declared) if declared is not None else -1
            if length >= 1 << 63: raise ValueError  # the native side takes a signed 64-bit length
        except (TypeError, ValueError):
            raise InvalidRequestError(f"Content-Length must be an integer, got {declared!r}", kind="invalid_request") from None
        if not layer and rawType: headers.setdefault("Content-Type", "application/octet-stream")
        return _Upload(iter(data), length), True
    if hasattr(data, "__aiter__"):
        raise InvalidRequestError("data as an async iterator needs AsyncSession", kind="invalid_request")
    raise InvalidRequestError(f"data must be a dict or a list of (name, value) pairs (a form), bytes, a str, or a "
                              f"file object; got {type(data).__name__}", kind="invalid_request")


def _isForm(value: Any) -> bool:
    """A mapping (or an object with items(), as urlencode takes) or a list of pairs."""
    return hasattr(value, "items") or isinstance(value, (list, tuple))


def _urlencode(name: str, value: Any) -> str:
    """A form or a query string from a mapping or (name, value) pairs (tuples or lists), as
    requests encodes them: a list value repeats the name, and a None value is left out."""
    try:
        pairs: list[tuple[Any, Any]] = []
        for pair in (value.items() if hasattr(value, "items") else value):
            if not isinstance(pair, (tuple, list)) or len(pair) != 2: raise TypeError
            key, values = pair
            if isinstance(values, (str, bytes)) or not hasattr(values, "__iter__"): values = [values]
            pairs.extend((key, item) for item in values if item is not None)
        return urlencode(pairs)
    except (TypeError, ValueError):
        raise InvalidRequestError(f"{name} must be a dict or a list of (name, value) pairs", kind="invalid_request") from None


def _readData(file: Any, what: str = "data: the file", size: int = -1) -> Any:
    """The content of a file in data= or files=; a text file that its encoding cannot decode
    raises InvalidRequestError, which tells to open it in binary mode."""
    try: return file.read(size) if size >= 0 else file.read()
    except UnicodeDecodeError as exc:
        raise InvalidRequestError(f"{what} cannot be read as text ({exc}); open it in binary mode "
                                  "('rb') to send its bytes as they are", kind="invalid_request") from None


def _cookiesFor(cookies: Any, url: str) -> dict[str, str]:
    """name -> value of the cookies for url, from a cookie jar or a list of cookies."""
    if isinstance(cookies, (str, bytes)):
        raise InvalidRequestError("cookies must be a dict, a cookie jar, or a list of cookies; got "
                                  f"{type(cookies).__name__} (a Cookie header goes into headers=)", kind="invalid_request")
    try: return CookieJar(cookies).to_dict(url=url)
    except (TypeError, ValueError) as exc:
        raise InvalidRequestError(f"cookies must be a dict, a cookie jar, or a list of cookies: {exc}",
                                  kind="invalid_request") from None


def _query(params: Any) -> str:
    """The query string of params=: a mapping or pairs, encoded, or a str or bytes as it is,
    as requests takes them."""
    if isinstance(params, bytes):
        try: return params.decode("ascii")
        except UnicodeDecodeError:
            raise InvalidRequestError("params as bytes must be ASCII; pass a str or a dict", kind="invalid_request") from None
    if isinstance(params, str): return params
    if not hasattr(params, "items") and not hasattr(params, "__iter__"):  # requests takes any pairs
        raise InvalidRequestError(f"params must be a dict, a list of (name, value) pairs, or a str; got "
                                  f"{type(params).__name__}", kind="invalid_request")
    return _urlencode("params", params)


class _ProfileValue(str):
    """A default header value of the profile rather than one the caller set."""
    __slots__ = ()


def _hostFirst(order: Sequence[str]) -> list[str]:
    """A header order with Host first, as the HTTP/1.1 request line's next field."""
    return [*(() if any(k.lower() == "host" for k in order) else ("Host",)), *order]

# the headers a redirect that makes a request GET drops (native fhttp client.go)
_REDIRECT_DROPPED = frozenset({"content-type", "content-encoding", "content-language", "content-location",
                               "content-length", "transfer-encoding", "origin"})

def _buildPayload(sessionId: str, *, method: str, url: str, params: Any, headers: dict[str, str],
                  header_order: Sequence[str] | None, body: str | bytes | _Upload | None, byteRequest: bool,
                  cookies: dict[str, str], flags: dict[str, bool], timeouts: TimeoutConfig,
                  proxy: str | None, allow_redirects: bool, host_override: str | None,
                  identifier: str, random_tls_extension_order: bool, verify: bool, ca_id: str | None,
                  disable_session_tickets: bool, server_name_overwrite: str | None,
                  tls_resumption: bool | None,
                  local_address: str | None, custom: dict[str, Any] | None,
                  request_header_order: Sequence[str] | None, udp_proxy: str | None = None,
                  want_fingerprint: bool = False, header_style: str = "raw",
                  keep_alpn: bool = False) -> dict[str, Any]:
    requestUrl = url
    query = _query(params) if params else ""  # as before, and as requests: an empty or false value adds nothing
    if query:  # before the fragment, which is not sent, as requests puts it
        base, hash, fragment = url.partition("#")
        # after an empty query ("p?") none, as requests joins them; "p?a?" has the query "a?"
        joint = "&" if base.partition("?")[2] else "" if "?" in base else "?"
        requestUrl = base + joint + query + hash + fragment
    order = list(request_header_order) if request_header_order is not None else (list(header_order) if header_order is not None else list(headers))
    # HTTP/1.1: Host first, as every browser and client sends it (the transport put it
    # last when the order did not name it); HTTP/2 and HTTP/3 carry it as :authority
    if header_style not in _LAYER_STYLES:
        named = [k for k in order if isinstance(k, str) and k.lower() == "host"]
        if not named:
            order.insert(0, "Host")
        elif request_header_order is None and header_order is None:
            # a Host header set by the user, without an order naming it: still first
            order = named[:1] + [k for k in order if k not in named]
    payload: dict[str, Any] = {"requestMethod": method.upper(), "requestUrl": requestUrl,
        "tlsClientIdentifier": identifier, "sessionId": sessionId, "headers": headers,
        "headerOrder": order, "requestBody": body,
        "requestCookies": [{"name": key, "value": value} for key, value in cookies.items()],
        # timeoutMilliseconds only caps the session's dialers (fixed when the Go session is
        # built); the per-request limits below are enforced through the request context.
        # A constant: derived from the first request's connect timeout, it would cut later requests
        # (and timeout=None) at 30 s while opening a connection
        "timeoutMilliseconds": _DIAL_LIMIT_MS,
        "totalTimeoutMilliseconds": _ms(timeouts.total), "connectTimeoutMilliseconds": _ms(timeouts.connect),
        "readTimeoutMilliseconds": _ms(timeouts.read), "writeTimeoutMilliseconds": _ms(timeouts.write),
        "followRedirects": allow_redirects,
        "insecureSkipVerify": not verify, "isByteRequest": byteRequest, "isByteResponse": True,
        "withCustomCookieJar": True, "withRandomTLSExtensionOrder": random_tls_extension_order,
        "forceHttp1": flags["forceHttp1"], "disableHttp3": flags["disableHttp3"],
        "withProtocolRacing": flags["withProtocolRacing"], "disableSessionTickets": disable_session_tickets}
    if isinstance(body, _Upload):
        payload["requestBody"], payload["uploadId"], payload["uploadLength"] = None, body.id, body.length
    if tls_resumption is not None: payload["tlsResumption"] = tls_resumption
    if ca_id is not None: payload["caId"] = ca_id
    if header_style in _LAYER_STYLES: payload["headerStyle"] = header_style
    if header_style == "urlconnection": payload["defaultUserAgent"] = dalvik_user_agent(identifier)
    if keep_alpn: payload["keepAlpn"] = True
    if proxy is not None: payload["proxyUrl"] = proxy
    if udp_proxy is not None: payload["udpProxyUrl"] = udp_proxy
    if want_fingerprint: payload["withFingerprint"] = True
    if host_override is not None: payload["requestHostOverride"] = host_override
    if server_name_overwrite is not None: payload["serverNameOverwrite"] = server_name_overwrite
    if local_address is not None: payload["localAddress"] = local_address
    if custom is not None: payload["customTlsClient"] = custom
    return payload


def _parseResponse(result: dict[str, Any], requestUrl: str, elapsed: float) -> Response:
    body = result.get("body") or b""
    if not isinstance(body, bytes):  # base64 (tamamo_call)
        if body.startswith("data:") and ";base64," in body: body = body.split(";base64,", 1)[1]
        body = base64.b64decode(body)
    history = [_historyResponse(item) for item in result.get("history") or ()]
    return Response(int(result.get("status", 0)), result.get("headers") or {},
                    result.get("cookies") or {}, body,
                    result.get("target", requestUrl), result.get("usedProtocol", ""), history, elapsed)


def _historyResponse(item: dict[str, Any]) -> Response:
    """One followed redirect: status, headers, its Set-Cookie values and body (``b""``
    when the body was larger than 64 KiB)."""
    body = item.get("body")
    response = Response(int(item.get("status", 0)), item.get("headers") or {}, item.get("cookies") or {},
                        base64.b64decode(body) if body else b"", item.get("url", ""),
                        item.get("usedProtocol", ""), [], float(item.get("elapsed") or 0.0))
    response._method = item.get("method")
    return response


# IANA ids -> upstream mapper names (tls-client mapper.go; utls u_common.go for the
# Kyber drafts). The mapper silently skips names it does not know, so unknown values
# are rejected here instead of disappearing from the hello.
_CURVE_NAMES = {23: "P256", 24: "P384", 25: "P521", 29: "X25519", 4588: "X25519MLKEM768",
    0x6399: "X25519Kyber768", 0xFE30: "X25519Kyber512D", 0xFE31: "X25519Kyber768Old",
    0xFE32: "P256Kyber768"}
_VERSION_NAMES = {772: "1.3", 771: "1.2", 770: "1.1", 769: "1.0"}
_CERT_COMPRESSION_NAMES = {1: "zlib", 2: "brotli", 3: "zstd"}  # RFC 8879


def _isGrease(value: int) -> bool:
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF  # RFC 8701


def _mapperName(option: str, value: Any, names: dict[int, str]) -> str:
    """One value of a custom-JA3 list option as the upstream mapper name: the name
    itself, or the numeric id (int, decimal or 0x-hex string); GREASE values -> GREASE."""
    known = set(names.values())
    if option != "cert_compression_algos": known.add("GREASE")
    number = None
    if isinstance(value, int) and not isinstance(value, bool):
        number = value
    elif isinstance(value, str):
        if value in known: return value
        text = value.strip()
        try: number = int(text, 16) if text.lower().startswith("0x") else int(text) if text.isdigit() else None
        except ValueError: number = None
    if number is not None:
        if option != "cert_compression_algos" and 0 <= number <= 0xFFFF and _isGrease(number): return "GREASE"
        if number in names: return names[number]
    raise SessionConfigurationError(
        f"{option}: unsupported value {value!r}; use one of {', '.join(sorted(known))} or its numeric id")


def _normalizeCurveName(value):
    return _mapperName("key_share_curves", value, _CURVE_NAMES)


def _normalizeVersionName(value):
    return _mapperName("supported_versions", value, _VERSION_NAMES)

_H2_SETTING_IDS = {"HEADER_TABLE_SIZE": 1, "ENABLE_PUSH": 2, "MAX_CONCURRENT_STREAMS": 3,
                   "INITIAL_WINDOW_SIZE": 4, "MAX_FRAME_SIZE": 5, "MAX_HEADER_LIST_SIZE": 6,
                   "ENABLE_CONNECT_PROTOCOL": 8, "NO_RFC7540_PRIORITIES": 9}


_CUSTOM_OPTION_NAMES = {"supportedSignatureAlgorithms": "supported_signature_algorithms",
                        "keyShareCurves": "key_share_curves", "supportedVersions": "supported_versions",
                        "alpnProtocols": "alpn_protocols", "alpsProtocols": "alps_protocols",
                        "certCompressionAlgos": "cert_compression_algos",
                        "trustAnchorsPayload": "trust_anchors_payload", "h2Settings": "h2_settings",
                        "h2SettingsOrder": "h2_settings_order", "connectionFlow": "connection_flow",
                        "pseudoHeaderOrder": "pseudo_header_order", "priorityFrames": "priority_frames",
                        "headerPriority": "header_priority"}


def _h2SettingName(value: Any) -> str:
    """An HTTP/2 setting as the native layer reads it: a name (RFC 9113, upstream's
    UNKNOWN_SETTING_<id>) or the numeric id. Unknown names raise SessionConfigurationError."""
    if isinstance(value, bool): raise SessionConfigurationError(f"h2 setting {value!r}: expected a name or an id")
    if isinstance(value, int): number = value
    else:
        text = str(value).strip()
        if text.upper() in _H2_SETTING_IDS: return text.upper()
        digits = text.upper().removeprefix("UNKNOWN_SETTING_")
        try: number = int(digits, 0)
        except ValueError:
            raise SessionConfigurationError(f"unknown HTTP/2 setting {value!r}; use one of "
                                            f"{', '.join(_H2_SETTING_IDS)} or a numeric id") from None
    if not 0 < number <= 0xFFFF: raise SessionConfigurationError(f"HTTP/2 setting id {value!r} out of range 1..65535")
    return str(number)


def _h2Settings(settings: _H2SettingsArg | None, order: Sequence[Any] | None) -> tuple[dict[str, int] | None, list[str] | None]:
    resolved = None
    if settings is not None:
        resolved = {}
        for key, value in settings.items():
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
                raise SessionConfigurationError(f"HTTP/2 setting {key!r}: value must be an int 0..2**32-1")
            resolved[_h2SettingName(key)] = value
    if order is None:
        # the native side keeps settings in a map: without an explicit order the frame
        # order would be random; the dict order is what the caller wrote
        return resolved, list(resolved) if resolved else None
    return resolved, [_h2SettingName(key) for key in order]


def _trustAnchorsHex(value: Any, ja3: str | None) -> str | None:
    """trust_anchors_payload (bytes or hex) -> hex of the trust_anchors extension (0xca34) data."""
    if value is None: return None
    if isinstance(value, (bytes, bytearray)): data = bytes(value)
    elif isinstance(value, str):
        try: data = bytes.fromhex(value.replace(":", "").replace(" ", ""))
        except ValueError: raise SessionConfigurationError("trust_anchors_payload must be bytes or a hex string") from None
    else: raise SessionConfigurationError("trust_anchors_payload must be bytes or a hex string")
    if len(data) < 2 or int.from_bytes(data[:2], "big") != len(data) - 2:
        raise SessionConfigurationError("trust_anchors_payload must be a TrustAnchorIdentifier list: "
                                        "a 2-byte length followed by that many bytes")
    extensions = ja3.split(",")[2].split("-") if ja3 and ja3.count(",") >= 2 else []
    if ja3 and "51764" not in extensions:
        raise SessionConfigurationError("trust_anchors_payload needs extension 51764 (trust_anchors) in ja3_string")
    return data.hex()


# JA3 = TLSVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats. upstream
# ja3.go (stringToSpec) indexes the five fields unchecked (a shorter string panicked the
# native library) and parses each dash-separated value with strconv.ParseUint(s, 10, 16)
# (point formats: ParseUint(s, 10, 8)); ParseUint("") fails, so only the curve and point
# format fields may be empty. The version is not parsed upstream; checked the same way.
# native/customja3.go validateJa3String applies the same rules (same messages).
_JA3_FIELDS = (("TLSVersion", 0xFFFF, False), ("Ciphers", 0xFFFF, False), ("Extensions", 0xFFFF, False),
               ("EllipticCurves", 0xFFFF, True), ("EllipticCurvePointFormats", 0xFF, True))
_JA3_DECIMAL = re.compile(r"[0-9]+")


def _checkJa3(value: Any) -> str:
    """ja3_string in the form upstream's parser takes; anything else raises
    SessionConfigurationError at construction instead of failing on the first request.
    Extension ids without an implementation are still reported by the first request."""
    if not isinstance(value, str):
        raise SessionConfigurationError(f"ja3_string must be a str, not {type(value).__name__}")
    if not value:
        raise SessionConfigurationError("ja3_string must not be empty (omit it for a client_identifier session)")
    fields = value.split(",")
    if len(fields) != len(_JA3_FIELDS):
        raise SessionConfigurationError(f"ja3_string must have {len(_JA3_FIELDS)} comma-separated fields "
                                        f"({','.join(name for name, _, _ in _JA3_FIELDS)}), got {len(fields)}")
    for number, (field, (name, limit, optional)) in enumerate(zip(fields, _JA3_FIELDS), 1):
        where = f"ja3_string field {number} ({name})"
        if not field:
            if optional: continue
            raise SessionConfigurationError(f"{where} must not be empty")
        for item in field.split("-") if number > 1 else [field]:
            if not item: raise SessionConfigurationError(f"{where}: empty value in {field!r}")
            if not _JA3_DECIMAL.fullmatch(item):
                raise SessionConfigurationError(f"{where}: {item!r} is not a decimal number")
            if int(item) > limit: raise SessionConfigurationError(f"{where}: {item} out of range 0..{limit}")
    return value


def _normalizeHexU16(value):
    # upstream ja3.go: strconv.ParseUint(s, 16, 16) — hex WITHOUT 0x prefix.
    # decimal ja3 strings ("1027") vs hex strings ("0403") are disambiguated:
    # leading zero or hex letters -> hex as-is; all digits without leading zero
    # -> decimal converted to hex ("1027" -> "403").
    if isinstance(value, int): return "%x" % value
    if not isinstance(value, str): return str(value)
    if value.lower().startswith("0x"): return value[2:]  # upstream parses hex without the prefix
    stripped = value
    if stripped.isdigit() and len(stripped) < 5 and stripped[0] != "0":
        return "%x" % int(stripped)
    return value


_PSEUDO = {":method": ":method", ":authority": ":authority", ":scheme": ":scheme", ":path": ":path"}
_PSEUDO.update({name[1:]: name for name in list(_PSEUDO)})
_PSEUDO.update({name[1]: name for name in list(_PSEUDO.values())})


def _pseudoOrder(order: Sequence[str] | None) -> list[str] | None:
    """The four request pseudo-headers in the wire order (":method", "method" or "m").
    A partial or misspelled list raises SessionConfigurationError."""
    if order is None: return None
    resolved = [_PSEUDO.get(str(name).strip().lower(), "") for name in order]
    if "" in resolved or sorted(set(resolved)) != sorted(set(_PSEUDO.values())) or len(resolved) != 4:
        raise SessionConfigurationError(f"pseudo_header_order {list(order)!r}: list all four of "
                                        f":method, :authority, :scheme, :path once")
    return resolved


_SIGALG_NAMES = frozenset({"PKCS1WithSHA256", "PKCS1WithSHA384", "PKCS1WithSHA512", "PSSWithSHA256", "PSSWithSHA384",
                           "PSSWithSHA512", "ECDSAWithP256AndSHA256", "ECDSAWithP384AndSHA384",
                           "ECDSAWithP521AndSHA512", "PKCS1WithSHA1", "ECDSAWithSHA1", "Ed25519", "SHA224_RSA",
                           "SHA224_ECDSA"})


def _sigAlg(value: Any) -> str:
    """A signature scheme: upstream name, int id, hex string ("0403", "0x0403") or decimal."""
    normalized = _normalizeHexU16(value)
    if normalized in _SIGALG_NAMES: return normalized
    try: number = int(normalized, 16)
    except ValueError: number = -1
    if not 0 <= number <= 0xFFFF:
        raise SessionConfigurationError(f"unknown signature algorithm {value!r}; use a name "
                                        f"({', '.join(sorted(_SIGALG_NAMES))}) or the IANA id")
    return normalized


class _RequestHandle:
    """One native request: its id (for tamamo_cancel) and the cancel/complete race."""
    __slots__ = ("id", "_lock", "cancelled", "done")

    def __init__(self) -> None:
        self.id = uuid.uuid4().hex
        self._lock = threading.Lock()
        self.cancelled = self.done = False

    def cancel(self) -> bool:
        """Cancel natively, once; False when the result was already accepted."""
        with self._lock:
            if self.done: return False
            if self.cancelled: return True  # a second tamamo_cancel would leave a tombstone
            self.cancelled = True
        _cancelNative(self.id)
        return True

    def drop(self) -> None:
        """The native call is over and its result unwanted: cancelled without tamamo_cancel."""
        with self._lock:
            if not self.done: self.cancelled = True

    def complete(self) -> bool:
        """Accept the native result; False when the request was cancelled meanwhile."""
        with self._lock:
            if self.cancelled: return False
            self.done = True
            return True


def _closeLate(result: Any) -> None:
    """A response or WebSocket that arrived after its call was cancelled: closed."""
    if isinstance(result, Response): result.close()
    elif hasattr(result, "_finish") and hasattr(result, "_native"): result._finish(1006, "")  # a WebSocket


def _finishSteps(steps: Generator[Any, Any, Any], outcome: Any) -> Any:
    """Resume a generator of steps (_Core._requestSteps) with the native call's outcome: a
    result is sent in, an exception thrown in; returns what the generator returns."""
    try:
        if isinstance(outcome, BaseException): steps.throw(outcome)
        else: steps.send(outcome)
    except StopIteration as stop: return stop.value
    steps.close()
    raise RuntimeError("request steps yielded twice")


def _checkedOutcome(outcome: Any, payload: dict[str, Any]) -> Any:
    """A native async result as _call would return or raise it, the exception returned."""
    if isinstance(outcome, BaseException): return outcome
    try: return _checked(outcome, payload)
    except BaseException as exc: return exc


def _discardLate(future: Any) -> None:
    """Done-callback for a request whose awaiting task was cancelled: release a late stream."""
    if future.cancelled(): return
    if future.exception() is None: _closeLate(future.result())


class _Core:
    """Transport + cookie state shared by Session and AsyncSession."""
    def __init__(self, *, client_identifier: ClientIdentifier | str | None = None, client_os: ClientOs | str | None = None,
                 random_tls_extension_order: bool = True, http_version: _HttpVersionArg = "auto",
                 proxy: str | None = None, timeout: _TimeoutArg = 30,
                 header_order: Sequence[str] | None = None, headers: _HeadersArg = None,
                 cookies: _CookiesArg = None,
                 verify: bool | str | os.PathLike[str] = True, cert: _CertArg = None,
                 force_http1: bool = False, disable_http3: bool = False, disable_session_tickets: bool = False,
                 tls_resumption: bool | None = None, server_name_overwrite: str | None = None, local_address: str | None = None,
                 resolve: Mapping[str, str | Sequence[str]] | None = None, dns: str | None = None,
                 tcp_syn: str | None = None,
                 ja3_string: str | None = None, supported_signature_algorithms: Sequence[str | int] | None = None,
                 key_share_curves: Sequence[str | int] | None = None, supported_versions: Sequence[str | int] | None = None,
                 alpn_protocols: Sequence[str] | None = None, alps_protocols: Sequence[str] | None = None,
                 cert_compression_algos: Sequence[str | int] | None = None, trust_anchors_payload: bytes | str | None = None,
                 h2_settings: _H2SettingsArg | None = None, h2_settings_order: Sequence[str | int] | None = None,
                 connection_flow: int = 0, pseudo_header_order: Sequence[str] | None = None,
                 priority_frames: Sequence[Mapping[str, Any]] | None = None,
                 header_priority: Mapping[str, Any] | None = None,
                 fill_custom_with_chrome_defaults: bool = True,
                 tls_extension_order: Sequence[int] | None = None,
                 ech_config_list: bytes | None = None,
                 grease: bool | None = None,
                 psk_mode: Literal["psk", "no_psk"] | None = None,
                 udp_proxy: str | None = None,
                 proxy_auth: _ProxyAuthArg = "basic", proxy_verify: bool | str | os.PathLike[str] | None = None,
                 proxy_cert: _CertArg = None,
                 trust_env: bool = True, no_proxy: str | Sequence[str] | None = None,
                 key_share_data: Mapping[int, bytes] | None = None,
                 header_style: HeaderStyle | str | None = None,
                 keep_alpn: bool = False,
                 max_content_size: int | None = None, retries: int | Retry | None = 0) -> None:
        # explicit options as passed (Session.export_profile)
        self._options = {name: value for name, value in locals().items()
                         if name != "self" and value is not _CORE_DEFAULTS.get(name, _MISSING)
                         and value != _CORE_DEFAULTS.get(name, _MISSING)}
        # malformed JA3: rejected here, not by the first request (it crashed the native library)
        if ja3_string is not None: _checkJa3(ja3_string)
        try:
            self.client_identifier = validate(client_identifier)
            self.client_os = validate_os(client_os, self.client_identifier)
            # ja3 sessions have no profile: raw unless header_style says otherwise
            self.header_style = resolve_header_style("" if ja3_string else self.client_identifier, header_style)
        except ValueError as exc: raise SessionConfigurationError(str(exc)) from exc
        self.keep_alpn = bool(keep_alpn)
        direct = proxy == ""  # proxy="": direct connections, the environment not read
        proxy = _proxyUrl(proxy) or None
        udp_proxy = _proxyUrl(udp_proxy, "udp_proxy") or None
        if isinstance(alpn_protocols, str): alpn_protocols = [alpn_protocols]
        # the proxy is checked per request: through a proxy without UDP, an HTTP/3 session
        # still sends its http:// requests
        _checkProtocol(http_version=_version(http_version), force_http1=force_http1, disable_http3=disable_http3,
                       keep_alpn=self.keep_alpn, udp_proxy=udp_proxy, proxy=None,
                       alpn=list(alpn_protocols) if alpn_protocols is not None else None)
        _checkClientProtocol(_version(http_version), self.client_identifier if ja3_string is None else "", self.header_style)
        self.random_tls_extension_order = random_tls_extension_order
        self.http_version = _version(http_version)
        self.proxy, self.verify = proxy, verify
        self._caId = _verify(verify)
        # not bool(verify): a path object may be false and must not turn the check off
        self._verifyOn = verify if isinstance(verify, bool) else True
        self.cert, self._certId = cert, _certFile(cert, "cert")
        self.proxy_auth = _proxyAuth(proxy_auth)
        self.proxy_verify = proxy_verify
        self._proxyVerify, self._proxyCaId = _proxyVerify(proxy_verify)
        self.proxy_cert, self._proxyCertId = proxy_cert, _certFile(proxy_cert, "proxy_cert")
        self.trust_env = bool(trust_env)
        self.no_proxy = no_proxy
        # the environment as it is now: http_proxy / https_proxy / all_proxy and NO_PROXY,
        # unless proxy= is given ("" included) or trust_env=False; no_proxy= wins over NO_PROXY
        readEnv = self.trust_env and proxy is None and not direct
        self._envProxies, envNoProxy = _environProxies() if readEnv else ({}, NoProxy(None))
        self._noProxy = _noProxy(no_proxy) if no_proxy is not None else envNoProxy
        self.timeout = _timeoutConfig(timeout)
        if max_content_size is not None and (isinstance(max_content_size, bool) or not isinstance(max_content_size, int) or max_content_size < 1):
            raise SessionConfigurationError("max_content_size must be a positive int (bytes) or None")
        self.max_content_size = max_content_size
        self.retries = _retryPolicy(retries)
        self.force_http1, self.disable_http3, self.disable_session_tickets = force_http1, disable_http3, disable_session_tickets
        if tls_resumption is not None and not isinstance(tls_resumption, bool):
            raise SessionConfigurationError("tls_resumption must be True, False or None (the profile's default)")
        if tls_resumption and disable_session_tickets:
            raise SessionConfigurationError("tls_resumption=True cannot be combined with disable_session_tickets=True")
        self._tls_resumption_option = tls_resumption
        self.server_name_overwrite, self.local_address = server_name_overwrite, local_address
        self.resolve, self.dns = _resolveMap(resolve), _dnsServer(dns)
        self.tcp_syn = _tcpSyn(tcp_syn, identifier=None if ja3_string else self.client_identifier,
                               client_os=self.client_os)
        if self.tcp_syn is not None and proxy: raise SessionConfigurationError(_SYN_PROXY)
        # advanced ClientHello controls (iOS CFNetwork-class fingerprints)
        if tls_extension_order is not None:
            if ja3_string is None: raise SessionConfigurationError("tls_extension_order requires ja3_string")
            if not all(isinstance(x, int) and 0 <= x <= 65535 for x in tls_extension_order):
                raise SessionConfigurationError("tls_extension_order must be ints 0..65535")
        if ech_config_list is not None:
            if ja3_string is None: raise SessionConfigurationError("ech_config_list requires ja3_string")
            ech_config_list = bytes(ech_config_list)
            # ECHConfigList: 2-byte length, then the configs (draft-ietf-tls-esni)
            if len(ech_config_list) < 2 or int.from_bytes(ech_config_list[:2], "big") != len(ech_config_list) - 2:
                raise SessionConfigurationError("ech_config_list must be a serialized ECHConfigList (2-byte length prefix)")
            ja3Parts = ja3_string.split(",")
            if len(ja3Parts) < 3 or "65037" not in ja3Parts[2].split("-"):
                raise SessionConfigurationError("ech_config_list needs extension 65037 (encrypted_client_hello) in ja3_string")
            if _version(http_version) == "3":
                raise SessionConfigurationError("ech_config_list works over TCP only (HTTP/1.1, HTTP/2), not with http_version='3'")
        if grease is not None and ja3_string is None:
            raise SessionConfigurationError("grease requires ja3_string")
        if psk_mode is not None:
            if psk_mode not in ("psk", "no_psk"):
                raise SessionConfigurationError("psk_mode must be 'psk' or 'no_psk'")
            if ja3_string is None: raise SessionConfigurationError("psk_mode requires ja3_string")
        if udp_proxy is not None and not udp_proxy.lower().startswith(("socks5://", "socks5h://")):
            raise SessionConfigurationError("udp_proxy must be a socks5:// proxy (QUIC goes through its UDP ASSOCIATE)")
        self.tls_extension_order = list(tls_extension_order) if tls_extension_order else None
        self.ech_config_list = ech_config_list
        self.grease = grease
        self.psk_mode = psk_mode
        self.udp_proxy = udp_proxy
        # mimic path: pre-captured key share bytes per curve id (int group -> raw bytes)
        if key_share_data is not None:
            if ja3_string is None: raise SessionConfigurationError("key_share_data requires ja3_string")
            self.key_share_data: dict[int, bytes] | None = {int(group): bytes(data) for group, data in key_share_data.items()}
        else:
            self.key_share_data = None
        self.last_fingerprint: dict[str, Any] | None = None
        # session.headers starts as the profile+OS default set; dict(=) keeps insertion order,
        # which is exactly the wire header order when no explicit header_order is given
        self.headers = Headers(default_headers(self.client_identifier, self.client_os, self.header_style))
        # the profile's own Priority (Safari 18+, Chrome on iOS) is marked, so that a
        # request can tell it from one the caller set, even to the same value
        self._profilePriority = False
        for key, value in list(self.headers.items()):
            if key.lower() == "priority" and isinstance(value, str):
                self.headers[key], self._profilePriority = _ProfileValue(value), True
        if headers: self.headers.update(headers)
        self.header_order: list[str] | None = list(header_order) if header_order else None
        self.cookies = cookies if isinstance(cookies, CookieJar) else CookieJar(cookies)
        self.custom: dict[str, Any] | None = None
        # upstream's ja3 mapper expects named/hex strings; accept ints and
        # decimal/hex numbers from curl_cffi-style calls and normalize them
        keyShareCurves = [_normalizeCurveName(v) for v in key_share_curves] if key_share_curves is not None else None
        supportedVersions = [_normalizeVersionName(v) for v in supported_versions] if supported_versions is not None else None
        sigAlgs = [_sigAlg(v) for v in supported_signature_algorithms] if supported_signature_algorithms is not None else None
        h2Resolved, h2OrderResolved = _h2Settings(h2_settings, h2_settings_order)
        customData = {"ja3String": ja3_string, "supportedSignatureAlgorithms": sigAlgs,
            "keyShareCurves": keyShareCurves, "supportedVersions": supportedVersions,
            "alpnProtocols": alpn_protocols, "alpsProtocols": alps_protocols,
            "certCompressionAlgos": [_mapperName("cert_compression_algos", v, _CERT_COMPRESSION_NAMES)
                                     for v in cert_compression_algos] if cert_compression_algos is not None else None,
            "trustAnchorsPayload": _trustAnchorsHex(trust_anchors_payload, ja3_string),
            "h2Settings": h2Resolved, "h2SettingsOrder": h2OrderResolved, "connectionFlow": connection_flow,
            "pseudoHeaderOrder": _pseudoOrder(pseudo_header_order), "priorityFrames": priority_frames,
            "headerPriority": header_priority}
        customData = {key: value for key, value in customData.items() if value is not None and value != 0}
        if ja3_string:
            if client_identifier is not None: raise SessionConfigurationError("ja3_string cannot be combined with client_identifier")
            # what the ja3 and the explicit options leave open (extension contents, HTTP/2,
            # HTTP/3) comes from this Chrome profile; False = generic values only
            if fill_custom_with_chrome_defaults: customData["chromeDefaultsProfile"] = Profiles.LATEST_CHROME
            if self.tls_extension_order: customData["tlsExtensionOrder"] = self.tls_extension_order
            if self.ech_config_list is not None:
                customData["echConfigList"] = base64.b64encode(self.ech_config_list).decode("ascii")
            if self.grease is not None: customData["grease"] = self.grease
            if self.psk_mode is not None: customData["pskMode"] = self.psk_mode
            if self.key_share_data:
                customData["keyShareData"] = {str(group): base64.b64encode(data).decode("ascii")
                                              for group, data in self.key_share_data.items()}
            self.client_identifier = ""
            self.custom = customData
        elif customData:  # connection_flow included: without ja3_string it would be silently ignored
            raise SessionConfigurationError(f"{', '.join(_CUSTOM_OPTION_NAMES.get(k, k) for k in customData)} "
                                            "require ja3_string")
        # resumption: the profile's default unless given; a ja3_string session follows its
        # JA3 (pre_shared_key, 41, in the extension list) unless given
        option = self._tls_resumption_option
        self.tls_resumption: bool | None = (False if disable_session_tickets else option if option is not None
                                            else None if self.custom is not None
                                            else resumes_by_default(self.client_identifier))
        self._sessionId = str(uuid.uuid4())
        self._closed = False
        self._configMark = self._transportMark()
        self._state = threading.Condition()
        self._inflight: dict[str, _RequestHandle] = {}
        self._streams: "weakref.WeakSet[_NativeStream]" = weakref.WeakSet()
        self._proxySessions: set[str] = set()
        # a session dropped without close() releases its native connections when collected
        self._liveIds: dict[str, Any] = {"main": self._sessionId, "proxies": self._proxySessions}
        self._forgotten = weakref.finalize(self, _closeForgotten, self._liveIds)
        self._forgotten.atexit = False  # the process is ending anyway

    # -- transport identity -------------------------------------------------
    def _withConnectOptions(self, payload: dict[str, Any]) -> None:
        """resolve=, dns= and tcp_syn= into a request's payload (they shape how the native
        session connects)."""
        if self.resolve: payload["resolve"] = self.resolve
        if self.dns: payload["dns"] = self.dns
        if self.tcp_syn: payload["tcpSyn"] = self.tcp_syn

    def _transportMark(self) -> tuple[Any, ...]:
        return (self.client_identifier, self.random_tls_extension_order, self.http_version, self.proxy,
                self._verifyOn, self._caId, self.force_http1, self.disable_http3, self.disable_session_tickets, self.tls_resumption,
                self.server_name_overwrite, self.local_address, json.dumps(self.resolve, sort_keys=True), self.dns, self.tcp_syn,
                self.grease, self.psk_mode,
                tuple(self.tls_extension_order or ()), self.ech_config_list, self.udp_proxy,
                self.header_style, self.keep_alpn, json.dumps(self.custom, sort_keys=True),
                self.proxy_auth, self._proxyVerify, self._proxyCaId, self._certId, self._proxyCertId)

    def _markIfChanged(self) -> str | None:
        mark = self._transportMark()
        if mark != self._configMark:
            self._configMark = mark
            oldId, self._sessionId = self._sessionId, str(uuid.uuid4())
            self._liveIds["main"] = self._sessionId
            return oldId
        return None

    def _retire(self, force: bool = False) -> list[str]:
        """Native session ids to close: the old main id after a transport change (or always
        with force=True) plus every per-request-proxy session derived from it."""
        oldId = self._markIfChanged()
        if oldId is None and force: oldId, self._sessionId = self._sessionId, str(uuid.uuid4())
        if oldId is None: return []
        with self._state:
            derived, self._proxySessions = list(self._proxySessions), set()
            self._liveIds.update(main=self._sessionId, proxies=self._proxySessions)
        return [oldId, *derived]

    def _route(self, url: str, proxy: str | None) -> tuple[str | None, str | None]:
        """The proxy of a request to ``url`` and the environment variable it comes from:
        the request's proxy= ("" = direct), else the session's proxy= or the environment's
        proxy for the URL's scheme, unless no_proxy (NO_PROXY) names the host. The okhttp
        style reads the host as HttpUrl does (_httpUrl), as its redirects do (native/route.go)."""
        if proxy is not None: return _proxyUrl(proxy), None
        if self.header_style == "okhttp" and isinstance(url, str): url = _httpUrl(url)
        chosen, source = self.proxy, None
        if chosen is None and self._envProxies:
            try: scheme = urlsplit(url).scheme.lower() if isinstance(url, str) else ""
            except ValueError: scheme = ""  # the request raises InvalidRequestError
            scheme = {"ws": "http", "wss": "https"}.get(scheme, scheme)
            entry = self._envProxies.get(scheme) or self._envProxies.get("all")
            if entry is not None: chosen, source = entry
        if chosen and self._noProxy and isinstance(url, str) and self._noProxy.matches(url): return None, None
        return chosen or None, source

    def _redirectRoutes(self, proxy: str | None = None) -> dict[str, Any] | None:
        """The rules of _route() for the native side, which routes every redirect hop by
        its URL, as requests, httpx and curl do (native/route.go): the proxies, no_proxy,
        and of each route the rules can choose its session, the flags of that session, and
        the reason the route cannot carry an https:// hop. None when every URL takes the
        same route and that route carries every hop. proxy: the request's proxy=, which
        carries every hop."""
        tlsSource: tuple[str, str] | None = None  # (proxy, variable) that https:// hops take
        noProxy = self._noProxy.payload()
        if proxy is not None:
            proxies = {"all": _proxyUrl(proxy)} if proxy else {}
            noProxy = {"everything": False, "rules": []}
        elif self._noProxy.everything:
            proxies = {}  # no_proxy="*": every URL goes direct
        elif self.proxy is not None:
            proxies = {"all": self.proxy}
        else:
            proxies = {scheme: url for scheme, (url, _) in self._envProxies.items() if url}
            tlsSource = self._envProxies.get("https") or self._envProxies.get("all")
        if not proxies: return None  # direct: QUIC goes everywhere
        routes: set[str | None] = set(proxies.values())
        if proxy is None and (self._noProxy or ("all" not in proxies and not {"http", "https"} <= proxies.keys())):
            routes.add(None)
        httpVer = _version(self.http_version)
        table: dict[str, Any] = {}
        for route in routes:
            entry: dict[str, Any] = {"sessionId": self._sessionIdFor(route), "flags": _transportFlags(
                httpVer, force_http1=self.force_http1, disable_http3=self.disable_http3,
                header_style=self.header_style, quic=_carriesQuic(route, self.udp_proxy))}
            try:
                if self.tcp_syn is not None and route: raise SessionConfigurationError(_SYN_PROXY)
                _checkProtocol(http_version=httpVer, force_http1=self.force_http1,
                               disable_http3=self.disable_http3, keep_alpn=self.keep_alpn,
                               udp_proxy=self.udp_proxy, proxy=route, alpn=None)
            except SessionConfigurationError as exc:  # the hops that meet it are https:// ones
                source = tlsSource[1] if tlsSource is not None and tlsSource[0] == route else None
                entry["error"] = f"{exc} (the proxy comes from {source}; trust_env=False ignores it)" if source else str(exc)
            table[route or ""] = entry
        if len(routes) == 1 and "error" not in next(iter(table.values())): return None
        return {"proxies": proxies, "noProxy": noProxy, "routes": table}

    def _sessionIdFor(self, proxy: str | None) -> str:
        # a Go session keeps the proxy it was built with: a per-request proxy override gets its
        # own native session instead of silently reusing the session's proxy (or direct route)
        if proxy == self.proxy: return self._sessionId
        derived = f"{self._sessionId}~{hashlib.sha256(str(proxy).encode()).hexdigest()[:16]}"
        with self._state: self._proxySessions.add(derived)
        return derived

    def _checkOpen(self) -> None:
        if self._closed: raise SessionConfigurationError("session is closed")

    # -- one request, blocking --------------------------------------------
    def _headerOrder(self, requested: Sequence[str] | None, headers: Headers, method: str = "GET",
                     added: Sequence[str] = ()) -> Sequence[str] | None:
        """Wire order of one request: ``header_order=`` of the request or the session, else
        for Firefox-family, Safari 18+, URLSession and Chromium profiles the client's own
        slots (profiles.header_slots), else the order the headers were set (None). ``added``:
        headers the transport adds (a Cookie), for the profiles whose order depends on the
        set of headers."""
        if requested is not None or self.header_order is not None: return requested
        if self.custom is not None or self.header_style in _LAYER_STYLES: return None
        dest = next((v for k, v in headers.items() if k.lower() == "sec-fetch-dest" and isinstance(v, str)), None)
        slots = header_slots(self.client_identifier, method, self.client_os, [*headers, *added], dest)
        if slots is None: return None
        known = set(slots)
        rest = [name for name in headers if name.lower() not in known]
        if "connection" in known and not self.client_identifier.startswith(("firefox_", "tor_")) \
                and chromium_major(self.client_identifier) is None:
            # Safari and URLSession end an HTTP/1.1 request with Connection, after any header
            return [*(n for n in slots if n != "connection"), *rest, "connection"]
        return [*slots, *rest]

    def _h1HeaderOrder(self, requested: Sequence[str] | None, headers: Headers, method: str = "GET",
                       added: Sequence[str] = ()) -> list[str] | None:
        """Wire order of one request over HTTP/1.1 where the client's differs from its
        _headerOrder() with Host first (profiles.h1_header_slots), else None."""
        if requested is not None or self.header_order is not None: return None
        if self.custom is not None or self.header_style in _LAYER_STYLES: return None
        slots = h1_header_slots(self.client_identifier, method, self.client_os, [*headers, *added])
        if slots is None: return None
        known = set(slots)
        return [*slots, *(name for name in headers if name.lower() not in known)]

    def _request(self, method: str, url: str, **kwargs: Any) -> Response:
        """One request, blocking: the steps of _requestSteps around a blocking native call."""
        steps = self._requestSteps(method, url, **kwargs)
        payload = next(steps)
        try: result: Any = _call(payload)
        except BaseException as exc: result = exc
        return _finishSteps(steps, result)

    def _requestSteps(self, method: str, url: str, *, params: _ParamsArg = None, data: _DataArg = None,
                      json: Any = None, files: _FilesArg = None, headers: _HeadersArg = None,
                      cookies: _CookiesArg = None, timeout: _TimeoutArg = None, proxy: str | None = None,
                      allow_redirects: bool = True, header_order: Sequence[str] | None = None,
                      host_override: str | None = None, stream: bool = False, max_content_size: int | None = None,
                      _handle: _RequestHandle | None = None, _flags: dict[str, bool] | None = None,
                      _describe: bool = False) -> Generator[dict[str, Any], Any, Response]:
        """A request in two steps around its native call: yields the payload and takes the
        checked result (a dict that has a status), or has the call's exception thrown in.
        Closed without one (the call never started), it releases what it holds."""
        self._checkOpen()
        problem = _urlProblem(url)
        if problem:
            raise InvalidRequestError(problem, kind="invalid_request", stage="request", method=str(method).upper(),
                                      url=_safeUrl(url) if isinstance(url, str) else None)
        url = _browserUrl(url)
        handle = _handle or _RequestHandle()
        timeouts = _timeoutConfig(timeout) if timeout is not None else self.timeout
        limit = max_content_size if max_content_size is not None else self.max_content_size
        requestProxy, _source = self._route(url, proxy)
        merged = Headers(self.headers)
        if headers: merged.update(headers)
        # None removes a header (requests semantics), also one the transport would add
        removed = [key.lower() for key, value in merged.items() if value is None]
        for key in removed: del merged[key]
        # Safari 16+ and Chrome on iOS: the priority of the destination (Sec-Fetch-Dest),
        # unless the request or the session sets one (the session's own is _ProfileValue)
        priority = webkit_priority(self.client_identifier, self.client_os, merged) \
            if self.custom is None and self.header_style not in _LAYER_STYLES else None
        setPriority = merged.get("priority")
        if setPriority is None and self._profilePriority and "priority" not in removed:
            # the caller took the profile's Priority out of session.headers: sent on no
            # protocol, like headers={"Priority": None}, rather than added back by HTTP/2
            # and HTTP/3 only
            removed.append("priority")
        if priority is not None and "priority" not in removed \
                and (setPriority is None or isinstance(setPriority, _ProfileValue)):
            if setPriority is not None: merged["priority"] = priority
        else:
            priority = None
        for key, value in merged.items():
            # rejected here rather than by the transport: a failed request would cost the
            # session its connections and send a replayable request out again
            if (isinstance(key, str) and not _TOKEN.fullmatch(key)) or (isinstance(value, str) and _BAD_FIELD_VALUE.search(value)):
                raise InvalidRequestError(f"invalid header {key!r}: field names must be tokens "
                                          "and values must not contain control characters",
                                          kind="invalid_request", method=method.upper(), url=_safeUrl(url))
        body, byteRequest = _encodeBody(data=data, jsonBody=json, files=files, headers=merged,
                                        layer=self.header_style in _LAYER_STYLES,
                                        rawType="content-type" not in removed)
        # the transport sends the length of a body (a Content-Length set here would go out
        # twice); for an iterator it was taken as the length of the stream
        if body is not None: merged.pop("Content-Length", None)
        # as in requests, the body still sets its Content-Type, the jar its cookies, and
        # Host / Content-Length are always sent; invalid names are never sent anyway
        omitted = [key for key in removed if key not in merged and key not in _NEVER_OMITTED and _TOKEN.fullmatch(key)]
        # explicit per-request cookies: sent to this URL in place of same-name jar cookies,
        # never stored unless the server sets them (jar cookies are selected natively per hop)
        explicitCookies: dict[str, str] = {}
        if cookies:
            if isinstance(cookies, CookieJar): explicitCookies = cookies.to_dict(url=url)
            elif isinstance(cookies, Mapping) and _stdlibJar(cookies) is None:
                explicitCookies = {str(k): str(v) for k, v in cookies.items()}
            else:  # a jar of requests / httpx / curl_cffi, or cookies with their domains: the ones for this URL
                explicitCookies = _cookiesFor(cookies, url)
        flags = _flags if _flags is not None else self._flags(proxy, url)
        requestOrder = self._headerOrder(header_order, merged, method)
        # Safari 16 and 17 order by the set of headers, a Cookie included: the orders of
        # a hop that carries one (from the jar, cookies=, or a redirect's Set-Cookie),
        # which the native side picks per hop
        cookieOrders: dict[str, list[str]] = {}
        withCookie = ("cookie",) if orders_by_header_set(self.client_identifier) and "cookie" not in merged else None
        payload = _buildPayload(self._sessionIdFor(requestProxy), method=method, url=url, params=params, headers=merged,
                                header_order=self.header_order, body=body, byteRequest=byteRequest,
                                cookies=explicitCookies, flags=flags,
                                timeouts=timeouts, proxy=requestProxy, allow_redirects=allow_redirects,
                                host_override=host_override,
                                identifier=_native_identifier(self.client_identifier, self.client_os),
                                random_tls_extension_order=self.random_tls_extension_order,
                                verify=self._verifyOn, ca_id=self._caId,
                                disable_session_tickets=self.disable_session_tickets,
                                tls_resumption=self.tls_resumption,
                                server_name_overwrite=self.server_name_overwrite, local_address=self.local_address,
                                custom=self.custom, request_header_order=requestOrder,
                                udp_proxy=self.udp_proxy, want_fingerprint=True,
                                header_style=self.header_style, keep_alpn=self.keep_alpn)
        if self._certId is not None: payload["certId"] = self._certId
        self._withConnectOptions(payload)
        routes = self._redirectRoutes(proxy) if allow_redirects else None
        if routes is not None: payload["redirectRoutes"] = routes
        if any(route.lower().startswith(("http://", "https://"))
               for route in ([requestProxy] if requestProxy else []) + list(routes["routes"] if routes else [])):
            # the routes of the redirect hops too: the native side builds their sessions
            payload["proxyAuth"] = self.proxy_auth
            # proxy_verify=None follows verify, its CA file included
            payload["proxyVerify"] = self._verifyOn if self._proxyVerify is None else self._proxyVerify
            proxyCaId = self._caId if self._proxyVerify is None else self._proxyCaId
            if proxyCaId is not None: payload["proxyCaId"] = proxyCaId
            # proxy_cert does not follow cert: the servers' certificate is not the proxy's
            if self._proxyCertId is not None: payload["proxyCertId"] = self._proxyCertId
            # CONNECT carries the request's User-Agent, as a browser's does
            if isinstance(agent := merged.get("user-agent"), str): payload["proxyUserAgent"] = agent
        payload["requestId"] = handle.id
        if _version(self.http_version) == "2": payload["requireProtocol"] = "h2"
        if header_order is not None or self.header_order is not None: payload["ownHeaderOrder"] = True
        if allow_redirects and method.upper() not in ("GET", "HEAD"):
            # a 301, 302 or 303 (a 300 in okhttp and urlconnection style) turns the request
            # into a GET: that hop takes the GET order
            # (whose headers lack the ones the redirect drops: native fhttp client.go)
            getHeaders = Headers((k, v) for k, v in merged.items() if k.lower() not in _REDIRECT_DROPPED)
            getOrder = self._headerOrder(header_order, getHeaders, "GET")
            if getOrder is not None and list(getOrder) != list(requestOrder or ()):
                payload["getHeaderOrder"] = _hostFirst(getOrder)
            getH1Order = self._h1HeaderOrder(header_order, getHeaders, "GET")
            if getH1Order is not None: payload["getH1HeaderOrder"] = getH1Order
            if withCookie:
                order = self._headerOrder(header_order, getHeaders, "GET", withCookie)
                if order is not None: cookieOrders["getHeaderOrder"] = _hostFirst(order)
                order = self._h1HeaderOrder(header_order, getHeaders, "GET", withCookie)
                if order is not None: cookieOrders["getH1HeaderOrder"] = order
        h1Order = self._h1HeaderOrder(header_order, merged, method)
        if h1Order is not None: payload["h1HeaderOrder"] = h1Order
        if withCookie:
            order = self._headerOrder(header_order, merged, method, withCookie)
            if order is not None: cookieOrders["headerOrder"] = _hostFirst(order)
            order = self._h1HeaderOrder(header_order, merged, method, withCookie)
            if order is not None: cookieOrders["h1HeaderOrder"] = order
        if cookieOrders: payload["cookieOrders"] = cookieOrders
        # Safari 16 and 17: the destination's priority over HTTP/3 only (no header over
        # HTTP/1.1 and HTTP/2); later Safari sends it as a header on every protocol
        if priority is not None and "priority" not in merged and "priority" not in omitted:
            payload["h3Priority"] = priority
        h2Extra = []
        if self.header_style not in _LAYER_STYLES:
            if _h2Priority(self._h3Identity()) and "priority" not in omitted:
                h2Extra.append(["priority", "u=0, i"])
            elif self._h3Identity() in APPLE_H2_PRIORITY and "priority" not in omitted:
                h2Extra.append(["priority", priority or APPLE_H2_PRIORITY[self._h3Identity()]])
            elif self.client_os == "ios" and self.client_identifier.startswith("chrome_") \
                    and self.custom is None and "priority" not in omitted:
                h2Extra.append(["priority", priority or "u=0, i"])  # Chrome on iOS: WebKit's priority
            if self.client_identifier.startswith("firefox_") and self.custom is None:
                h2Extra += [[k, v] for k, v in FIREFOX_H2_EXTRA if k not in omitted and k not in merged]
        if h2Extra: payload["h2Headers"] = h2Extra
        if omitted: payload["omitHeaders"] = omitted
        payload["jar"] = self.cookies._snapshot()
        if stream: payload["stream"] = True
        if _describe: payload["describe"] = True  # to a local server (tamamo.describe)
        if limit is not None: payload["maxBodyBytes"] = int(limit)
        with self._state: self._inflight[handle.id] = handle
        upload = body if isinstance(body, _Upload) else None
        try:
            start = time.perf_counter()
            if upload is None: result = yield payload
            else:
                upload.start()
                done = False
                try:
                    result = yield payload
                    done = True
                except RequestError:
                    if upload.error is not None: raise upload.error from None  # the body's source failed
                    raise
                finally:
                    # a streamed response may still read the body: the transport ends it
                    if not (done and stream): upload.release()
            elapsed = time.perf_counter() - start
        finally:
            with self._state:
                self._inflight.pop(handle.id, None)
                self._state.notify_all()
                # a session the call built for an id that reset_connection() or close()
                # retired while it ran: the retirement closed nothing yet, so close it now
                # (the native side closes it once a stream on it ends)
                ids = {payload["sessionId"], *(e["sessionId"] for e in (routes or {}).get("routes", {}).values())}
                live = set() if self._closed else {self._sessionId, *self._proxySessions}
            for staleId in ids - live: _closeNative(staleId)
        streamId = result.get("streamId")
        # an upload that the streamed response outlived ends with the stream: the native side
        # releases it then, and its feeder thread (an async source's step) is cancelled
        streamUpload = upload if upload is not None and stream else None
        nativeStream = _NativeStream(streamId, handle.id, [streamUpload.release] if streamUpload else None) \
            if streamId else None
        if streamUpload is not None and nativeStream is None: streamUpload.release()
        if not handle.complete():
            # cancelled while the result was on its way: a late response must not touch
            # the session (cookie jar, fingerprint) - drop it
            if nativeStream is not None: nativeStream.close()
            raise RequestCancelled("request cancelled", kind="cancelled", method=method.upper(),
                                   url=_safeUrl(url), request_id=handle.id)
        _applyJarDelta(self.cookies, result.get("jarDelta"))
        if result.get("fingerprint"):
            self.last_fingerprint = result["fingerprint"]
        response = _parseResponse(result, url, elapsed)
        response.fingerprint = result.get("fingerprint")
        response.connection_info = result.get("connectionInfo")
        response.request_id = handle.id
        response._method = method.upper()
        response._request = {"method": method.upper(), "url": payload.get("requestUrl"),
                             "headers": list(merged.items()),
                             "body": upload.summary() if upload is not None else _requestBody(body, byteRequest)}
        if nativeStream is not None:
            response._stream = nativeStream
            self._streams.add(nativeStream)
        return response

    def _flags(self, proxy: str | None = None, url: str = "", tls: bool | None = None) -> dict[str, bool]:
        """Per-request protocol check and flags. Called in the caller's thread (before the
        request moves to a worker) so that errors and warnings point at the caller. The URL
        is read as the request reads it (_browserUrl): "https://a.example\\@b.example/"
        goes to a.example, and so do its proxy rules."""
        if isinstance(url, str): url = _browserUrl(url)
        routed, source = self._route(url, proxy)
        try:
            if self.tcp_syn is not None and routed: raise SessionConfigurationError(_SYN_PROXY)
            return _validateTransport(http_version=self.http_version, force_http1=self.force_http1,
                                      disable_http3=self.disable_http3, proxy=routed,
                                      client_identifier=self._h3Identity(), keep_alpn=self.keep_alpn,
                                      udp_proxy=self.udp_proxy, alpn=(self.custom or {}).get("alpnProtocols"),
                                      header_style=self.header_style, tls=_tlsUrl(url) if tls is None else tls)
        except SessionConfigurationError as exc:
            if source is None: raise
            raise SessionConfigurationError(f"{exc} (the proxy comes from {source}; trust_env=False ignores it)") from None

    def _h3Identity(self) -> str:
        if self.custom is None: return self.client_identifier
        return "*chrome" if self.custom.get("chromeDefaultsProfile") else ""

    def _syncRequest(self, method: str, url: str, **kwargs: Any) -> Response:
        policy, keyed = self._retryFor(kwargs)
        if self._bodiesToRead(kwargs, policy):
            self._checkOpen()
            self._readBodies(kwargs)
        kwargs["_flags"] = self._flags(kwargs.get("proxy"), url)
        attempt = 0
        while True:
            attempt += 1
            for oldId in self._retire(): _closeNative(oldId)
            handle = _RequestHandle()
            try:
                response = _interruptible(functools.partial(self._request, method, url, _handle=handle, **kwargs),
                                          handle.cancel)
            except RequestError as error:
                pause = policy._afterError(method, error, attempt, keyed)
                error.attempts = attempt
                if pause is None or self._closed: raise
                time.sleep(pause)
                if self._closed: raise
                continue
            response.attempts = attempt
            pause = policy._afterResponse(method, response, attempt, keyed)
            if pause is None or self._closed: return response
            response.close()
            time.sleep(pause)

    def _retryFor(self, kwargs: dict[str, Any]) -> tuple[Retry, bool]:
        """The request's Retry (``retries=`` or the session's) and whether the request carries an
        ``Idempotency-Key`` header (then any method may be repeated). Iterators in ``headers=``
        ``cookies=`` and ``params=`` become lists, so that every attempt has them (and the header
        scan below does not use them up); see _readBodies for files."""
        policy = _retryPolicy(kwargs.pop("retries")) if "retries" in kwargs else self.retries
        if _streamed(kwargs.get("data")): policy = Retry(total=0)  # its chunks are read once
        for name in ("headers", "cookies", "params"):
            if isinstance(kwargs.get(name), Iterator): kwargs[name] = list(kwargs[name])
        keyed = "idempotency-key" in self.headers
        headers = kwargs.get("headers")
        if headers:
            for name, value in (headers.items() if hasattr(headers, "items") else headers):
                if str(name).lower() == "idempotency-key": keyed = value is not None
        return policy, keyed

    @staticmethod
    def _bodiesToRead(kwargs: Mapping[str, Any], policy: Retry) -> bool:
        return bool(policy.total) and (bool(kwargs.get("files")) or hasattr(kwargs.get("data"), "read"))

    @staticmethod
    def _readBodies(kwargs: dict[str, Any]) -> None:
        """File objects in ``files=`` and ``data=`` are read once, so every attempt sends the
        same body (the async session calls this in an executor thread)."""
        if kwargs.get("files"): kwargs["files"] = _rewindableFiles(kwargs["files"])
        if hasattr(kwargs.get("data"), "read"): kwargs["data"] = _readData(kwargs["data"])

    def _cancelInflight(self, grace: float | None) -> None:
        """Let in-flight requests (other threads) finish for ``grace`` seconds, then cancel them."""
        deadline = None if grace is None else time.monotonic() + max(0.0, grace)
        with self._state:
            while self._inflight:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0: break
                self._state.wait(remaining)
            pending = list(self._inflight.values())
        for handle in pending: handle.cancel()

    def _closeStreams(self) -> None:
        for stream in list(self._streams): stream.close()

    def _nativeIds(self) -> list[str]:
        with self._state: return [self._sessionId, *self._proxySessions]

    def close(self, grace: float | None = 5.0) -> None:
        if self._closed: return
        self._closed = True
        self._forgotten.detach()
        self._cancelInflight(grace)
        self._closeStreams()
        for sessionId in self._nativeIds():
            try: _closeNative(sessionId)
            except TLSClientError: pass


_MISSING = object()
_CORE_DEFAULTS = {name: param.default for name, param in inspect.signature(_Core.__init__).parameters.items()
                  if param.default is not inspect.Parameter.empty}


class _SharedOptions(TypedDict, total=False):
    timeout: _TimeoutArg
    headers: _HeadersArg
    cookies: _CookiesArg
    proxy: str | None
    header_order: Sequence[str] | None
    max_content_size: int | None
    retries: int | Retry | None


class SessionOptions(_SharedOptions, total=False):
    """Keyword arguments of :class:`Session` and :class:`AsyncSession`, for type checkers and
    editors. See the session parameters in docs/sessions.md."""
    client_identifier: ClientIdentifier | str | None
    client_os: ClientOs | str | None
    header_style: HeaderStyle | str | None
    random_tls_extension_order: bool
    http_version: _HttpVersionArg
    verify: bool | str | os.PathLike[str]
    cert: _CertArg
    force_http1: bool
    disable_http3: bool
    disable_session_tickets: bool
    tls_resumption: bool | None
    server_name_overwrite: str | None
    local_address: str | None
    resolve: Mapping[str, str | Sequence[str]] | None
    dns: str | None
    tcp_syn: str | None
    ja3_string: str | None
    supported_signature_algorithms: Sequence[str | int] | None
    key_share_curves: Sequence[str | int] | None
    supported_versions: Sequence[str | int] | None
    alpn_protocols: Sequence[str] | None
    alps_protocols: Sequence[str] | None
    cert_compression_algos: Sequence[str | int] | None
    trust_anchors_payload: bytes | str | None
    h2_settings: _H2SettingsArg | None
    h2_settings_order: Sequence[str | int] | None
    connection_flow: int
    pseudo_header_order: Sequence[str] | None
    priority_frames: Sequence[Mapping[str, Any]] | None
    header_priority: Mapping[str, Any] | None
    fill_custom_with_chrome_defaults: bool
    tls_extension_order: Sequence[int] | None
    ech_config_list: bytes | None
    grease: bool | None
    psk_mode: Literal["psk", "no_psk"] | None
    udp_proxy: str | None
    proxy_auth: _ProxyAuthArg
    proxy_verify: bool | str | os.PathLike[str] | None
    proxy_cert: _CertArg
    trust_env: bool
    no_proxy: str | Sequence[str] | None
    key_share_data: Mapping[int, bytes] | None
    keep_alpn: bool


class RequestOptions(_SharedOptions, total=False):
    """Keyword arguments of ``Session.request()`` and its wrappers (``get()``, ``post()``, ...),
    for type checkers and editors. See the request parameters in docs/requests.md."""
    params: _ParamsArg
    data: _DataArg
    json: Any
    files: _FilesArg
    allow_redirects: bool
    host_override: str | None
    stream: bool


class _OneShotOptions(SessionOptions, RequestOptions, total=False):
    """Keyword arguments of the module-level functions: session and request options."""


def _optionNames(options: Any) -> frozenset[str]:
    return frozenset(options.__required_keys__ | options.__optional_keys__)


class WebSocketOptions(TypedDict, total=False):
    """Options of ``ws_connect()``: ``headers`` (added to the browser's handshake headers or
    replacing them; ``None`` removes one), ``cookies`` (in place of same-name jar cookies),
    ``params``, ``subprotocols`` (Sec-WebSocket-Protocol), ``origin`` (the page's origin; by
    default the URL's, ``None`` leaves Origin out), ``compression`` (offer permessage-deflate,
    as browsers do), ``timeout`` (of the handshake; ``write`` also bounds every send),
    ``proxy``, ``max_message_size`` (bytes, after inflating; ``None`` = no limit)."""
    headers: _HeadersArg
    cookies: _CookiesArg
    params: _ParamsArg
    subprotocols: Sequence[str]
    origin: str | None
    compression: bool
    timeout: _TimeoutArg
    proxy: str | None
    max_message_size: int | None


def _wsHttpUrl(url: Any) -> Any:
    """The http(s) URL a ws(s) URL stands for (proxy rules, cookies, transport checks)."""
    if not isinstance(url, str): return url
    scheme, sep, rest = url.partition(":")
    return {"ws": "http", "wss": "https"}.get(scheme.lower(), scheme) + sep + rest if sep else url


_SESSION_OPTIONS = _optionNames(SessionOptions)
_WS_OPTIONS = _optionNames(WebSocketOptions)
_REQUEST_OPTIONS = _optionNames(RequestOptions)

# requests' names that tamamo spells differently or does not have
_FOREIGN_OPTIONS = {
    "proxies": "tamamo takes one proxy URL for every scheme: proxy='http://host:port'",
    "auth": "set the Authorization header instead: headers={'Authorization': ...}",
    "hooks": "hooks are not supported",
    "max_redirects": "the redirect limit cannot be changed; allow_redirects=False turns redirects off",
    # curl_cffi and httpx
    "impersonate": "choose the client with client_identifier=, for example client_identifier='chrome_152'",
    "ja3": "pass ja3_string=",
    "http2": "choose the protocol with http_version='2' (or '1.1', '3', 'auto')",
    "follow_redirects": "pass allow_redirects=",
}


def _closest(name: str, own: frozenset[str], other: frozenset[str]) -> str | None:
    """The option closest to a misspelled name (difflib's 0.6 cutoff); one of the call's own
    options wins a tie."""
    scored = [(difflib.SequenceMatcher(None, name, option).ratio(), option in own, option)
              for option in sorted(own | other)]
    best = max(scored, default=None)
    return best[2] if best is not None and best[0] >= 0.6 else None


def _checkOptions(where: str, given: Mapping[str, Any], allowed: frozenset[str], owner: str = "Session") -> None:
    """TypeError for an unknown keyword argument, with a hint: the option belongs to the session
    or to a request, requests (or curl_cffi, httpx) spells it differently, or a close match (a
    typo), first among the options that this call takes."""
    def place(name: str) -> str:
        if name in _SESSION_OPTIONS:
            return f"{name} is a session option, fixed for the lifetime of a session: pass it to {owner}()"
        return f"{name} is a request option: pass it to request(), get(), post(), ..."
    for name in given:
        if name in allowed: continue
        if name in _FOREIGN_OPTIONS: hint = _FOREIGN_OPTIONS[name]
        elif name in _SESSION_OPTIONS or name in _REQUEST_OPTIONS: hint = place(name)
        elif close := _closest(name, allowed, (_SESSION_OPTIONS | _REQUEST_OPTIONS) - allowed):
            hint = f"did you mean {close!r}?" + ("" if close in allowed else f" {place(close)}")
        else: hint = ""
        raise TypeError(f"{where} got an unexpected keyword argument {name!r}" + (f": {hint}" if hint else ""))


# Transport options pick the native session (profile, protocol, proxy, TLS); they are fixed for
# the lifetime of a Session. Assigning one on the facade raises AttributeError.
_FIXED_OPTIONS = frozenset(inspect.signature(_Core.__init__).parameters) - {"self", "headers", "cookies"}

# requests.Session attributes that would be set without effect here
_FOREIGN_ATTRIBUTES = {
    **_FOREIGN_OPTIONS,
    "proxies": "tamamo takes one proxy URL: pass proxy='http://host:port' to the session or to a request",
    "auth": "set the Authorization header instead: session.headers['Authorization'] = ...",
    "params": "pass params= to each request",
    "stream": "pass stream=True to each request",
}


class _FixedTransport:
    __slots__ = ()
    _core: _Core

    @classmethod
    def from_profile(cls, profile: Mapping[str, Any], **overrides: Any) -> Any:
        """New session from :meth:`export_profile` output; ``overrides`` (e.g. ``proxy=``,
        ``timeout=``) are passed to the constructor. The exported default headers replace the
        profile defaults exactly (order and removals included) unless ``headers=`` is given.
        Credential headers are not exported (see ``omitted_headers``): set them again."""
        from .diagnostics import profile_options
        kwargs, headers = profile_options(profile)
        kwargs.update(overrides)
        session = cls(**kwargs)
        if headers is not None and "headers" not in overrides: session._core.headers = Headers(headers)
        return session

    def export_profile(self, *, include_fingerprint: bool = True, include_secrets: bool = False) -> dict[str, Any]:
        """Versioned, JSON-safe snapshot of this session's TLS/HTTP identity (profile, OS,
        header style, protocol and ClientHello options, default headers in order, last observed
        fingerprint). Proxy, timeouts, cookies and certificate settings are not included;
        credential-like default headers (Authorization, Cookie, *token*, *key*, ...) only with
        ``include_secrets=True`` - otherwise their names are listed in ``omitted_headers``."""
        from .diagnostics import export_profile
        return export_profile(self, include_fingerprint=include_fingerprint, include_secrets=include_secrets)

    def __setattr__(self, name: str, value: Any) -> None:
        if name in _FIXED_OPTIONS:
            raise AttributeError(f"{name!r} is fixed for the lifetime of a session: create a new session. "
                                 "Per request you can pass proxy=, timeout=, headers=, cookies=, header_order=, "
                                 "allow_redirects=, stream=, max_content_size=, retries=")
        if name in _FOREIGN_ATTRIBUTES and type(self) in (Session, AsyncSession):  # subclasses may use the names
            raise AttributeError(f"{type(self).__name__} has no {name!r} setting: {_FOREIGN_ATTRIBUTES[name]}")
        object.__setattr__(self, name, value)

    def __dir__(self) -> list[str]:  # the _Refused names are not attributes, unless a subclass has its own
        own = getattr(self, "__dict__", {})
        return [name for name in super().__dir__() if name not in _FOREIGN_ATTRIBUTES or name in own
                or not isinstance(inspect.getattr_static(type(self), name, None), _Refused)]


class _Refused:
    """A requests.Session attribute that a session does not have: reading it, as in
    s.proxies.update(...), raises AttributeError with the tamamo way. A non-data descriptor,
    so a subclass that sets the name for itself reads its own value, and an AttributeError
    from elsewhere (a property, a missing _core) keeps its own message. On the class it is
    itself, as other descriptors: help(Session) shows the hint, and code that reads every
    name of dir(Session) does not fail; its __doc__ is the hint (inspect.getdoc, pydoc)."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.__doc__ = _FOREIGN_ATTRIBUTES[name]

    def __get__(self, obj: Any, owner: Any = None) -> Any:
        if obj is None: return self
        raise AttributeError(f"{type(obj).__name__} has no {self.name!r} setting: {_FOREIGN_ATTRIBUTES[self.name]}",
                             name=self.name, obj=obj)

    def __repr__(self) -> str: return f"<not supported: {_FOREIGN_ATTRIBUTES[self.name]}>"


if not TYPE_CHECKING:  # type checkers keep flagging the names as unknown attributes
    for _name in _FOREIGN_ATTRIBUTES: setattr(_FixedTransport, _name, _Refused(_name))
    del _name


class Session(_FixedTransport):
    """Blocking requests-style TLS session (cookies + default headers per profile)."""
    def __init__(self, **kwargs: Unpack[SessionOptions]) -> None:
        _checkOptions(f"{type(self).__name__}()", kwargs, _SESSION_OPTIONS)
        self._core = _Core(**kwargs)

    def __enter__(self) -> "Session": self._core._checkOpen(); return self
    def __exit__(self, *_: Any) -> None: self.close()

    @property
    def client_identifier(self) -> str: return self._core.client_identifier
    @property
    def header_style(self) -> str: return self._core.header_style
    @property
    def client_os(self) -> str: return self._core.client_os
    @property
    def tcp_syn(self) -> str | None:
        """The OS whose TCP SYN the connections send (``tcp_syn=``), or None for this host's own."""
        return self._core.tcp_syn
    @property
    def cookies(self) -> CookieJar: return self._core.cookies
    @property
    def headers(self) -> dict[str, str]: return self._core.headers
    @headers.setter
    def headers(self, value: _HeadersValue) -> None: self._core.headers = Headers(value)

    def reset_connection(self) -> None:
        """Force a fresh Go session (new TLS connection) on the next request."""
        for oldId in self._core._retire(force=True): _closeNative(oldId)

    def close(self, grace: float | None = 5.0) -> None:
        """Close the session: requests still running in other threads get ``grace`` seconds
        (None = wait for them), then they are cancelled; open response streams are closed."""
        self._core.close(grace)

    def request(self, method: str, url: str, **kwargs: Unpack[RequestOptions]) -> Response:
        _checkOptions(f"{type(self).__name__}.request()", kwargs, _REQUEST_OPTIONS, type(self).__name__)
        return self._core._syncRequest(method, url, **kwargs)
    def get(self, url: str, **kwargs: Unpack[RequestOptions]) -> Response: return self.request("GET", url, **kwargs)
    def ws_connect(self, url: str, **kwargs: Unpack[WebSocketOptions]) -> "WebSocket":
        """Open a WebSocket (``ws://`` / ``wss://``) as the session's browser opens it: a new
        connection with the session's proxy, ClientHello and cookies, the browser's handshake
        headers in its order. See :class:`tamamo.websocket.WebSocket`."""
        from .websocket import _connect
        _checkOptions(f"{type(self).__name__}.ws_connect()", kwargs, _WS_OPTIONS, type(self).__name__)
        core = self._core
        flags = core._flags(kwargs.get("proxy"), _wsHttpUrl(url), tls=False)  # never QUIC
        for oldId in core._retire(): _closeNative(oldId)
        handle = _RequestHandle()
        return _interruptible(functools.partial(_connect, core, url, _handle=handle, _flags=flags, **kwargs),
                              handle.cancel)
    def head(self, url: str, **kwargs: Unpack[RequestOptions]) -> Response: return self.request("HEAD", url, **kwargs)
    def post(self, url: str, **kwargs: Unpack[RequestOptions]) -> Response: return self.request("POST", url, **kwargs)
    def put(self, url: str, **kwargs: Unpack[RequestOptions]) -> Response: return self.request("PUT", url, **kwargs)
    def patch(self, url: str, **kwargs: Unpack[RequestOptions]) -> Response: return self.request("PATCH", url, **kwargs)
    def delete(self, url: str, **kwargs: Unpack[RequestOptions]) -> Response: return self.request("DELETE", url, **kwargs)
    def options(self, url: str, **kwargs: Unpack[RequestOptions]) -> Response: return self.request("OPTIONS", url, **kwargs)


class AsyncSession(_FixedTransport):
    """Async facade: same engine, every method awaitable; requests run as native async calls,
    and file reads and WebSocket calls in the shared pool (configure_executor)."""
    def __init__(self, **kwargs: Unpack[SessionOptions]) -> None:
        _checkOptions(f"{type(self).__name__}()", kwargs, _SESSION_OPTIONS)
        self._core = _Core(**kwargs)
        self._lock = asyncio.Lock()
        self._active: set[asyncio.Task[Any]] = set()

    async def __aenter__(self) -> "AsyncSession":
        self._core._checkOpen(); return self
    async def __aexit__(self, *_: Any) -> None: await self.close()

    @property
    def client_identifier(self) -> str: return self._core.client_identifier
    @property
    def header_style(self) -> str: return self._core.header_style
    @property
    def client_os(self) -> str: return self._core.client_os
    @property
    def tcp_syn(self) -> str | None:
        """The OS whose TCP SYN the connections send (``tcp_syn=``), or None for this host's own."""
        return self._core.tcp_syn
    @property
    def cookies(self) -> CookieJar: return self._core.cookies
    @property
    def headers(self) -> dict[str, str]: return self._core.headers
    @headers.setter
    def headers(self, value: _HeadersValue) -> None: self._core.headers = Headers(value)

    @classmethod
    def configure_executor(cls, workers: int = 64) -> None:
        global _executor
        if workers < 1: raise ValueError("workers must be positive")
        with _poolLock:
            oldPool = _executor
            if getattr(oldPool, "_threads", set()): raise SessionConfigurationError("configure executor before starting requests")
            _executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="tamamo")
            oldPool.shutdown(wait=False)

    async def _run(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        task = asyncio.current_task()
        async with self._lock:
            self._core._checkOpen()
            if task: self._active.add(task)
            oldIds = self._core._retire()
        handle = _RequestHandle()
        try:
            if self._core._closed:  # closed between check and execution
                raise SessionConfigurationError("session is closed")
            loop = asyncio.get_running_loop()
            for oldId in oldIds: await loop.run_in_executor(_executor, _closeNative, oldId)
            # wrap_future, not shield(run_in_executor): a shielded inner future that fails after
            # the outer one was cancelled is reported to the loop's exception handler (3.14)
            future = _executor.submit(contextvars.copy_context().run, functools.partial(fn, *args, _handle=handle, **kwargs))
            try: return await asyncio.wrap_future(future)
            except asyncio.CancelledError:
                # abort the native request (connect, TLS, headers or body) instead of waiting
                # for it; a result that still arrives is dropped by _request / _discardLate
                handle.cancel()
                future.add_done_callback(_discardLate)
                raise
        finally:
            if task:
                async with self._lock: self._active.discard(task)

    async def _send(self, method: str, url: str, options: dict[str, Any]) -> Response:
        """One request over a native async call (tamamo_call_start): prepared on the event
        loop (in the pool when it reads files), and no thread waits while it runs."""
        core = self._core
        task = asyncio.current_task()
        async with self._lock:
            core._checkOpen()
            if task: self._active.add(task)
            oldIds = core._retire()
        handle = _RequestHandle()
        try:
            if core._closed:  # closed between check and execution
                raise SessionConfigurationError("session is closed")
            loop = asyncio.get_running_loop()
            for oldId in oldIds: await loop.run_in_executor(_executor, _closeNative, oldId)
            steps = core._requestSteps(method, url, _handle=handle, **options)
            if options.get("files") or hasattr(options.get("data"), "read"):
                prepared = _executor.submit(contextvars.copy_context().run, next, steps)
                try: payload = await asyncio.wrap_future(prepared)
                except asyncio.CancelledError:
                    prepared.add_done_callback(lambda _: steps.close())  # releases the upload, the in-flight entry
                    raise
            else: payload = next(steps)
            def orphan(outcome: Any) -> None:
                """The result of a request whose task was cancelled (or whose loop closed):
                the steps end without touching the session, a late stream is closed."""
                handle.drop()
                try: _closeLate(_finishSteps(steps, _checkedOutcome(outcome, payload)))
                except BaseException: pass
            started = False
            def start(lib: Any, token: int) -> None:
                nonlocal started
                args = _callArgs(payload)
                started = True  # from here a cancel must reach the native request
                lib.tamamo_call_start(*args, token)
            try: call = _NativeCall(start, orphan, handle.cancel)  # cancel: aborts the native request
            except BaseException:  # also a KeyboardInterrupt right after the call started
                # a call that never started has nothing to cancel (tamamo_cancel would leave a
                # tombstone for an id that never comes)
                if started: handle.cancel()
                else: handle.drop()
                steps.close()
                raise
            return _finishSteps(steps, _checkedOutcome(await call.result(), payload))
        finally:
            if task:
                async with self._lock: self._active.discard(task)

    async def request(self, method: str, url: str, **kwargs: Unpack[RequestOptions]) -> Response:
        _checkOptions(f"{type(self).__name__}.request()", kwargs, _REQUEST_OPTIONS, type(self).__name__)
        core = self._core
        options: dict[str, Any] = dict(kwargs)
        policy, keyed = core._retryFor(options)
        if hasattr(options.get("data"), "__aiter__") and not hasattr(options["data"], "__iter__"):
            options["data"] = _AsyncChunks(options["data"], asyncio.get_running_loop())
        if core._bodiesToRead(options, policy):
            core._checkOpen()
            await asyncio.get_running_loop().run_in_executor(_executor, core._readBodies, options)
        options["_flags"] = core._flags(options.get("proxy"), url)
        attempt = 0
        while True:
            attempt += 1
            try:
                if _nativeAsync(): response = await self._send(method, url, options)
                else: response = await self._run(core._request, method, url, **options)  # an older library
            except RequestError as error:
                pause = policy._afterError(method, error, attempt, keyed)
                error.attempts = attempt
                if pause is None or core._closed: raise
                await asyncio.sleep(pause)
                if core._closed: raise
                continue
            response._async = True
            response.attempts = attempt
            pause = policy._afterResponse(method, response, attempt, keyed)
            if pause is None or core._closed: return response
            await response.aclose()
            await asyncio.sleep(pause)

    async def get(self, url: str, **kwargs: Unpack[RequestOptions]) -> Response: return await self.request("GET", url, **kwargs)
    async def ws_connect(self, url: str, *, max_queue: int = 16, **kwargs: Unpack[WebSocketOptions]) -> "AsyncWebSocket":
        """Open a WebSocket as :meth:`Session.ws_connect` does; messages are received into a
        queue of ``max_queue``. See :class:`tamamo.websocket.AsyncWebSocket`."""
        from .websocket import AsyncWebSocket, _connect
        _checkOptions(f"{type(self).__name__}.ws_connect()", kwargs, _WS_OPTIONS, type(self).__name__)
        if max_queue < 1: raise ValueError("max_queue must be positive")
        flags = self._core._flags(kwargs.get("proxy"), _wsHttpUrl(url), tls=False)  # never QUIC
        ws = await self._run(_connect, self._core, url, _flags=flags, **kwargs)
        return AsyncWebSocket(ws, asyncio.get_running_loop(), max_queue)
    async def head(self, url: str, **kwargs: Unpack[RequestOptions]) -> Response: return await self.request("HEAD", url, **kwargs)
    async def post(self, url: str, **kwargs: Unpack[RequestOptions]) -> Response: return await self.request("POST", url, **kwargs)
    async def put(self, url: str, **kwargs: Unpack[RequestOptions]) -> Response: return await self.request("PUT", url, **kwargs)
    async def patch(self, url: str, **kwargs: Unpack[RequestOptions]) -> Response: return await self.request("PATCH", url, **kwargs)
    async def delete(self, url: str, **kwargs: Unpack[RequestOptions]) -> Response: return await self.request("DELETE", url, **kwargs)
    async def options(self, url: str, **kwargs: Unpack[RequestOptions]) -> Response: return await self.request("OPTIONS", url, **kwargs)

    async def reset_connection(self) -> None:
        loop = asyncio.get_running_loop()
        for oldId in self._core._retire(force=True): await loop.run_in_executor(_executor, _closeNative, oldId)

    async def close(self, grace: float | None = 5.0) -> None:
        """Close the session: in-flight requests get ``grace`` seconds (None = wait for them),
        then they are cancelled natively; open response streams are closed."""
        core = self._core
        if core._closed: return
        core._closed = True  # sync flag: even a forgotten await blocks further requests
        active = tuple(task for task in self._active if task is not asyncio.current_task())
        if active:
            _, pending = await asyncio.wait(active, timeout=grace)
            if pending:
                with core._state: handles = list(core._inflight.values())
                for handle in handles: handle.cancel()
                await asyncio.wait(pending, timeout=5.0)
        core._closeStreams()
        loop = asyncio.get_running_loop()
        for sessionId in core._nativeIds():
            try: await loop.run_in_executor(_executor, _closeNative, sessionId)
            except TLSClientError: pass


async def close_runtime() -> None:
    """Shut the shared executor down (optional; call after all sessions closed)."""
    global _executor
    with _poolLock: pool = _executor
    await asyncio.get_running_loop().run_in_executor(None, lambda: pool.shutdown(wait=True, cancel_futures=False))


# the constructors take **kwargs (typed by SessionOptions); help() and runtime introspection show
# the named options with their defaults
Session.__init__.__signature__ = AsyncSession.__init__.__signature__ = inspect.signature(_Core.__init__)  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# module-level one-shot API (requests-style): tamamo.get(...), tamamo.aget(...)
# ---------------------------------------------------------------------------

def _splitKwargs(where: str, kwargs: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    _checkOptions(where, kwargs, _SESSION_OPTIONS | _REQUEST_OPTIONS)
    session_kwargs = {key: kwargs.pop(key) for key in list(kwargs) if key in _SESSION_OPTIONS}
    return session_kwargs, kwargs

def request(method: str, url: str, **kwargs: Unpack[_OneShotOptions]) -> Response:
    """One-shot blocking request; session kwargs (client_identifier, client_os, proxy, ...) accepted too."""
    session_kwargs, request_kwargs = _splitKwargs("tamamo.request()", dict(kwargs))
    if not request_kwargs.get("stream"):
        with Session(**session_kwargs) as session:
            return session.request(method, url, **request_kwargs)
    session = Session(**session_kwargs)
    try: response = session.request(method, url, **request_kwargs)
    except BaseException:
        session.close(); raise
    response._owner = session._core  # closed together with the stream
    return response

def get(url: str, **kwargs: Unpack[_OneShotOptions]) -> Response: return request("GET", url, **kwargs)
def head(url: str, **kwargs: Unpack[_OneShotOptions]) -> Response: return request("HEAD", url, **kwargs)
def post(url: str, **kwargs: Unpack[_OneShotOptions]) -> Response: return request("POST", url, **kwargs)
def put(url: str, **kwargs: Unpack[_OneShotOptions]) -> Response: return request("PUT", url, **kwargs)
def patch(url: str, **kwargs: Unpack[_OneShotOptions]) -> Response: return request("PATCH", url, **kwargs)
def delete(url: str, **kwargs: Unpack[_OneShotOptions]) -> Response: return request("DELETE", url, **kwargs)
def options(url: str, **kwargs: Unpack[_OneShotOptions]) -> Response: return request("OPTIONS", url, **kwargs)

async def arequest(method: str, url: str, **kwargs: Unpack[_OneShotOptions]) -> Response:
    """One-shot awaitable request; same kwargs as :func:`request`."""
    session_kwargs, request_kwargs = _splitKwargs("tamamo.arequest()", dict(kwargs))
    if not request_kwargs.get("stream"):
        async with AsyncSession(**session_kwargs) as session:
            return await session.request(method, url, **request_kwargs)
    session = AsyncSession(**session_kwargs)
    try: response = await session.request(method, url, **request_kwargs)
    except BaseException:
        await session.close(); raise
    response._owner = session._core  # closed together with the stream
    return response

async def aget(url: str, **kwargs: Unpack[_OneShotOptions]) -> Response: return await arequest("GET", url, **kwargs)
async def ahead(url: str, **kwargs: Unpack[_OneShotOptions]) -> Response: return await arequest("HEAD", url, **kwargs)
async def apost(url: str, **kwargs: Unpack[_OneShotOptions]) -> Response: return await arequest("POST", url, **kwargs)
async def aput(url: str, **kwargs: Unpack[_OneShotOptions]) -> Response: return await arequest("PUT", url, **kwargs)
async def apatch(url: str, **kwargs: Unpack[_OneShotOptions]) -> Response: return await arequest("PATCH", url, **kwargs)
async def adelete(url: str, **kwargs: Unpack[_OneShotOptions]) -> Response: return await arequest("DELETE", url, **kwargs)
async def aoptions(url: str, **kwargs: Unpack[_OneShotOptions]) -> Response: return await arequest("OPTIONS", url, **kwargs)

__all__ += ["request", "get", "head", "post", "put", "patch", "delete", "options",
            "arequest", "aget", "ahead", "apost", "aput", "apatch", "adelete", "aoptions"]


from .diagnostics import _requestBody, describe, fingerprint_diff, parse_syn, tcp_fingerprint  # noqa: E402  (needs the classes above)
from .websocket import (AsyncWebSocket, WebSocket, WebSocketClosed, WebSocketError,  # noqa: E402
                        WebSocketHandshakeError)
__all__ += ["WebSocket", "AsyncWebSocket", "WebSocketError", "WebSocketHandshakeError", "WebSocketClosed",
            "WebSocketOptions"]
